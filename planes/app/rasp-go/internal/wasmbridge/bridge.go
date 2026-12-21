// Package wasmbridge embeds the standalone zero-import xdr_appsec_ffi.wasm engine
// and executes it inside wazero's pure-Go Interpreter (zero CGO, zero PROT_EXEC JIT pages).
package wasmbridge

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"xdr/planes/app/rasp-go/raspctx"
)

//go:embed xdr_appsec_ffi.wasm
var embeddedWasm []byte

// maxWasmAllocBytes bounds any single Go->Wasm linear memory allocation to 16 MiB
// before casting length to uint32, preventing 64-to-32 truncation and linear-memory DoS.
const maxWasmAllocBytes = 16 << 20

// Binary TLV and VerdictWire constants matching crates/xdr-appsec-engine/src/wire.rs.
const (
	WireMagic      = "XDRB"
	WireVersion    = uint8(1)
	WireHeaderLen  = 10
	VerdictMagic   = "XDRV"
	VerdictWireLen = 64

	SinkFlagPrimaryBit uint8 = 0x01

	// Request context tags (0x01..=0x0D).
	TagRequestID     uint8 = 0x01
	TagTraceID       uint8 = 0x02
	TagSpanID        uint8 = 0x03
	TagClientIP      uint8 = 0x04
	TagMethod        uint8 = 0x05
	TagPath          uint8 = 0x06
	TagRoute         uint8 = 0x07
	TagUserID        uint8 = 0x08
	TagParamValue    uint8 = 0x09
	TagHeaderKV      uint8 = 0x0A
	TagQuery         uint8 = 0x0B
	TagPeerIP        uint8 = 0x0C
	TagClientIPTrust uint8 = 0x0D

	// Sink evaluation tags (0x20..=0x26).
	TagSinkKind        uint8 = 0x20
	TagDialect         uint8 = 0x21
	TagSinkFlags       uint8 = 0x22
	TagTargetPrimary   uint8 = 0x23
	TagTargetSecondary uint8 = 0x24
	TagPortU16         uint8 = 0x25
	TagRawBytes        uint8 = 0x26

	// VM detection report tags (0x30..=0x37).
	TagVMRuntime        uint8 = 0x30
	TagVMDetectorID     uint8 = 0x31
	TagVMCategory       uint8 = 0x32
	TagVMHighConfidence uint8 = 0x33
	TagVMSummary        uint8 = 0x34
	TagVMEvidence       uint8 = 0x35
	TagVMStackFrame     uint8 = 0x36
	TagVMDumpID         uint8 = 0x37
)

// FrameKind identifies the binary TLV operation dispatched to xdr_rasp_eval_tlv.
type FrameKind uint8

const (
	FrameKindEvalLexicalSink   FrameKind = 1
	FrameKindReportVMDetection FrameKind = 2
	FrameKindCheckEntry        FrameKind = 3
)

// SinkKind identifies the lexical/binary sink category on Path A.
type SinkKind uint8

const (
	SinkKindSQL          SinkKind = 1
	SinkKindCommandExec  SinkKind = 2
	SinkKindFileAccess   SinkKind = 3
	SinkKindSSRFConnect  SinkKind = 4
	SinkKindJVMClassLoad SinkKind = 5
	SinkKindPythonPickle SinkKind = 6
	SinkKindDeserTarget  SinkKind = 7
)

// ErrBridgeClosed is returned when operations are invoked after Close.
var ErrBridgeClosed = errors.New("xdr wasmbridge: bridge is closed")

// Config maps directly to xdr-appsec-ffi's RaspConfig JSON schema.
type Config struct {
	AgentID                  string            `json:"agent_id,omitempty"`
	ServiceName              string            `json:"service_name,omitempty"`
	ServiceVersion           string            `json:"service_version,omitempty"`
	RuntimeKind              string            `json:"runtime_kind,omitempty"`
	RuntimeVersion           string            `json:"runtime_version,omitempty"`
	Hostname                 string            `json:"hostname,omitempty"`
	UpstreamMode             string            `json:"upstream_mode,omitempty"`
	ControlMode              string            `json:"control_mode,omitempty"`
	ControlEndpoint          string            `json:"control_endpoint,omitempty"`
	DataSink                 string            `json:"data_sink,omitempty"`
	OTLPEndpoint             string            `json:"otlp_endpoint,omitempty"`
	JSONLPath                string            `json:"jsonl_path,omitempty"`
	StateDir                 string            `json:"state_dir,omitempty"`
	StaticPolicyDSSEPath     string            `json:"static_policy_dsse_path,omitempty"`
	TrustStateJSON           string            `json:"trust_state_json,omitempty"`
	InitialPolicyJSON        string            `json:"initial_policy_json,omitempty"`
	AllowUnsignedLocalPolicy bool              `json:"allow_unsigned_local_policy,omitzero"`
	DumpDir                  string            `json:"dump_dir,omitempty"`
	TLSCACertPEM             string            `json:"tls_ca_cert_pem,omitempty"`
	TLSClientCertPEM         string            `json:"tls_client_cert_pem,omitempty"`
	TLSClientKeyPEM          string            `json:"tls_client_key_pem,omitempty"`
	FlushIntervalMS          uint64            `json:"flush_interval_ms,omitzero"`
	PollIntervalMS           uint64            `json:"poll_interval_ms,omitzero"`
	TrustedProxies           string            `json:"trusted_proxies,omitempty"`
	Labels                   map[string]string `json:"labels,omitempty"`

	// Group optionally provides a convenience policy group name mapped to Labels["group"]
	// when no case-insensitive "group" label is already present.
	Group string `json:"-"`

	// PoolSize optionally overrides the Interpreter instance pool size.
	// When <= 0, defaults to min(max(runtime.NumCPU(), 2), 4).
	PoolSize int `json:"-"`
}

// HealthSnapshot mirrors the JSON returned by xdr_rasp_health_json,
// aggregated across all Interpreter instances in the pool.
type HealthSnapshot struct {
	AppliedAppPolicyVersion uint64 `json:"appliedAppPolicyVersion"`
	AppProtectionMode       string `json:"appProtectionMode"`
	WorkloadIsolated        bool   `json:"workloadIsolated"`
	HealthState             string `json:"healthState"`
	DegradeReason           string `json:"degradeReason,omitempty"`
	BudgetExceededCount     uint64 `json:"budgetExceededCount"`
	PolicyIntegrityTampered bool   `json:"policyIntegrityTampered"`
	TotalEvaluations        uint64 `json:"totalEvaluations"`
	TotalBlocks             uint64 `json:"totalBlocks"`
	StagedDumps             uint64 `json:"stagedDumps"`
	StagedDumpBytes         uint64 `json:"stagedDumpBytes"`
	DegradedCount           uint64 `json:"degradedCount,omitzero"`
}

type sharedRuntime struct {
	rt       wazero.Runtime
	compiled wazero.CompiledModule
}

// Compile the embedded Wasm module exactly once inside wazero's pure-Go Interpreter
// (never JIT/compiler, so zero PROT_EXEC mappings are ever created).
var getSharedRuntime = sync.OnceValues(func() (*sharedRuntime, error) {
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter())
	compiled, err := rt.CompileModule(ctx, embeddedWasm)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("compile embedded xdr_appsec_ffi.wasm: %w", err)
	}
	return &sharedRuntime{
		rt:       rt,
		compiled: compiled,
	}, nil
})

type wasmInstance struct {
	mod        api.Module
	handle     uint32
	abiVersion uint32
	verdictPtr uint32
	dumpIDPtr  uint32

	fnABIVersion           api.Function
	fnAlloc                api.Function
	fnFree                 api.Function
	fnLastLen              api.Function
	fnSetNowMS             api.Function
	fnInit                 api.Function
	fnApplyPolicyDSSE      api.Function
	fnSetWorkloadIsolation api.Function
	fnEvalTLV              api.Function
	fnStageClassDump       api.Function
	fnPopEventsJSONL       api.Function
	fnHealthJSON           api.Function
	fnFreeBuf              api.Function
	fnShutdown             api.Function
}

// nowClockMS returns the wall-clock Unix timestamp in milliseconds for Wasm clock sync.
var nowClockMS = func() int64 {
	return time.Now().UnixMilli()
}

func newWasmInstance(ctx context.Context, cfgBytes []byte) (*wasmInstance, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(cfgBytes) > maxWasmAllocBytes {
		return nil, fmt.Errorf("xdr wasmbridge: config size %d exceeds maximum %d bytes", len(cfgBytes), maxWasmAllocBytes)
	}

	shared, err := getSharedRuntime()
	if err != nil {
		return nil, err
	}

	mod, err := shared.rt.InstantiateModule(
		ctx,
		shared.compiled,
		wazero.NewModuleConfig().WithName(""),
	)
	if err != nil {
		return nil, fmt.Errorf("instantiate xdr_appsec_ffi.wasm: %w", err)
	}

	inst := &wasmInstance{
		mod:                    mod,
		fnABIVersion:           mod.ExportedFunction("xdr_rasp_abi_version"),
		fnAlloc:                mod.ExportedFunction("xdr_wasm_alloc"),
		fnFree:                 mod.ExportedFunction("xdr_wasm_free"),
		fnLastLen:              mod.ExportedFunction("xdr_rasp_last_len"),
		fnSetNowMS:             mod.ExportedFunction("xdr_wasm_set_now_ms"),
		fnInit:                 mod.ExportedFunction("xdr_rasp_init"),
		fnApplyPolicyDSSE:      mod.ExportedFunction("xdr_rasp_apply_policy_dsse"),
		fnSetWorkloadIsolation: mod.ExportedFunction("xdr_rasp_set_workload_isolation"),
		fnEvalTLV:              mod.ExportedFunction("xdr_rasp_eval_tlv"),
		fnStageClassDump:       mod.ExportedFunction("xdr_rasp_stage_class_dump"),
		fnPopEventsJSONL:       mod.ExportedFunction("xdr_rasp_pop_events_jsonl"),
		fnHealthJSON:           mod.ExportedFunction("xdr_rasp_health_json"),
		fnFreeBuf:              mod.ExportedFunction("xdr_rasp_free_buf"),
		fnShutdown:             mod.ExportedFunction("xdr_rasp_shutdown"),
	}

	if err := inst.validateExports(); err != nil {
		_ = mod.Close(ctx)
		return nil, err
	}

	// Inject current wall-clock Unix milliseconds before init so boot-time policy
	// verification and initial OCSF timestamps never fall back to the 1970 epoch.
	if err := inst.syncClock(ctx); err != nil {
		_ = mod.Close(ctx)
		return nil, err
	}

	abiRes, err := inst.fnABIVersion.Call(ctx)
	if err != nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("call xdr_rasp_abi_version: %w", err)
	}
	inst.abiVersion = uint32(abiRes[0])

	cfgPtr, _, err := inst.allocAndWrite(ctx, cfgBytes)
	if err != nil {
		_ = mod.Close(ctx)
		return nil, err
	}
	initRes, callErr := inst.fnInit.Call(ctx, uint64(cfgPtr), uint64(len(cfgBytes)))
	inst.freeBytes(ctx, cfgPtr, uint32(len(cfgBytes)))
	if callErr != nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("call xdr_rasp_init: %w", callErr)
	}
	inst.handle = uint32(initRes[0])
	if inst.handle == 0 {
		_ = mod.Close(ctx)
		return nil, errors.New("xdr_rasp_init returned null handle (invalid config)")
	}

	verdictPtr, _, err := inst.alloc(ctx, VerdictWireLen)
	if err != nil {
		_, _ = inst.fnShutdown.Call(ctx, uint64(inst.handle))
		_ = mod.Close(ctx)
		return nil, err
	}
	dumpIDPtr, _, err := inst.alloc(ctx, 64)
	if err != nil {
		inst.freeBytes(ctx, verdictPtr, VerdictWireLen)
		_, _ = inst.fnShutdown.Call(ctx, uint64(inst.handle))
		_ = mod.Close(ctx)
		return nil, err
	}
	inst.verdictPtr = verdictPtr
	inst.dumpIDPtr = dumpIDPtr

	return inst, nil
}

func (inst *wasmInstance) validateExports() error {
	required := map[string]api.Function{
		"xdr_rasp_abi_version":            inst.fnABIVersion,
		"xdr_wasm_alloc":                  inst.fnAlloc,
		"xdr_wasm_free":                   inst.fnFree,
		"xdr_rasp_last_len":               inst.fnLastLen,
		"xdr_rasp_init":                   inst.fnInit,
		"xdr_rasp_apply_policy_dsse":      inst.fnApplyPolicyDSSE,
		"xdr_rasp_set_workload_isolation": inst.fnSetWorkloadIsolation,
		"xdr_rasp_eval_tlv":               inst.fnEvalTLV,
		"xdr_rasp_stage_class_dump":       inst.fnStageClassDump,
		"xdr_rasp_pop_events_jsonl":       inst.fnPopEventsJSONL,
		"xdr_rasp_health_json":            inst.fnHealthJSON,
		"xdr_rasp_free_buf":               inst.fnFreeBuf,
		"xdr_rasp_shutdown":               inst.fnShutdown,
	}
	for name, fn := range required {
		if fn == nil {
			return fmt.Errorf("missing required wasm export %q", name)
		}
	}
	if inst.mod.Memory() == nil {
		return errors.New("wasm module does not export linear memory")
	}
	return nil
}

func (inst *wasmInstance) close(ctx context.Context) error {
	if inst == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if inst.verdictPtr != 0 {
		inst.freeBytes(ctx, inst.verdictPtr, VerdictWireLen)
		inst.verdictPtr = 0
	}
	if inst.dumpIDPtr != 0 {
		inst.freeBytes(ctx, inst.dumpIDPtr, 64)
		inst.dumpIDPtr = 0
	}
	if inst.handle != 0 {
		_, _ = inst.fnShutdown.Call(ctx, uint64(inst.handle))
		inst.handle = 0
	}
	if inst.mod != nil {
		return inst.mod.Close(ctx)
	}
	return nil
}

func (inst *wasmInstance) alloc(ctx context.Context, size uint32) (uint32, bool, error) {
	if size == 0 {
		return 0, false, nil
	}
	if size > maxWasmAllocBytes {
		return 0, false, fmt.Errorf("xdr wasmbridge: allocation size %d exceeds maximum %d bytes", size, maxWasmAllocBytes)
	}
	res, err := inst.fnAlloc.Call(ctx, uint64(size))
	if err != nil {
		return 0, true, fmt.Errorf("call xdr_wasm_alloc(%d): %w", size, err)
	}
	ptr := uint32(res[0])
	if ptr == 0 {
		return 0, true, fmt.Errorf("xdr_wasm_alloc(%d) returned null", size)
	}
	return ptr, false, nil
}

func (inst *wasmInstance) allocAndWrite(ctx context.Context, data []byte) (uint32, bool, error) {
	if len(data) == 0 {
		return 0, false, nil
	}
	if len(data) > maxWasmAllocBytes {
		return 0, false, fmt.Errorf("xdr wasmbridge: payload size %d exceeds maximum %d bytes", len(data), maxWasmAllocBytes)
	}
	size := uint32(len(data))
	ptr, trapped, err := inst.alloc(ctx, size)
	if err != nil {
		return 0, trapped, err
	}
	if !inst.mod.Memory().Write(ptr, data) {
		inst.freeBytes(ctx, ptr, size)
		return 0, true, fmt.Errorf("write %d bytes into wasm linear memory at %#x failed", len(data), ptr)
	}
	return ptr, false, nil
}

func (inst *wasmInstance) freeBytes(ctx context.Context, ptr, size uint32) {
	if ptr == 0 || size == 0 {
		return
	}
	_, _ = inst.fnFree.Call(ctx, uint64(ptr), uint64(size))
}

func (inst *wasmInstance) readOwnedBuf(ctx context.Context, ptr uint32) ([]byte, bool, error) {
	lenRes, err := inst.fnLastLen.Call(ctx)
	if err != nil {
		return nil, true, fmt.Errorf("call xdr_rasp_last_len: %w", err)
	}
	length := uint32(lenRes[0])
	if ptr == 0 || length == 0 {
		if ptr != 0 {
			_, _ = inst.fnFreeBuf.Call(ctx, uint64(ptr), uint64(length))
		}
		return nil, false, nil
	}
	defer func() {
		_, _ = inst.fnFreeBuf.Call(ctx, uint64(ptr), uint64(length))
	}()

	view, ok := inst.mod.Memory().Read(ptr, length)
	if !ok {
		return nil, true, fmt.Errorf("read %d bytes from wasm memory at %#x failed", length, ptr)
	}
	return bytes.Clone(view), false, nil
}

func (inst *wasmInstance) syncClock(ctx context.Context) error {
	if inst == nil || inst.fnSetNowMS == nil {
		return nil
	}
	if _, err := inst.fnSetNowMS.Call(ctx, uint64(nowClockMS())); err != nil {
		return fmt.Errorf("call xdr_wasm_set_now_ms: %w", err)
	}
	return nil
}

func (inst *wasmInstance) applyPolicyDSSE(ctx context.Context, dsseJSON, trustOverrideJSON []byte) (bool, error) {
	if err := inst.syncClock(ctx); err != nil {
		return true, err
	}
	dssePtr, trapped, err := inst.allocAndWrite(ctx, dsseJSON)
	if err != nil {
		return trapped, err
	}
	defer inst.freeBytes(ctx, dssePtr, uint32(len(dsseJSON)))

	var trustPtr uint32
	if len(trustOverrideJSON) > 0 {
		trustPtr, trapped, err = inst.allocAndWrite(ctx, trustOverrideJSON)
		if err != nil {
			return trapped, err
		}
		defer inst.freeBytes(ctx, trustPtr, uint32(len(trustOverrideJSON)))
	}

	res, err := inst.fnApplyPolicyDSSE.Call(
		ctx,
		uint64(inst.handle),
		uint64(dssePtr),
		uint64(len(dsseJSON)),
		uint64(trustPtr),
		uint64(len(trustOverrideJSON)),
	)
	if err != nil {
		return true, fmt.Errorf("call xdr_rasp_apply_policy_dsse: %w", err)
	}
	code := int32(res[0])
	switch code {
	case 0:
		return false, nil
	case -1:
		return false, errors.New("xdr_rasp_apply_policy_dsse rejected invalid arguments (-1)")
	case -2:
		return false, errors.New("xdr_rasp_apply_policy_dsse rejected signature, scope, version rollback, or policy (-2)")
	default:
		return true, fmt.Errorf("xdr_rasp_apply_policy_dsse failed with code %d", code)
	}
}

func (inst *wasmInstance) setWorkloadIsolation(ctx context.Context, isolated bool) (bool, error) {
	var flag uint64
	if isolated {
		flag = 1
	}
	res, err := inst.fnSetWorkloadIsolation.Call(ctx, uint64(inst.handle), flag)
	if err != nil {
		return true, fmt.Errorf("call xdr_rasp_set_workload_isolation: %w", err)
	}
	if code := int32(res[0]); code != 0 {
		return true, fmt.Errorf("xdr_rasp_set_workload_isolation failed with code %d", code)
	}
	return false, nil
}

func (inst *wasmInstance) evalTLV(ctx context.Context, frame []byte) (raspctx.Verdict, bool, error) {
	if err := inst.syncClock(ctx); err != nil {
		return raspctx.Verdict{}, true, err
	}
	framePtr, trapped, err := inst.allocAndWrite(ctx, frame)
	if err != nil {
		return raspctx.Verdict{}, trapped, err
	}
	defer inst.freeBytes(ctx, framePtr, uint32(len(frame)))

	res, err := inst.fnEvalTLV.Call(
		ctx,
		uint64(inst.handle),
		uint64(framePtr),
		uint64(len(frame)),
		uint64(inst.verdictPtr),
	)
	if err != nil {
		return raspctx.Verdict{}, true, fmt.Errorf("call xdr_rasp_eval_tlv: %w", err)
	}
	if code := int32(res[0]); code != 0 {
		return raspctx.Verdict{}, true, fmt.Errorf("xdr_rasp_eval_tlv failed with code %d", code)
	}

	raw, ok := inst.mod.Memory().Read(inst.verdictPtr, VerdictWireLen)
	if !ok {
		return raspctx.Verdict{}, true, errors.New("read 64-byte verdict wire from wasm memory failed")
	}
	verdict, err := DecodeVerdict(raw)
	if err != nil {
		return raspctx.Verdict{}, true, err
	}
	return verdict, false, nil
}

func (inst *wasmInstance) stageDump(ctx context.Context, label string, data []byte) (string, bool, error) {
	labelBytes := []byte(strings.ToValidUTF8(label, "\uFFFD"))
	labelPtr, trapped, err := inst.allocAndWrite(ctx, labelBytes)
	if err != nil {
		return "", trapped, err
	}
	defer inst.freeBytes(ctx, labelPtr, uint32(len(labelBytes)))

	dataPtr, trapped, err := inst.allocAndWrite(ctx, data)
	if err != nil {
		return "", trapped, err
	}
	defer inst.freeBytes(ctx, dataPtr, uint32(len(data)))

	res, err := inst.fnStageClassDump.Call(
		ctx,
		uint64(inst.handle),
		uint64(labelPtr),
		uint64(len(labelBytes)),
		uint64(dataPtr),
		uint64(len(data)),
		uint64(inst.dumpIDPtr),
		64,
	)
	if err != nil {
		return "", true, fmt.Errorf("call xdr_rasp_stage_class_dump: %w", err)
	}
	n := int32(res[0])
	if n != 64 {
		return "", n < -2, fmt.Errorf("xdr_rasp_stage_class_dump failed with code %d", n)
	}
	raw, ok := inst.mod.Memory().Read(inst.dumpIDPtr, 64)
	if !ok {
		return "", true, errors.New("read staged dump id from wasm memory failed")
	}
	return string(bytes.Clone(raw)), false, nil
}

func (inst *wasmInstance) popEventsJSONL(ctx context.Context, maxEvents uint32) (string, bool, error) {
	res, err := inst.fnPopEventsJSONL.Call(ctx, uint64(inst.handle), uint64(maxEvents), 0)
	if err != nil {
		return "", true, fmt.Errorf("call xdr_rasp_pop_events_jsonl: %w", err)
	}
	buf, trapped, err := inst.readOwnedBuf(ctx, uint32(res[0]))
	if err != nil {
		return "", trapped, err
	}
	return string(buf), false, nil
}

func (inst *wasmInstance) health(ctx context.Context) (HealthSnapshot, bool, error) {
	res, err := inst.fnHealthJSON.Call(ctx, uint64(inst.handle), 0)
	if err != nil {
		return HealthSnapshot{}, true, fmt.Errorf("call xdr_rasp_health_json: %w", err)
	}
	raw, trapped, err := inst.readOwnedBuf(ctx, uint32(res[0]))
	if err != nil {
		return HealthSnapshot{}, trapped, err
	}
	var snap HealthSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return HealthSnapshot{}, true, fmt.Errorf("unmarshal health json: %w", err)
	}
	return snap, false, nil
}

// Bridge owns a bounded pool of wazero Interpreter module instances and broadcasts
// policy updates and workload isolation state across all pool slots while executing
// concurrent request/sink evaluations in parallel.
type Bridge struct {
	cfgBytes       []byte
	poolSize       int
	abiVersion     uint32
	agentID        string
	hostname       string
	serviceName    string
	serviceVersion string
	upstreamMode   string

	// stateMu coordinates pool-wide control operations (Lock) vs concurrent
	// single-instance evaluations (RLock + pool channel checkout).
	stateMu          sync.RWMutex
	closed           bool
	pool             chan *wasmInstance
	latestPolicyDSSE []byte
	latestTrustState []byte
	workloadIsolated bool

	degradedCount  atomic.Uint64
	policyTampered atomic.Bool
}

// New instantiates a pool of isolated xdr_appsec_ffi.wasm runtimes in Interpreter mode.
func New(ctx context.Context, cfg Config) (*Bridge, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	poolSize := cfg.PoolSize
	if poolSize <= 0 {
		poolSize = min(max(runtime.NumCPU(), 2), 4)
	}

	normalizedCfg := cfg
	normalizedCfg.RuntimeKind = cmp.Or(normalizedCfg.RuntimeKind, "golang")
	normalizedCfg.RuntimeVersion = cmp.Or(normalizedCfg.RuntimeVersion, runtime.Version())
	// Keep events in the in-process Wasm outbox so Go's pure-Go transport drains via PopEventsJSONL.
	normalizedCfg.DataSink = cmp.Or(normalizedCfg.DataSink, "none")

	// Resolve hostname: explicit Config.Hostname -> XDR_HOSTNAME -> os.Hostname() (R1-LOW-01).
	if host := sanitizeHostname(normalizedCfg.Hostname); host != "" {
		normalizedCfg.Hostname = host
	} else if envHost := sanitizeHostname(os.Getenv("XDR_HOSTNAME")); envHost != "" {
		normalizedCfg.Hostname = envHost
	} else if h, err := os.Hostname(); err == nil {
		if sysHost := sanitizeHostname(h); sysHost != "" {
			normalizedCfg.Hostname = sysHost
		}
	}

	// wazero executes inside a pure wasm32 sandbox without host std::env, so bridge
	// XDR_TRUSTED_PROXIES and XDR_GROUP explicitly into RaspConfig JSON.
	if strings.TrimSpace(normalizedCfg.TrustedProxies) == "" {
		normalizedCfg.TrustedProxies = os.Getenv("XDR_TRUSTED_PROXIES")
	}
	if len(normalizedCfg.Labels) > 0 {
		normalizedCfg.Labels = maps.Clone(normalizedCfg.Labels)
	}
	groupKeyCount := 0
	groupKey := ""
	for k := range normalizedCfg.Labels {
		if isGroupLabelKey(k) {
			groupKeyCount++
			groupKey = k
		}
	}
	// Pass raw group value without trimming so Rust fails closed on invalid chars/whitespace.
	if rawGroup := cmp.Or(normalizedCfg.Group, os.Getenv("XDR_GROUP")); rawGroup != "" {
		switch {
		case groupKeyCount == 0:
			if normalizedCfg.Labels == nil {
				normalizedCfg.Labels = make(map[string]string, 1)
			}
			normalizedCfg.Labels["group"] = rawGroup
		case groupKeyCount == 1 && strings.EqualFold(groupKey, "group") && normalizedCfg.Labels[groupKey] == "":
			delete(normalizedCfg.Labels, groupKey)
			normalizedCfg.Labels["group"] = rawGroup
		}
	}

	cfgBytes, err := json.Marshal(normalizedCfg)
	if err != nil {
		return nil, fmt.Errorf("marshal rasp config: %w", err)
	}
	if len(cfgBytes) > maxWasmAllocBytes {
		return nil, fmt.Errorf("xdr wasmbridge: marshaled config size %d exceeds maximum %d bytes", len(cfgBytes), maxWasmAllocBytes)
	}

	pool := make(chan *wasmInstance, poolSize)
	created := make([]*wasmInstance, 0, poolSize)
	for range poolSize {
		inst, err := newWasmInstance(ctx, cfgBytes)
		if err != nil {
			for _, prev := range created {
				_ = prev.close(ctx)
			}
			return nil, err
		}
		created = append(created, inst)
		pool <- inst
	}

	return &Bridge{
		cfgBytes:       cfgBytes,
		poolSize:       poolSize,
		abiVersion:     created[0].abiVersion,
		agentID:        strings.TrimSpace(normalizedCfg.AgentID),
		hostname:       strings.TrimSpace(normalizedCfg.Hostname),
		serviceName:    strings.TrimSpace(normalizedCfg.ServiceName),
		serviceVersion: strings.TrimSpace(normalizedCfg.ServiceVersion),
		upstreamMode:   strings.TrimSpace(normalizedCfg.UpstreamMode),
		pool:           pool,
	}, nil
}

// isGroupLabelKey matches case-insensitive "group" keys including dirty keys with
// surrounding whitespace or ASCII control characters (mirroring Rust's is_group_label_key).
func isGroupLabelKey(k string) bool {
	if strings.EqualFold(k, "group") || strings.EqualFold(strings.TrimSpace(k), "group") {
		return true
	}
	var b strings.Builder
	for _, r := range k {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.EqualFold(strings.TrimSpace(b.String()), "group")
}

// ABIVersion returns the ABI version reported by xdr_rasp_abi_version.
func (b *Bridge) ABIVersion() uint32 {
	return b.abiVersion
}

// PoolSize returns the number of pooled wazero Interpreter instances.
func (b *Bridge) PoolSize() int {
	return b.poolSize
}

// DegradedCount returns how many times a trapped Wasm instance was replaced.
func (b *Bridge) DegradedCount() uint64 {
	return b.degradedCount.Load()
}

// SetPolicyIntegrityTampered records static DSSE policy integrity tampering detected by the host transport.
func (b *Bridge) SetPolicyIntegrityTampered(tampered bool) {
	b.policyTampered.Store(tampered)
}

func (b *Bridge) drainAllLocked() []*wasmInstance {
	instances := make([]*wasmInstance, b.poolSize)
	for i := range b.poolSize {
		instances[i] = <-b.pool
	}
	return instances
}

func (b *Bridge) returnAllLocked(instances []*wasmInstance) {
	for _, inst := range instances {
		b.pool <- inst
	}
}

// recreateInstanceLocked replaces a nil or trapped instance and replays the active
// DSSE policy, trust state, and workload isolation flag. Caller must hold stateMu.RLock or Lock.
func (b *Bridge) recreateInstanceLocked(old *wasmInstance, countDegraded bool) *wasmInstance {
	if countDegraded {
		b.degradedCount.Add(1)
	}
	if old != nil {
		_ = old.close(context.Background())
	}
	fresh, err := newWasmInstance(context.Background(), b.cfgBytes)
	if err != nil {
		return nil
	}
	if len(b.latestPolicyDSSE) > 0 {
		if _, err := fresh.applyPolicyDSSE(context.Background(), b.latestPolicyDSSE, b.latestTrustState); err != nil {
			_ = fresh.close(context.Background())
			return nil
		}
	}
	if b.workloadIsolated {
		if _, err := fresh.setWorkloadIsolation(context.Background(), true); err != nil {
			_ = fresh.close(context.Background())
			return nil
		}
	}
	return fresh
}

// Close shuts down every pooled Wasm RaspHandle and releases all linear memory.
func (b *Bridge) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.stateMu.Lock()
	defer b.stateMu.Unlock()

	if b.closed {
		return nil
	}
	b.closed = true

	instances := b.drainAllLocked()
	var errs []error
	for _, inst := range instances {
		if err := inst.close(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ApplyPolicyDSSE verifies and hot-applies a CNCF DSSE v1 Ed25519 signed app_policy bundle
// across all pooled Wasm instances. trustOverrideJSON may be nil/empty to use the pinned TrustState.
func (b *Bridge) ApplyPolicyDSSE(ctx context.Context, dsseJSON, trustOverrideJSON []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(dsseJSON) == 0 {
		return errors.New("xdr wasmbridge: empty dsse policy json")
	}
	if len(dsseJSON) > maxWasmAllocBytes {
		return fmt.Errorf("xdr wasmbridge: dsse policy size %d exceeds maximum %d bytes", len(dsseJSON), maxWasmAllocBytes)
	}
	if len(trustOverrideJSON) > maxWasmAllocBytes {
		return fmt.Errorf("xdr wasmbridge: trust state size %d exceeds maximum %d bytes", len(trustOverrideJSON), maxWasmAllocBytes)
	}

	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.closed {
		return ErrBridgeClosed
	}

	instances := b.drainAllLocked()
	defer b.returnAllLocked(instances)

	// Verify and apply on slot 0 first so rejected/tampered/rollback bundles never mutate any slot.
	if instances[0] == nil {
		instances[0] = b.recreateInstanceLocked(nil, false)
		if instances[0] == nil {
			return errors.New("xdr wasmbridge: unable to initialize wasm instance for policy update")
		}
	}
	trapped, err := instances[0].applyPolicyDSSE(ctx, dsseJSON, trustOverrideJSON)
	if err != nil {
		if trapped {
			instances[0] = b.recreateInstanceLocked(instances[0], true)
		}
		return err
	}

	// Commit desired state so any instance needing recreation replays the accepted policy.
	b.latestPolicyDSSE = bytes.Clone(dsseJSON)
	if len(trustOverrideJSON) > 0 {
		b.latestTrustState = bytes.Clone(trustOverrideJSON)
	}
	b.policyTampered.Store(false)

	// Broadcast the verified policy to every remaining slot in the pool.
	for i := 1; i < len(instances); i++ {
		if instances[i] == nil {
			instances[i] = b.recreateInstanceLocked(nil, false)
			continue
		}
		trapped, err := instances[i].applyPolicyDSSE(ctx, dsseJSON, trustOverrideJSON)
		if err != nil {
			instances[i] = b.recreateInstanceLocked(instances[i], trapped)
		}
	}

	return nil
}

// SetWorkloadIsolation broadcasts HTTP 503 workload circuit isolation across all pooled instances.
func (b *Bridge) SetWorkloadIsolation(ctx context.Context, isolated bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.closed {
		return ErrBridgeClosed
	}

	instances := b.drainAllLocked()
	defer b.returnAllLocked(instances)

	b.workloadIsolated = isolated
	var errs []error
	for i, inst := range instances {
		if inst == nil {
			instances[i] = b.recreateInstanceLocked(nil, false)
			if instances[i] == nil {
				errs = append(errs, errors.New("xdr wasmbridge: failed to recreate instance for workload isolation"))
			}
			continue
		}
		trapped, err := inst.setWorkloadIsolation(ctx, isolated)
		if err != nil {
			instances[i] = b.recreateInstanceLocked(inst, trapped)
			if instances[i] == nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// EvalTLV evaluates an encoded XDRB binary TLV frame and decodes the 64-byte XDRV VerdictWire.
func (b *Bridge) EvalTLV(ctx context.Context, frame []byte) (raspctx.Verdict, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(frame) > maxWasmAllocBytes {
		return raspctx.Verdict{}, fmt.Errorf("xdr wasmbridge: tlv frame size %d exceeds maximum %d bytes", len(frame), maxWasmAllocBytes)
	}

	b.stateMu.RLock()
	defer b.stateMu.RUnlock()
	if b.closed {
		return raspctx.Verdict{}, ErrBridgeClosed
	}

	var inst *wasmInstance
	select {
	case inst = <-b.pool:
	case <-ctx.Done():
		return raspctx.Verdict{}, ctx.Err()
	}

	if inst == nil {
		inst = b.recreateInstanceLocked(nil, false)
		if inst == nil {
			b.pool <- nil
			return raspctx.Verdict{}, errors.New("xdr wasmbridge: failed to allocate wasm instance")
		}
	}

	verdict, trapped, err := inst.evalTLV(ctx, frame)
	if trapped {
		inst = b.recreateInstanceLocked(inst, true)
	}
	b.pool <- inst
	return verdict, err
}

// CheckEntry evaluates HTTP/RPC request-entry virtual patches and workload circuit isolation.
func (b *Bridge) CheckEntry(ctx context.Context, scope *raspctx.RequestScope) (raspctx.Verdict, error) {
	frame := EncodeCheckEntryFrame(scope)
	return b.EvalTLV(ctx, frame)
}

// EvalSQL evaluates a Path A SQL sink frame inside the Wasm multi-dialect lexer.
func (b *Bridge) EvalSQL(
	ctx context.Context,
	scope *raspctx.RequestScope,
	dialect raspctx.SQLDialect,
	query string,
	parameterized bool,
) (raspctx.Verdict, error) {
	frame := EncodeSQLFrame(scope, dialect, query, parameterized)
	return b.EvalTLV(ctx, frame)
}

// EvalCommand evaluates a Path A OS command / argv[] execution frame.
func (b *Bridge) EvalCommand(
	ctx context.Context,
	scope *raspctx.RequestScope,
	program string,
	args []string,
	viaShell bool,
) (raspctx.Verdict, error) {
	frame := EncodeCommandFrame(scope, program, args, viaShell)
	return b.EvalTLV(ctx, frame)
}

// EvalFileAccess evaluates a Path A filesystem open/read/write or Zip-Slip frame.
func (b *Bridge) EvalFileAccess(
	ctx context.Context,
	scope *raspctx.RequestScope,
	path string,
	write bool,
	archiveRoot string,
) (raspctx.Verdict, error) {
	frame := EncodeFileAccessFrame(scope, path, write, archiveRoot)
	return b.EvalTLV(ctx, frame)
}

// EvalSSRF evaluates a Path A post-DNS SSRF target frame.
func (b *Bridge) EvalSSRF(
	ctx context.Context,
	scope *raspctx.RequestScope,
	hostOrURL string,
	resolvedIPs []string,
	port uint16,
) (raspctx.Verdict, error) {
	frame := EncodeSSRFFrame(scope, hostOrURL, resolvedIPs, port)
	return b.EvalTLV(ctx, frame)
}

// ReportVMDetection submits a Path B Go-native detector report for policy adjudication & OCSF telemetry.
func (b *Bridge) ReportVMDetection(
	ctx context.Context,
	scope *raspctx.RequestScope,
	report raspctx.VMDetectionReport,
) (raspctx.Verdict, error) {
	frame := EncodeVMReportFrame(scope, report)
	return b.EvalTLV(ctx, frame)
}

// StageDump stages an in-memory forensic artifact/dump and returns its 64-char SHA-256 hex ID.
func (b *Bridge) StageDump(ctx context.Context, label string, data []byte) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(label) > maxWasmAllocBytes {
		return "", fmt.Errorf("xdr wasmbridge: dump label size %d exceeds maximum %d bytes", len(label), maxWasmAllocBytes)
	}
	if len(data) > maxWasmAllocBytes {
		return "", fmt.Errorf("xdr wasmbridge: dump data size %d exceeds maximum %d bytes", len(data), maxWasmAllocBytes)
	}

	b.stateMu.RLock()
	defer b.stateMu.RUnlock()
	if b.closed {
		return "", ErrBridgeClosed
	}

	var inst *wasmInstance
	select {
	case inst = <-b.pool:
	case <-ctx.Done():
		return "", ctx.Err()
	}

	if inst == nil {
		inst = b.recreateInstanceLocked(nil, false)
		if inst == nil {
			b.pool <- nil
			return "", errors.New("xdr wasmbridge: failed to allocate wasm instance")
		}
	}

	dumpID, trapped, err := inst.stageDump(ctx, label, data)
	if trapped {
		inst = b.recreateInstanceLocked(inst, true)
	}
	b.pool <- inst
	return dumpID, err
}

// PopEventsJSONL drains up to maxEvents standard OCSF JSONL records across all pooled Wasm outboxes.
func (b *Bridge) PopEventsJSONL(ctx context.Context, maxEvents uint32) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if maxEvents == 0 {
		return "", nil
	}

	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.closed {
		return "", ErrBridgeClosed
	}

	instances := b.drainAllLocked()
	defer b.returnAllLocked(instances)

	remaining := maxEvents
	var lines []string
	var errs []error
	for i, inst := range instances {
		if remaining == 0 {
			break
		}
		if inst == nil {
			continue
		}
		chunk, trapped, err := inst.popEventsJSONL(ctx, remaining)
		if err != nil {
			if trapped {
				instances[i] = b.recreateInstanceLocked(inst, true)
			}
			errs = append(errs, err)
			continue
		}
		trimmed := strings.TrimSpace(chunk)
		if trimmed == "" {
			continue
		}
		for line := range strings.SplitSeq(trimmed, "\n") {
			if s := strings.TrimSpace(line); s != "" {
				lines = append(lines, s)
				if remaining > 0 {
					remaining--
				}
			}
		}
	}

	if len(lines) == 0 && len(errs) > 0 {
		return "", errors.Join(errs...)
	}
	return strings.Join(lines, "\n"), nil
}

// HealthJSON returns the JSON-encoded health snapshot aggregated across all pooled instances.
func (b *Bridge) HealthJSON(ctx context.Context) ([]byte, error) {
	snap, err := b.Health(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("marshal health snapshot: %w", err)
	}
	return raw, nil
}

// Health queries and aggregates health snapshots across all pooled instances.
func (b *Bridge) Health(ctx context.Context) (HealthSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.closed {
		return HealthSnapshot{}, ErrBridgeClosed
	}

	instances := b.drainAllLocked()
	defer b.returnAllLocked(instances)

	var (
		agg          HealthSnapshot
		gotBase      bool
		wasmDegraded bool
		firstErr     error
	)
	for i, inst := range instances {
		if inst == nil {
			instances[i] = b.recreateInstanceLocked(nil, false)
			inst = instances[i]
			if inst == nil {
				continue
			}
		}
		snap, trapped, err := inst.health(ctx)
		if err != nil {
			if trapped {
				instances[i] = b.recreateInstanceLocked(inst, true)
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !gotBase {
			agg.AppliedAppPolicyVersion = snap.AppliedAppPolicyVersion
			agg.AppProtectionMode = snap.AppProtectionMode
			agg.WorkloadIsolated = snap.WorkloadIsolated
			gotBase = true
		} else {
			agg.AppliedAppPolicyVersion = max(agg.AppliedAppPolicyVersion, snap.AppliedAppPolicyVersion)
			agg.WorkloadIsolated = agg.WorkloadIsolated || snap.WorkloadIsolated
		}
		if snap.HealthState == "degraded" || snap.DegradeReason != "" {
			wasmDegraded = true
		}
		if agg.DegradeReason == "" && snap.DegradeReason != "" {
			agg.DegradeReason = snap.DegradeReason
		}
		agg.BudgetExceededCount += snap.BudgetExceededCount
		agg.PolicyIntegrityTampered = agg.PolicyIntegrityTampered || snap.PolicyIntegrityTampered
		agg.TotalEvaluations += snap.TotalEvaluations
		agg.TotalBlocks += snap.TotalBlocks
		agg.StagedDumps += snap.StagedDumps
		agg.StagedDumpBytes += snap.StagedDumpBytes
	}

	if !gotBase {
		if firstErr != nil {
			return HealthSnapshot{}, firstErr
		}
		return HealthSnapshot{}, errors.New("xdr wasmbridge: no healthy wasm instances available")
	}

	if b.policyTampered.Load() {
		agg.PolicyIntegrityTampered = true
	}
	agg.DegradedCount = b.degradedCount.Load()
	if wasmDegraded || agg.DegradeReason != "" || agg.BudgetExceededCount > 0 || agg.PolicyIntegrityTampered || agg.DegradedCount > 0 {
		agg.HealthState = "degraded"
	} else {
		agg.HealthState = "active"
	}
	return agg, nil
}

func sanitizeHostname(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := range len(raw) {
		if raw[i] >= 0x20 && raw[i] != 0x7f {
			b.WriteByte(raw[i])
		}
	}
	return strings.TrimSpace(b.String())
}

// ============================================================================
// Compact Zero-JSON Binary TLV Codec (XDRB / XDRV)
// ============================================================================

type tlvWriter struct {
	buf   []byte
	count uint16
}

func newTLVWriter(kind FrameKind, flags uint16) *tlvWriter {
	buf := make([]byte, WireHeaderLen, 160)
	copy(buf[0:4], WireMagic)
	buf[4] = WireVersion
	buf[5] = uint8(kind)
	binary.BigEndian.PutUint16(buf[6:8], flags)
	binary.BigEndian.PutUint16(buf[8:10], 0)
	return &tlvWriter{buf: buf}
}

func (w *tlvWriter) pushBytes(tag uint8, val []byte) {
	if w.count == ^uint16(0) || len(val) > maxWasmAllocBytes {
		return
	}
	w.count++
	w.buf = append(w.buf, tag)
	w.buf = binary.BigEndian.AppendUint32(w.buf, uint32(len(val)))
	w.buf = append(w.buf, val...)
}

func (w *tlvWriter) pushString(tag uint8, val string) {
	if w.count == ^uint16(0) {
		return
	}
	// Sanitize invalid UTF-8 sequences so malformed client headers/queries/paths
	// can never fail Wasm TLV UTF-8 decoding and bypass circuit isolation or sinks.
	val = strings.ToValidUTF8(val, "\uFFFD")
	if len(val) > maxWasmAllocBytes {
		val = strings.ToValidUTF8(val[:maxWasmAllocBytes], "\uFFFD")
	}
	w.count++
	w.buf = append(w.buf, tag)
	w.buf = binary.BigEndian.AppendUint32(w.buf, uint32(len(val)))
	w.buf = append(w.buf, val...)
}

func (w *tlvWriter) pushStringNonEmpty(tag uint8, val string) {
	if val != "" {
		w.pushString(tag, val)
	}
}

func (w *tlvWriter) pushRequest(scope *raspctx.RequestScope) {
	if scope == nil {
		return
	}
	w.pushStringNonEmpty(TagRequestID, scope.RequestID)
	w.pushStringNonEmpty(TagTraceID, scope.TraceID)
	w.pushStringNonEmpty(TagSpanID, scope.SpanID)
	w.pushStringNonEmpty(TagClientIP, scope.ClientIP)
	w.pushStringNonEmpty(TagPeerIP, scope.PeerIP)
	if scope.ClientIPTrust > 0 {
		w.pushBytes(TagClientIPTrust, []byte{scope.ClientIPTrust})
	}
	w.pushStringNonEmpty(TagMethod, scope.Method)
	w.pushStringNonEmpty(TagPath, scope.Path)
	w.pushStringNonEmpty(TagRoute, scope.Route)
	w.pushStringNonEmpty(TagUserID, scope.UserID)
	w.pushStringNonEmpty(TagQuery, scope.Query)
	for _, p := range scope.ParamValues {
		w.pushString(TagParamValue, p)
	}
	for _, h := range raspctx.BoundHeaders(scope.Headers) {
		w.pushString(TagHeaderKV, h.Name+":"+h.Value)
	}
}

func (w *tlvWriter) finish() []byte {
	binary.BigEndian.PutUint16(w.buf[8:10], w.count)
	return w.buf
}

// EncodeCheckEntryFrame encodes a CheckEntry TLV frame.
func EncodeCheckEntryFrame(scope *raspctx.RequestScope) []byte {
	w := newTLVWriter(FrameKindCheckEntry, 0)
	w.pushRequest(scope)
	return w.finish()
}

// EncodeSQLFrame encodes a Path A SQL EvalLexicalSink TLV frame.
func EncodeSQLFrame(
	scope *raspctx.RequestScope,
	dialect raspctx.SQLDialect,
	query string,
	parameterized bool,
) []byte {
	w := newTLVWriter(FrameKindEvalLexicalSink, 0)
	w.pushRequest(scope)
	w.pushBytes(TagSinkKind, []byte{uint8(SinkKindSQL)})
	w.pushBytes(TagDialect, []byte{uint8(dialect)})
	var flags uint8
	if parameterized {
		flags = SinkFlagPrimaryBit
	}
	w.pushBytes(TagSinkFlags, []byte{flags})
	w.pushString(TagTargetPrimary, query)
	return w.finish()
}

// EncodeCommandFrame encodes a Path A CommandExec EvalLexicalSink TLV frame.
func EncodeCommandFrame(
	scope *raspctx.RequestScope,
	program string,
	args []string,
	viaShell bool,
) []byte {
	w := newTLVWriter(FrameKindEvalLexicalSink, 0)
	w.pushRequest(scope)
	w.pushBytes(TagSinkKind, []byte{uint8(SinkKindCommandExec)})
	var flags uint8
	if viaShell {
		flags = SinkFlagPrimaryBit
	}
	w.pushBytes(TagSinkFlags, []byte{flags})
	w.pushString(TagTargetPrimary, program)
	for _, arg := range args {
		w.pushString(TagTargetSecondary, arg)
	}
	return w.finish()
}

// EncodeFileAccessFrame encodes a Path A FileAccess EvalLexicalSink TLV frame.
func EncodeFileAccessFrame(
	scope *raspctx.RequestScope,
	path string,
	write bool,
	archiveRoot string,
) []byte {
	w := newTLVWriter(FrameKindEvalLexicalSink, 0)
	w.pushRequest(scope)
	w.pushBytes(TagSinkKind, []byte{uint8(SinkKindFileAccess)})
	var flags uint8
	if write {
		flags = SinkFlagPrimaryBit
	}
	w.pushBytes(TagSinkFlags, []byte{flags})
	w.pushString(TagTargetPrimary, path)
	if archiveRoot != "" {
		w.pushString(TagTargetSecondary, archiveRoot)
	}
	return w.finish()
}

// EncodeSSRFFrame encodes a Path A SsrfConnect EvalLexicalSink TLV frame.
func EncodeSSRFFrame(
	scope *raspctx.RequestScope,
	hostOrURL string,
	resolvedIPs []string,
	port uint16,
) []byte {
	w := newTLVWriter(FrameKindEvalLexicalSink, 0)
	w.pushRequest(scope)
	w.pushBytes(TagSinkKind, []byte{uint8(SinkKindSSRFConnect)})
	w.pushString(TagTargetPrimary, hostOrURL)
	for _, ip := range resolvedIPs {
		w.pushString(TagTargetSecondary, ip)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	w.pushBytes(TagPortU16, portBuf[:])
	return w.finish()
}

// EncodeVMReportFrame encodes a Path B ReportVmDetection TLV frame.
func EncodeVMReportFrame(scope *raspctx.RequestScope, report raspctx.VMDetectionReport) []byte {
	w := newTLVWriter(FrameKindReportVMDetection, 0)
	w.pushRequest(scope)
	w.pushStringNonEmpty(TagVMRuntime, cmp.Or(report.Runtime, "golang"))
	w.pushStringNonEmpty(TagVMDetectorID, report.DetectorID)
	w.pushStringNonEmpty(TagVMCategory, report.Category)
	var hc uint8
	if report.HighConfidence {
		hc = 1
	}
	w.pushBytes(TagVMHighConfidence, []byte{hc})
	w.pushStringNonEmpty(TagVMSummary, report.Summary)
	w.pushStringNonEmpty(TagVMEvidence, report.Evidence)
	for _, frame := range report.StackFrames {
		w.pushString(TagVMStackFrame, frame)
	}
	w.pushStringNonEmpty(TagVMDumpID, report.DumpID)
	return w.finish()
}

// DecodeVerdict decodes the fixed 64-byte XDRV VerdictWire produced by xdr_rasp_eval_tlv.
func DecodeVerdict(buf []byte) (raspctx.Verdict, error) {
	if len(buf) != VerdictWireLen {
		return raspctx.Verdict{}, fmt.Errorf("invalid verdict wire length: expected %d, got %d", VerdictWireLen, len(buf))
	}
	if string(buf[0:4]) != VerdictMagic {
		return raspctx.Verdict{}, fmt.Errorf("invalid verdict wire magic: %q", string(buf[0:4]))
	}
	action := raspctx.VerdictAction(buf[4])
	if action > raspctx.VerdictFailOpenBudget {
		return raspctx.Verdict{}, fmt.Errorf("unknown verdict action: %d", buf[4])
	}
	return raspctx.Verdict{
		Action:     action,
		HTTPStatus: binary.BigEndian.Uint16(buf[5:7]),
		Flags:      buf[7],
		RuleID:     trimNULString(buf[8:36]),
		IOAID:      trimNULString(buf[36:56]),
		DetailCode: binary.BigEndian.Uint32(buf[56:60]),
		ClassUID:   binary.BigEndian.Uint32(buf[60:64]),
	}, nil
}

func trimNULString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

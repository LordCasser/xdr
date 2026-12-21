// Package rasp provides the public Go RASP runtime facade backed by the embedded
// zero-import xdr_appsec_ffi.wasm engine running inside wazero's pure-Go Interpreter
// (CGO_ENABLED=0, zero PROT_EXEC JIT pages).
package rasp

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"

	"xdr/planes/app/rasp-go/internal/wasmbridge"
	"xdr/planes/app/rasp-go/raspctx"
	"xdr/planes/app/rasp-go/sinks"
)

// Config configures the embedded Go RASP engine and optional pure-Go background transport.
type Config struct {
	AgentID                  string
	ServiceName              string
	ServiceVersion           string
	Hostname                 string
	UpstreamMode             string
	ControlMode              string
	TrustStateJSON           string
	InitialPolicyJSON        string
	AllowUnsignedLocalPolicy bool
	TrustedProxies           string
	Group                    string
	Labels                   map[string]string

	// Optional pure-Go background event exporter & static DSSE file watcher.
	JSONLPath            string
	OTLPHTTPEndpoint     string
	StaticPolicyDSSEPath string
	FlushInterval        time.Duration
	PollInterval         time.Duration
	HTTPClient           *http.Client
	OnTransportError     func(error)
}

// HealthSnapshot reports runtime policy, isolation, and evaluation telemetry counters.
type HealthSnapshot struct {
	AppliedAppPolicyVersion uint64
	AppProtectionMode       string
	WorkloadIsolated        bool
	HealthState             string
	DegradeReason           string
	BudgetExceededCount     uint64
	PolicyIntegrityTampered bool
	TotalEvaluations        uint64
	TotalBlocks             uint64
	StagedDumps             uint64
	StagedDumpBytes         uint64
	DegradedCount           uint64
}

// Engine is a thread-safe Go RASP runtime satisfying all raspctx, sinks, and detectors interfaces.
type Engine struct {
	bridge    *wasmbridge.Bridge
	transport *wasmbridge.Transport
}

var defaultEngine atomic.Pointer[Engine]

// SetDefault registers e as the process-wide default RASP engine and wires sinks.SetDefaultEvaluator.
func SetDefault(e *Engine) {
	defaultEngine.Store(e)
	if e == nil {
		sinks.SetDefaultEvaluator(nil)
		return
	}
	sinks.SetDefaultEvaluator(e)
}

// Default returns the process-wide default RASP engine, or nil if unset.
func Default() *Engine {
	return defaultEngine.Load()
}

// New initializes a new Engine running xdr_appsec_ffi.wasm inside wazero's Interpreter.
func New(ctx context.Context, cfg Config) (*Engine, error) {
	bridge, err := wasmbridge.New(ctx, wasmbridge.Config{
		AgentID:                  cfg.AgentID,
		ServiceName:              cfg.ServiceName,
		ServiceVersion:           cfg.ServiceVersion,
		Hostname:                 cfg.Hostname,
		UpstreamMode:             cfg.UpstreamMode,
		ControlMode:              cfg.ControlMode,
		TrustStateJSON:           cfg.TrustStateJSON,
		InitialPolicyJSON:        cfg.InitialPolicyJSON,
		AllowUnsignedLocalPolicy: cfg.AllowUnsignedLocalPolicy,
		TrustedProxies:           cfg.TrustedProxies,
		Group:                    cfg.Group,
		Labels:                   cfg.Labels,
	})
	if err != nil {
		return nil, err
	}

	var tr *wasmbridge.Transport
	if cfg.JSONLPath != "" || cfg.OTLPHTTPEndpoint != "" || cfg.StaticPolicyDSSEPath != "" {
		tr, err = wasmbridge.StartTransport(ctx, bridge, wasmbridge.TransportConfig{
			AgentID:              cfg.AgentID,
			Hostname:             cfg.Hostname,
			ServiceName:          cfg.ServiceName,
			ServiceVersion:       cfg.ServiceVersion,
			UpstreamMode:         cfg.UpstreamMode,
			JSONLPath:            cfg.JSONLPath,
			OTLPHTTPEndpoint:     cfg.OTLPHTTPEndpoint,
			StaticPolicyDSSEPath: cfg.StaticPolicyDSSEPath,
			FlushInterval:        cfg.FlushInterval,
			PollInterval:         cfg.PollInterval,
			HTTPClient:           cfg.HTTPClient,
			OnError:              cfg.OnTransportError,
		})
		if err != nil {
			_ = bridge.Close(ctx)
			return nil, err
		}
	}

	return &Engine{
		bridge:    bridge,
		transport: tr,
	}, nil
}

// Close flushes optional background transport workers and shuts down the embedded Wasm instance.
func (e *Engine) Close(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if e.transport != nil {
		_ = e.transport.Close(ctx)
	}
	return e.bridge.Close(ctx)
}

// ABIVersion returns the ABI version reported by the embedded Wasm module.
func (e *Engine) ABIVersion() uint32 {
	return e.bridge.ABIVersion()
}

// ApplyPolicyDSSE verifies and hot-applies a DSSE-signed app_policy bundle JSON.
func (e *Engine) ApplyPolicyDSSE(ctx context.Context, dsseJSON, trustOverrideJSON []byte) error {
	return e.bridge.ApplyPolicyDSSE(ctx, dsseJSON, trustOverrideJSON)
}

// SetWorkloadIsolation toggles HTTP 503 workload circuit isolation.
func (e *Engine) SetWorkloadIsolation(ctx context.Context, isolated bool) error {
	return e.bridge.SetWorkloadIsolation(ctx, isolated)
}

// CheckEntry evaluates HTTP/RPC request entry virtual patches and circuit isolation.
func (e *Engine) CheckEntry(ctx context.Context, scope *raspctx.RequestScope) (raspctx.Verdict, error) {
	return e.bridge.CheckEntry(ctx, scope)
}

// EvalSQL evaluates a SQL query on Path A.
func (e *Engine) EvalSQL(
	ctx context.Context,
	scope *raspctx.RequestScope,
	dialect raspctx.SQLDialect,
	query string,
	parameterized bool,
) (raspctx.Verdict, error) {
	return e.bridge.EvalSQL(ctx, scope, dialect, query, parameterized)
}

// EvalCommand evaluates an OS command or argv[] invocation on Path A.
func (e *Engine) EvalCommand(
	ctx context.Context,
	scope *raspctx.RequestScope,
	program string,
	args []string,
	viaShell bool,
) (raspctx.Verdict, error) {
	return e.bridge.EvalCommand(ctx, scope, program, args, viaShell)
}

// EvalFileAccess evaluates a filesystem path or archive entry on Path A.
func (e *Engine) EvalFileAccess(
	ctx context.Context,
	scope *raspctx.RequestScope,
	path string,
	write bool,
	archiveRoot string,
) (raspctx.Verdict, error) {
	return e.bridge.EvalFileAccess(ctx, scope, path, write, archiveRoot)
}

// EvalSSRF evaluates a pre-DNS hostname or post-DNS resolved IP target on Path A.
func (e *Engine) EvalSSRF(
	ctx context.Context,
	scope *raspctx.RequestScope,
	hostOrURL string,
	resolvedIPs []string,
	port uint16,
) (raspctx.Verdict, error) {
	return e.bridge.EvalSSRF(ctx, scope, hostOrURL, resolvedIPs, port)
}

// ReportVMDetection adjudicates a Go-native VM detector finding on Path B.
func (e *Engine) ReportVMDetection(
	ctx context.Context,
	scope *raspctx.RequestScope,
	report raspctx.VMDetectionReport,
) (raspctx.Verdict, error) {
	return e.bridge.ReportVMDetection(ctx, scope, report)
}

// StageDump stages an in-memory forensic artifact and returns its 64-char SHA-256 hex ID.
func (e *Engine) StageDump(ctx context.Context, label string, data []byte) (string, error) {
	return e.bridge.StageDump(ctx, label, data)
}

// PopEventsJSONL drains up to maxEvents OCSF JSONL telemetry lines from the Wasm outbox.
func (e *Engine) PopEventsJSONL(ctx context.Context, maxEvents uint32) (string, error) {
	return e.bridge.PopEventsJSONL(ctx, maxEvents)
}

// HealthJSON returns the raw JSON health snapshot from the Wasm engine.
func (e *Engine) HealthJSON(ctx context.Context) ([]byte, error) {
	return e.bridge.HealthJSON(ctx)
}

// Health returns the decoded runtime health snapshot.
func (e *Engine) Health(ctx context.Context) (HealthSnapshot, error) {
	snap, err := e.bridge.Health(ctx)
	if err != nil {
		return HealthSnapshot{}, err
	}
	return HealthSnapshot{
		AppliedAppPolicyVersion: snap.AppliedAppPolicyVersion,
		AppProtectionMode:       snap.AppProtectionMode,
		WorkloadIsolated:        snap.WorkloadIsolated,
		HealthState:             snap.HealthState,
		DegradeReason:           snap.DegradeReason,
		BudgetExceededCount:     snap.BudgetExceededCount,
		PolicyIntegrityTampered: snap.PolicyIntegrityTampered,
		TotalEvaluations:        snap.TotalEvaluations,
		TotalBlocks:             snap.TotalBlocks,
		StagedDumps:             snap.StagedDumps,
		StagedDumpBytes:         snap.StagedDumpBytes,
		DegradedCount:           snap.DegradedCount,
	}, nil
}

// Middleware returns a net/http middleware wired to this Engine.
func (e *Engine) Middleware(opts ...raspctx.MiddlewareOption) func(http.Handler) http.Handler {
	return raspctx.Middleware(e, opts...)
}

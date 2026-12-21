package wasmbridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tetratelabs/wazero/api"

	"xdr/planes/app/rasp-go/raspctx"
)

const dssePolicyBundlePayloadType = "application/vnd.xdr.policy-bundle.v1+json"

func buildDSSEPAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteByte(' ')
	buf.WriteString(payloadType)
	buf.WriteByte(' ')
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteByte(' ')
	buf.Write(payload)
	return buf.Bytes()
}

func makeTestTrustStateJSON(t *testing.T, pub ed25519.PublicKey, keyEpoch, minValid uint64) []byte {
	t.Helper()
	doc := map[string]any{
		"policy_signer": map[string]any{
			"pubkey":              hex.EncodeToString(pub),
			"key_epoch":           keyEpoch,
			"min_valid_key_epoch": minValid,
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal trust state: %v", err)
	}
	return raw
}

func signPolicyBundleDSSE(
	t *testing.T,
	priv ed25519.PrivateKey,
	scope string,
	version uint64,
	keyEpoch uint64,
	rawPolicyJSON string,
) []byte {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	keyIDSum := sha256.Sum256(pub)

	bundle := map[string]any{
		"scope":          scope,
		"policy_kind":    "app_policy",
		"policy_version": version,
		"key_epoch":      keyEpoch,
		"raw_policy":     rawPolicyJSON,
	}
	payloadBytes, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal policy bundle: %v", err)
	}

	pae := buildDSSEPAE(dssePolicyBundlePayloadType, payloadBytes)
	sig := ed25519.Sign(priv, pae)

	env := map[string]any{
		"payloadType": dssePolicyBundlePayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payloadBytes),
		"signatures": []map[string]any{
			{
				"keyid": hex.EncodeToString(keyIDSum[:]),
				"sig":   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal dsse envelope: %v", err)
	}
	return raw
}

func TestBridgeInitABIAndHealth(t *testing.T) {
	ctx := t.Context()
	b, err := New(ctx, Config{
		AgentID:     "go-rasp-test-1",
		ServiceName: "checkout-api",
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	if b.ABIVersion() != 1 {
		t.Fatalf("unexpected ABI version: got %d, want 1", b.ABIVersion())
	}

	snap, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snap.AppProtectionMode != "compatible" {
		t.Fatalf("unexpected default mode: got %q, want %q", snap.AppProtectionMode, "compatible")
	}
	if snap.HealthState != "active" {
		t.Fatalf("unexpected health state: got %q, want %q", snap.HealthState, "active")
	}
	if snap.WorkloadIsolated {
		t.Fatalf("expected WorkloadIsolated=false initially")
	}
}

func TestBridgeApplyPolicyDSSEEd25519VerifyTamperAndRollback(t *testing.T) {
	ctx := t.Context()

	// Deterministic Ed25519 keypairs via stdlib crypto/ed25519.
	seed1 := bytes.Repeat([]byte{0x11}, ed25519.SeedSize)
	priv1 := ed25519.NewKeyFromSeed(seed1)
	pub1 := priv1.Public().(ed25519.PublicKey)

	seedAttacker := bytes.Repeat([]byte{0x99}, ed25519.SeedSize)
	privAttacker := ed25519.NewKeyFromSeed(seedAttacker)

	trustJSON := makeTestTrustStateJSON(t, pub1, 1, 1)

	b, err := New(ctx, Config{
		AgentID:        "agent-go-dsse-01",
		ServiceName:    "orders-svc",
		TrustStateJSON: string(trustJSON),
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	// 1. Valid Ed25519 DSSE policy v2 (enforcing) must be ACCEPTED.
	v2Policy := `{"version":2,"mode":"enforcing"}`
	v2DSSE := signPolicyBundleDSSE(t, priv1, "fleet", 2, 1, v2Policy)
	if err := b.ApplyPolicyDSSE(ctx, v2DSSE, nil); err != nil {
		t.Fatalf("expected valid Ed25519 DSSE policy v2 to succeed, got: %v", err)
	}

	snap, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snap.AppliedAppPolicyVersion != 2 {
		t.Fatalf("AppliedAppPolicyVersion = %d, want 2", snap.AppliedAppPolicyVersion)
	}
	if snap.AppProtectionMode != "enforcing" {
		t.Fatalf("AppProtectionMode = %q, want enforcing", snap.AppProtectionMode)
	}

	// 2. Tampered payload (flip a byte in decoded payload and re-encode base64) must be REJECTED.
	var parsedEnv map[string]any
	if err := json.Unmarshal(v2DSSE, &parsedEnv); err != nil {
		t.Fatalf("unmarshal v2DSSE: %v", err)
	}
	origPayload, err := base64.StdEncoding.DecodeString(parsedEnv["payload"].(string))
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	tamperedPayload := bytes.Replace(origPayload, []byte(`"policy_version":2`), []byte(`"policy_version":9`), 1)
	if bytes.Equal(tamperedPayload, origPayload) {
		t.Fatalf("failed to mutate payload bytes")
	}
	parsedEnv["payload"] = base64.StdEncoding.EncodeToString(tamperedPayload)
	tamperedDSSE, _ := json.Marshal(parsedEnv)

	if err := b.ApplyPolicyDSSE(ctx, tamperedDSSE, nil); err == nil {
		t.Fatalf("expected tampered DSSE payload to be REJECTED inside Wasm")
	}

	// 3. Untrusted signer key must be REJECTED.
	forgedDSSE := signPolicyBundleDSSE(t, privAttacker, "fleet", 3, 1, `{"version":3,"mode":"observe_only"}`)
	if err := b.ApplyPolicyDSSE(ctx, forgedDSSE, nil); err == nil {
		t.Fatalf("expected DSSE signed by untrusted key to be REJECTED inside Wasm")
	}

	// 4. Version rollback (v1 < v2) and duplicate version (v2 == v2) must be REJECTED.
	v1Rollback := signPolicyBundleDSSE(t, priv1, "fleet", 1, 1, `{"version":1,"mode":"observe_only"}`)
	if err := b.ApplyPolicyDSSE(ctx, v1Rollback, nil); err == nil {
		t.Fatalf("expected version rollback (v1 < v2) to be REJECTED inside Wasm")
	}
	if err := b.ApplyPolicyDSSE(ctx, v2DSSE, nil); err == nil {
		t.Fatalf("expected duplicate policy version (v2 == v2) to be REJECTED inside Wasm")
	}

	// Verify active state remained v2/enforcing after all rejected attempts.
	snapAfterReject, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snapAfterReject.AppliedAppPolicyVersion != 2 || snapAfterReject.AppProtectionMode != "enforcing" {
		t.Fatalf("state mutated after rejected policies: %+v", snapAfterReject)
	}

	// 5. Monotonic upgrade to v3 (observe_only) must succeed.
	v3DSSE := signPolicyBundleDSSE(t, priv1, "agent-go-dsse-01", 3, 1, `{"version":3,"mode":"observe_only"}`)
	if err := b.ApplyPolicyDSSE(ctx, v3DSSE, nil); err != nil {
		t.Fatalf("expected valid DSSE policy v3 to succeed, got: %v", err)
	}
	snapV3, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snapV3.AppliedAppPolicyVersion != 3 || snapV3.AppProtectionMode != "observe_only" {
		t.Fatalf("expected v3/observe_only, got %+v", snapV3)
	}
}

func TestBridgeWorkloadIsolationStageDumpAndOCSFPop(t *testing.T) {
	ctx := t.Context()
	b, err := New(ctx, Config{
		AgentID:     "agent-go-iso-01",
		ServiceName: "billing-svc",
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	scope := &raspctx.RequestScope{
		RequestID:   "req-123",
		TraceID:     "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:      "00f067aa0ba902b7",
		ClientIP:    "203.0.113.42",
		Method:      "GET",
		Path:        "/api/users",
		Route:       "/api/users",
		ParamValues: []string{"1 OR 1=1 --"},
	}

	// Normal entry check should allow.
	vAllow, err := b.CheckEntry(ctx, scope)
	if err != nil {
		t.Fatalf("CheckEntry failed: %v", err)
	}
	if vAllow.ShouldBlock() {
		t.Fatalf("expected allow before isolation, got %+v", vAllow)
	}

	// Toggle workload isolation -> HTTP 503 circuit isolation.
	if err := b.SetWorkloadIsolation(ctx, true); err != nil {
		t.Fatalf("SetWorkloadIsolation(true) failed: %v", err)
	}
	vIso, err := b.CheckEntry(ctx, scope)
	if err != nil {
		t.Fatalf("CheckEntry while isolated failed: %v", err)
	}
	if vIso.Action != raspctx.VerdictCircuitIsolated || vIso.EffectiveHTTPStatus() != 503 || !vIso.ShouldBlock() {
		t.Fatalf("expected CircuitIsolated/503, got %+v", vIso)
	}

	// Disable isolation and test SQLi detection + OCSF JSONL draining.
	if err := b.SetWorkloadIsolation(ctx, false); err != nil {
		t.Fatalf("SetWorkloadIsolation(false) failed: %v", err)
	}
	vSQL, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectPostgres, "SELECT * FROM users WHERE id = 1 OR 1=1 --", false)
	if err != nil {
		t.Fatalf("EvalSQL failed: %v", err)
	}
	if !vSQL.ShouldBlock() {
		t.Fatalf("expected SQLi to be blocked, got %+v", vSQL)
	}

	// Stage forensic dump and validate deterministic SHA-256 hex ID.
	payload := []byte("forged-template-bytecode-sample")
	expectedSum := sha256.Sum256(payload)
	dumpID, err := b.StageDump(ctx, "go.template.dump", payload)
	if err != nil {
		t.Fatalf("StageDump failed: %v", err)
	}
	if dumpID != hex.EncodeToString(expectedSum[:]) {
		t.Fatalf("StageDump id mismatch: got %q, want %q", dumpID, hex.EncodeToString(expectedSum[:]))
	}

	jsonl, err := b.PopEventsJSONL(ctx, 16)
	if err != nil {
		t.Fatalf("PopEventsJSONL failed: %v", err)
	}
	if strings.TrimSpace(jsonl) == "" {
		t.Fatalf("expected non-empty OCSF JSONL events after blocks")
	}
	for line := range strings.SplitSeq(strings.TrimSpace(jsonl), "\n") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("invalid OCSF JSONL line %q: %v", line, err)
		}
	}

	snap, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snap.StagedDumps != 1 || snap.TotalBlocks < 2 {
		t.Fatalf("unexpected health counters: %+v", snap)
	}
}

func TestBridgeConcurrentEvaluations(t *testing.T) {
	ctx := t.Context()
	b, err := New(ctx, Config{ServiceName: "concurrent-svc"})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	const workers = 8
	const iters = 25
	errCh := make(chan error, workers*iters)

	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := range iters {
				scope := &raspctx.RequestScope{
					RequestID:   fmt.Sprintf("w%d-i%d", workerID, i),
					ParamValues: []string{"' OR '1'='1"},
				}
				v, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectMySQL, "SELECT * FROM t WHERE a = '' OR '1'='1'", false)
				if err != nil {
					errCh <- err
					return
				}
				if !v.ShouldBlock() {
					errCh <- fmt.Errorf("worker %d iter %d: expected block, got %+v", workerID, i, v)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent eval error: %v", err)
	}
}

func TestTransportJSONLOTLPAndStaticPolicyWatch(t *testing.T) {
	ctx := t.Context()

	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	trustJSON := makeTestTrustStateJSON(t, pub, 1, 1)

	b, err := New(ctx, Config{
		AgentID:        "agent-transport-01",
		ServiceName:    "transport-svc",
		TrustStateJSON: string(trustJSON),
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	tmpDir := t.TempDir()
	jsonlPath := filepath.Join(tmpDir, "events.jsonl")
	policyPath := filepath.Join(tmpDir, "app-policy.dsse.json")

	// Write initial v2 DSSE policy before starting transport.
	v2DSSE := signPolicyBundleDSSE(t, priv, "fleet", 2, 1, `{"version":2,"mode":"enforcing"}`)
	if err := os.WriteFile(policyPath, v2DSSE, 0o600); err != nil {
		t.Fatalf("write initial static policy: %v", err)
	}

	var receivedOTLP [][]byte
	var otlpMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logs" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		otlpMu.Lock()
		receivedOTLP = append(receivedOTLP, body)
		otlpMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr, err := StartTransport(ctx, b, TransportConfig{
		ServiceName:          "transport-svc",
		JSONLPath:            jsonlPath,
		OTLPHTTPEndpoint:     srv.URL,
		StaticPolicyDSSEPath: policyPath,
		FlushInterval:        50 * time.Millisecond,
		PollInterval:         50 * time.Millisecond,
		HTTPClient:           srv.Client(),
	})
	if err != nil {
		t.Fatalf("StartTransport failed: %v", err)
	}

	// Verify initial static DSSE v2 policy was loaded.
	snap, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snap.AppliedAppPolicyVersion != 2 || tr.PolicyReloads() != 1 {
		t.Fatalf("expected initial v2 policy applied, snap=%+v reloads=%d", snap, tr.PolicyReloads())
	}

	// Update static DSSE policy to v3 and bump mtime so PollStaticPolicyOnce hot-reloads it.
	v3DSSE := signPolicyBundleDSSE(t, priv, "fleet", 3, 1, `{"version":3,"mode":"compatible"}`)
	if err := os.WriteFile(policyPath, v3DSSE, 0o600); err != nil {
		t.Fatalf("write updated static policy: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(policyPath, future, future)

	if _, err := tr.PollStaticPolicyOnce(ctx); err != nil {
		t.Fatalf("PollStaticPolicyOnce failed: %v", err)
	}
	snap, _ = b.Health(ctx)
	if snap.AppliedAppPolicyVersion != 3 || snap.AppProtectionMode != "compatible" || tr.PolicyReloads() != 2 {
		t.Fatalf("expected v3/compatible with 2 reloads after hot reload, snap=%+v reloads=%d", snap, tr.PolicyReloads())
	}

	// Trigger a detection event and flush via Transport.
	scope := &raspctx.RequestScope{
		RequestID:   "req-flush-1",
		Route:       "/search",
		ParamValues: []string{"1 UNION SELECT password FROM users --"},
	}
	v, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectANSI, "SELECT name FROM items WHERE id = 1 UNION SELECT password FROM users --", false)
	if err != nil || !v.ShouldBlock() {
		t.Fatalf("expected SQLi block, v=%+v err=%v", v, err)
	}

	if _, err := tr.FlushOnce(ctx); err != nil {
		t.Fatalf("FlushOnce failed: %v", err)
	}
	if err := tr.Close(ctx); err != nil {
		t.Fatalf("Transport Close failed: %v", err)
	}

	jsonlData, err := os.ReadFile(jsonlPath)
	if err != nil || len(bytes.TrimSpace(jsonlData)) == 0 {
		t.Fatalf("expected non-empty JSONL file, err=%v data=%q", err, string(jsonlData))
	}

	otlpMu.Lock()
	gotOTLP := len(receivedOTLP)
	otlpMu.Unlock()
	if gotOTLP == 0 {
		t.Fatalf("expected at least one OTLP/HTTP POST request")
	}
}

func TestBridgeInvalidUTF8NeverBypassesIsolationOrSQLi(t *testing.T) {
	ctx := t.Context()
	b, err := New(ctx, Config{
		AgentID:     "agent-go-utf8-01",
		ServiceName: "utf8-svc",
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	rawInvalid := "bad\xffheader"
	scope := &raspctx.RequestScope{
		RequestID:   "req-utf8-1",
		Method:      "GET",
		Path:        "/api/\xff/users",
		Route:       "/api/users",
		Query:       "x=\xff",
		Headers:     []raspctx.HeaderKV{{Name: "X-Evil", Value: rawInvalid}},
		ParamValues: []string{"1 OR 1=1 --", "raw\xffparam"},
	}

	// Verify encoded TLV frame replaces invalid UTF-8 bytes cleanly.
	frame := EncodeCheckEntryFrame(scope)
	if !bytes.Contains(frame, []byte("\uFFFD")) {
		t.Fatalf("expected replacement character U+FFFD in sanitized TLV frame")
	}
	if !utf8.ValidString(strings.ToValidUTF8(rawInvalid, "\uFFFD")) {
		t.Fatalf("expected valid UTF-8 after sanitization")
	}

	// 1. Under SetWorkloadIsolation(true), invalid UTF-8 header MUST STILL return 503 circuit isolation.
	if err := b.SetWorkloadIsolation(ctx, true); err != nil {
		t.Fatalf("SetWorkloadIsolation(true): %v", err)
	}
	vIso, err := b.CheckEntry(ctx, scope)
	if err != nil {
		t.Fatalf("CheckEntry failed: %v", err)
	}
	if vIso.Action != raspctx.VerdictCircuitIsolated || vIso.EffectiveHTTPStatus() != 503 || !vIso.ShouldBlock() {
		t.Fatalf("invalid UTF-8 header bypassed 503 isolation! got verdict=%+v", vIso)
	}

	// 2. Under normal mode, invalid UTF-8 header MUST NOT bypass SQLi blocking.
	if err := b.SetWorkloadIsolation(ctx, false); err != nil {
		t.Fatalf("SetWorkloadIsolation(false): %v", err)
	}
	vSQL, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectPostgres, "SELECT * FROM users WHERE id = 1 OR 1=1 --", false)
	if err != nil {
		t.Fatalf("EvalSQL failed: %v", err)
	}
	if !vSQL.ShouldBlock() {
		t.Fatalf("invalid UTF-8 header bypassed SQLi block! got verdict=%+v", vSQL)
	}
}

func TestBridgePoolConcurrencyStressMixedFuelAndNormal(t *testing.T) {
	ctx := t.Context()
	b, err := New(ctx, Config{
		AgentID:     "agent-go-pool-stress",
		ServiceName: "pool-stress-svc",
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	if b.PoolSize() < 2 || b.PoolSize() > 4 {
		t.Fatalf("expected PoolSize in [2,4], got %d", b.PoolSize())
	}

	// Oversized SQL query (> 50k fuel units) deterministically exhausts Wasm lexer fuel.
	heavyQuery := strings.Repeat("SELECT 1 + ", 6000) + "1"

	const goroutines = 32
	const iters = 6
	errCh := make(chan error, goroutines*iters)

	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				switch (id + i) % 3 {
				case 0:
					// Fuel-exhausting request must fail-open cleanly with BudgetExceeded.
					scope := &raspctx.RequestScope{
						RequestID: fmt.Sprintf("fuel-%d-%d", id, i),
						Route:     "/heavy",
					}
					v, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectPostgres, heavyQuery, false)
					if err != nil {
						errCh <- fmt.Errorf("g%d/%d heavy err: %w", id, i, err)
						return
					}
					if !v.BudgetExceeded() || v.ShouldBlock() {
						errCh <- fmt.Errorf("g%d/%d heavy expected BudgetExceeded fail-open, got %+v", id, i, v)
						return
					}
				case 1:
					// Normal SQLi request must block.
					scope := &raspctx.RequestScope{
						RequestID:   fmt.Sprintf("sqli-%d-%d", id, i),
						Route:       "/search",
						ParamValues: []string{"' OR '1'='1"},
					}
					v, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectMySQL, "SELECT * FROM t WHERE a = '' OR '1'='1'", false)
					if err != nil {
						errCh <- fmt.Errorf("g%d/%d sqli err: %w", id, i, err)
						return
					}
					if !v.ShouldBlock() {
						errCh <- fmt.Errorf("g%d/%d sqli expected block, got %+v", id, i, v)
						return
					}
				default:
					// Clean request must allow.
					scope := &raspctx.RequestScope{
						RequestID: fmt.Sprintf("ok-%d-%d", id, i),
						Route:     "/items",
					}
					v, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectPostgres, "SELECT id FROM items WHERE id = $1", true)
					if err != nil {
						errCh <- fmt.Errorf("g%d/%d ok err: %w", id, i, err)
						return
					}
					if v.ShouldBlock() || v.BudgetExceeded() {
						errCh <- fmt.Errorf("g%d/%d ok expected allow, got %+v", id, i, v)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrency stress error: %v", err)
	}

	snap, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snap.TotalEvaluations != goroutines*iters {
		t.Fatalf("TotalEvaluations = %d, want %d", snap.TotalEvaluations, goroutines*iters)
	}
	if snap.BudgetExceededCount == 0 {
		t.Fatalf("expected BudgetExceededCount > 0 after fuel stress")
	}
	if snap.TotalBlocks == 0 {
		t.Fatalf("expected TotalBlocks > 0 after SQLi stress")
	}
	if snap.HealthState != "degraded" {
		t.Fatalf("expected HealthState=degraded after budget exhaustion, got %q", snap.HealthState)
	}
}

func TestBridgeAllocLimitAndTrappedInstanceAutoRecreation(t *testing.T) {
	ctx := t.Context()

	seed := bytes.Repeat([]byte{0x33}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	trustJSON := makeTestTrustStateJSON(t, pub, 1, 1)

	b, err := New(ctx, Config{
		AgentID:        "agent-trap-01",
		ServiceName:    "trap-svc",
		TrustStateJSON: string(trustJSON),
		PoolSize:       2,
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	// 1. Enforce 16 MiB allocation ceiling before uint32 length cast.
	oversized := make([]byte, maxWasmAllocBytes+1)
	if _, err := b.EvalTLV(ctx, oversized); err == nil {
		t.Fatalf("expected EvalTLV to reject payload > 16 MiB")
	}
	if _, err := b.StageDump(ctx, "huge", oversized); err == nil {
		t.Fatalf("expected StageDump to reject payload > 16 MiB")
	}

	// 2. Apply policy v2 (enforcing) and workload isolation across pool.
	v2DSSE := signPolicyBundleDSSE(t, priv, "fleet", 2, 1, `{"version":2,"mode":"enforcing"}`)
	if err := b.ApplyPolicyDSSE(ctx, v2DSSE, nil); err != nil {
		t.Fatalf("ApplyPolicyDSSE v2 failed: %v", err)
	}
	if err := b.SetWorkloadIsolation(ctx, true); err != nil {
		t.Fatalf("SetWorkloadIsolation(true) failed: %v", err)
	}

	// 3. Simulate a trapped/closed Wasm instance on one pool slot.
	b.stateMu.Lock()
	broken := <-b.pool
	_ = broken.mod.Close(ctx)
	b.pool <- broken
	b.stateMu.Unlock()

	scope := &raspctx.RequestScope{RequestID: "req-after-trap", Route: "/health"}

	// Trigger calls across the pool until the broken slot traps and auto-recreates.
	var sawTrapErr bool
	for range b.PoolSize() * 2 {
		v, err := b.CheckEntry(ctx, scope)
		if err != nil {
			sawTrapErr = true
			continue
		}
		if v.Action != raspctx.VerdictCircuitIsolated {
			t.Fatalf("expected CircuitIsolated on healthy slot, got %+v", v)
		}
	}
	if !sawTrapErr {
		t.Fatalf("expected at least one call to hit the poisoned instance and trigger recreation")
	}
	if b.DegradedCount() == 0 {
		t.Fatalf("expected DegradedCount > 0 after trapped instance recreation")
	}

	// 4. After recreation, ALL slots must serve requests cleanly with replayed v2 policy & isolation!
	for range b.PoolSize() * 2 {
		v, err := b.CheckEntry(ctx, scope)
		if err != nil {
			t.Fatalf("expected recreated slot to succeed, got err=%v", err)
		}
		if v.Action != raspctx.VerdictCircuitIsolated || v.EffectiveHTTPStatus() != 503 {
			t.Fatalf("recreated instance lost workload isolation state: got %+v", v)
		}
	}

	snap, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if snap.HealthState != "degraded" || snap.DegradedCount == 0 {
		t.Fatalf("expected degraded health after trap recovery, got %+v", snap)
	}
	if snap.AppliedAppPolicyVersion != 2 || snap.AppProtectionMode != "enforcing" || !snap.WorkloadIsolated {
		t.Fatalf("recreated instance lost policy/isolation metadata: %+v", snap)
	}
}

func TestTransportRetryRing500PartialSuccessNoFollowAndTamperedPolicy(t *testing.T) {
	ctx := t.Context()

	seed := bytes.Repeat([]byte{0x55}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	trustJSON := makeTestTrustStateJSON(t, pub, 1, 1)

	b, err := New(ctx, Config{
		AgentID:        "agent-retry-01",
		ServiceName:    "retry-svc",
		TrustStateJSON: string(trustJSON),
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	// 1. Mock OTLP/HTTP server: 1st call -> 500, 2nd call -> 200 with partialSuccess.rejectedLogRecords > 0, 3rd call -> 200 OK.
	var attempts atomic.Int32
	var deliveredRecords atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		attempt := attempts.Add(1)
		switch attempt {
		case 1:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("transient upstream failure"))
		case 2:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":"2","errorMessage":"rate limited"}}`))
		default:
			var doc struct {
				ResourceLogs []struct {
					ScopeLogs []struct {
						LogRecords []json.RawMessage `json:"logRecords"`
					} `json:"scopeLogs"`
				} `json:"resourceLogs"`
			}
			if err := json.Unmarshal(body, &doc); err == nil {
				for _, rl := range doc.ResourceLogs {
					for _, sl := range rl.ScopeLogs {
						deliveredRecords.Add(int32(len(sl.LogRecords)))
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":0}}`))
		}
	}))
	defer srv.Close()

	tr, err := StartTransport(ctx, b, TransportConfig{
		ServiceName:      "retry-svc",
		OTLPHTTPEndpoint: srv.URL,
		FlushInterval:    time.Hour, // drive FlushOnce deterministically
		HTTPClient:       srv.Client(),
	})
	if err != nil {
		t.Fatalf("StartTransport failed: %v", err)
	}
	defer func() { _ = tr.Close(ctx) }()

	// Generate 3 distinct detection events (distinct routes so 60s dedup emits all 3).
	for i := range 3 {
		scope := &raspctx.RequestScope{
			RequestID:   fmt.Sprintf("retry-req-%d", i),
			Route:       fmt.Sprintf("/route-%d", i),
			ParamValues: []string{"1 UNION SELECT password FROM users --"},
		}
		v, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectPostgres, "SELECT name FROM items WHERE id = 1 UNION SELECT password FROM users --", false)
		if err != nil || !v.ShouldBlock() {
			t.Fatalf("expected SQLi block for event %d, v=%+v err=%v", i, v, err)
		}
	}

	// Attempt 1 (HTTP 500): must fail and retain all 3 events in retry ring.
	if _, err := tr.FlushOnce(ctx); err == nil {
		t.Fatalf("expected FlushOnce error on HTTP 500")
	}
	if tr.PendingRetryEvents() != 3 || tr.FlushedEvents() != 0 {
		t.Fatalf("expected 3 pending / 0 flushed after 500, got pending=%d flushed=%d", tr.PendingRetryEvents(), tr.FlushedEvents())
	}

	// Attempt 2 (200 partialSuccess.rejectedLogRecords > 0): must fail and retain all 3 events.
	if _, err := tr.FlushOnce(ctx); err == nil {
		t.Fatalf("expected FlushOnce error on partialSuccess.rejectedLogRecords > 0")
	}
	if tr.PendingRetryEvents() != 3 || tr.FlushedEvents() != 0 {
		t.Fatalf("expected 3 pending / 0 flushed after partialSuccess rejection, got pending=%d flushed=%d", tr.PendingRetryEvents(), tr.FlushedEvents())
	}

	// Attempt 3 (200 OK): must deliver all 3 retained events with zero loss!
	flushed, err := tr.FlushOnce(ctx)
	if err != nil {
		t.Fatalf("expected FlushOnce to succeed on 200 OK, got: %v", err)
	}
	if flushed != 3 || tr.PendingRetryEvents() != 0 || tr.FlushedEvents() != 3 || deliveredRecords.Load() != 3 {
		t.Fatalf("event loss or mismatch: flushed=%d pending=%d totalFlushed=%d delivered=%d",
			flushed, tr.PendingRetryEvents(), tr.FlushedEvents(), deliveredRecords.Load())
	}

	// 2. Verify bounded retry ring caps at maxRetryRingEvents (4096) keeping newest events.
	ring := make([]string, 0)
	incoming := make([]string, maxRetryRingEvents+25)
	for i := range incoming {
		incoming[i] = strconv.Itoa(i)
	}
	ring = appendBounded(ring, incoming, maxRetryRingEvents)
	if len(ring) != maxRetryRingEvents || ring[0] != "25" || ring[len(ring)-1] != strconv.Itoa(maxRetryRingEvents+24) {
		t.Fatalf("appendBounded invariant failed: len=%d first=%q last=%q", len(ring), ring[0], ring[len(ring)-1])
	}

	// 3. Verify JSONLPath refuses symlinks (O_NOFOLLOW).
	tmpDir := t.TempDir()
	victimPath := filepath.Join(tmpDir, "victim.txt")
	if err := os.WriteFile(victimPath, []byte("UNTOUCHED"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symlinkJSONL := filepath.Join(tmpDir, "events.jsonl")
	if err := os.Symlink(victimPath, symlinkJSONL); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	trJSONL, err := StartTransport(ctx, b, TransportConfig{
		ServiceName:   "nofollow-svc",
		JSONLPath:     symlinkJSONL,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("StartTransport jsonl failed: %v", err)
	}
	defer func() { _ = trJSONL.Close(ctx) }()

	_, _ = b.EvalSQL(ctx, &raspctx.RequestScope{
		RequestID:   "nofollow-req",
		Route:       "/nofollow",
		ParamValues: []string{"1 OR 1=1 --"},
	}, raspctx.SQLDialectPostgres, "SELECT * FROM u WHERE id = 1 OR 1=1 --", false)

	if _, err := trJSONL.FlushOnce(ctx); err == nil {
		t.Fatalf("expected JSONL FlushOnce to reject symlink path via O_NOFOLLOW")
	}
	victimData, err := os.ReadFile(victimPath)
	if err != nil || string(victimData) != "UNTOUCHED" {
		t.Fatalf("symlink victim was modified! data=%q err=%v", string(victimData), err)
	}

	// 4. Verify static DSSE verification failure sets policyIntegrityTampered=true and healthState=degraded.
	policyPath := filepath.Join(tmpDir, "tampered.dsse.json")
	forgedPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xAA}, ed25519.SeedSize))
	forgedDSSE := signPolicyBundleDSSE(t, forgedPriv, "fleet", 2, 1, `{"version":2,"mode":"observe_only"}`)
	if err := os.WriteFile(policyPath, forgedDSSE, 0o600); err != nil {
		t.Fatalf("write forged static policy: %v", err)
	}

	trPol, err := StartTransport(ctx, b, TransportConfig{
		ServiceName:          "tamper-svc",
		StaticPolicyDSSEPath: policyPath,
		PollInterval:         time.Hour,
	})
	if err != nil {
		t.Fatalf("StartTransport policy failed: %v", err)
	}
	defer func() { _ = trPol.Close(ctx) }()

	snapTampered, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if !snapTampered.PolicyIntegrityTampered || snapTampered.HealthState != "degraded" {
		t.Fatalf("expected policyIntegrityTampered=true & healthState=degraded, got %+v", snapTampered)
	}

	// Applying a valid signed static DSSE policy clears policyIntegrityTampered.
	validDSSE := signPolicyBundleDSSE(t, priv, "fleet", 2, 1, `{"version":2,"mode":"enforcing"}`)
	if err := os.WriteFile(policyPath, validDSSE, 0o600); err != nil {
		t.Fatalf("write valid static policy: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(policyPath, future, future)

	if reloaded, err := trPol.PollStaticPolicyOnce(ctx); err != nil || !reloaded {
		t.Fatalf("expected valid static DSSE policy to reload, reloaded=%v err=%v", reloaded, err)
	}
	snapRecovered, err := b.Health(ctx)
	if err != nil {
		t.Fatalf("Health after recovery failed: %v", err)
	}
	if snapRecovered.PolicyIntegrityTampered || snapRecovered.AppliedAppPolicyVersion != 2 {
		t.Fatalf("expected policyIntegrityTampered cleared after valid DSSE apply, got %+v", snapRecovered)
	}
}

func TestNormalizeOTLPHTTPEndpoint(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "http://127.0.0.1:4318", want: "http://127.0.0.1:4318/v1/logs"},
		{in: "http://127.0.0.1:4318/", want: "http://127.0.0.1:4318/v1/logs"},
		{in: "http://127.0.0.1:4318?tenant=prod", want: "http://127.0.0.1:4318/v1/logs?tenant=prod"},
		{in: "http://127.0.0.1:4318/?tenant=prod", want: "http://127.0.0.1:4318/v1/logs?tenant=prod"},
		{in: "http://127.0.0.1:4318/v1/logs", want: "http://127.0.0.1:4318/v1/logs"},
		{in: "http://127.0.0.1:4318/v1/logs?tenant=prod", want: "http://127.0.0.1:4318/v1/logs?tenant=prod"},
		{in: "https://gw.example.com/ingest/otlp", want: "https://gw.example.com/ingest/otlp"},
		{in: "https://gw.example.com/ingest/otlp?tenant=prod&region=eu", want: "https://gw.example.com/ingest/otlp?tenant=prod&region=eu"},
		{in: "", wantErr: true},
		{in: "/v1/logs", wantErr: true},
	}
	for _, tc := range cases {
		got, err := normalizeOTLPHTTPEndpoint(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("normalizeOTLPHTTPEndpoint(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("normalizeOTLPHTTPEndpoint(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("normalizeOTLPHTTPEndpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func appendProtoVarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

func encodeExportLogsResponseProto(rejected int64, errMsg string) []byte {
	var ps []byte
	if rejected != 0 {
		ps = append(ps, 0x08) // field 1, varint
		ps = appendProtoVarint(ps, uint64(rejected))
	}
	if errMsg != "" {
		ps = append(ps, 0x12) // field 2, length-delimited
		ps = appendProtoVarint(ps, uint64(len(errMsg)))
		ps = append(ps, errMsg...)
	}
	var resp []byte
	resp = append(resp, 0x0a) // field 1, length-delimited
	resp = appendProtoVarint(resp, uint64(len(ps)))
	resp = append(resp, ps...)
	return resp
}

func TestCheckOTLPPartialSuccessFailClosed(t *testing.T) {
	// Valid acceptances.
	acceptCases := []struct {
		name string
		body []byte
	}{
		{name: "empty", body: nil},
		{name: "whitespace", body: []byte("  \r\n\t ")},
		{name: "empty json object", body: []byte(`{}`)},
		{name: "camelCase zero numeric", body: []byte(`{"partialSuccess":{"rejectedLogRecords":0}}`)},
		{name: "camelCase zero string", body: []byte(`{"partialSuccess":{"rejectedLogRecords":"0"}}`)},
		{name: "snake_case zero numeric", body: []byte(`{"partial_success":{"rejected_log_records":0}}`)},
		{name: "snake_case zero string", body: []byte(`{"partial_success":{"rejected_log_records":"0"}}`)},
		{name: "null partialSuccess", body: []byte(`{"partialSuccess":null,"partial_success":null}`)},
		{name: "protobuf empty partial_success", body: []byte{0x0a, 0x00}},
		{name: "protobuf zero rejected", body: []byte{0x0a, 0x02, 0x08, 0x00}},
	}
	for _, tc := range acceptCases {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			if err := checkOTLPPartialSuccess(tc.body); err != nil {
				t.Fatalf("expected accept for %s, got err: %v", tc.name, err)
			}
		})
	}

	// Rejections and fail-closed malformed inputs.
	rejectCases := []struct {
		name        string
		body        []byte
		wantContain string
	}{
		{name: "camelCase rejected int", body: []byte(`{"partialSuccess":{"rejectedLogRecords":3,"errorMessage":"quota"}}`), wantContain: "quota"},
		{name: "camelCase rejected string", body: []byte(`{"partialSuccess":{"rejectedLogRecords":"5","errorMessage":"throttled"}}`), wantContain: "throttled"},
		{name: "snake_case rejected int", body: []byte(`{"partial_success":{"rejected_log_records":2,"error_message":"backpressure"}}`), wantContain: "backpressure"},
		{name: "snake_case rejected string", body: []byte(`{"partial_success":{"rejected_log_records":"7","error_message":"overloaded"}}`), wantContain: "overloaded"},
		{name: "malformed json", body: []byte(`{"partialSuccess":`), wantContain: "malformed"},
		{name: "trailing json tokens", body: []byte(`{} garbage`), wantContain: "trailing"},
		{name: "non-object partialSuccess", body: []byte(`{"partialSuccess":true}`), wantContain: "must be a JSON object"},
		{name: "negative rejected count", body: []byte(`{"partialSuccess":{"rejectedLogRecords":-1}}`), wantContain: "malformed"},
		{name: "float rejected count", body: []byte(`{"partialSuccess":{"rejectedLogRecords":1.5}}`), wantContain: "malformed"},
		{name: "non-numeric string count", body: []byte(`{"partialSuccess":{"rejectedLogRecords":"two"}}`), wantContain: "malformed"},
		{name: "bool count", body: []byte(`{"partialSuccess":{"rejectedLogRecords":true}}`), wantContain: "malformed"},
		{name: "protobuf rejected > 0", body: encodeExportLogsResponseProto(4, "queue full"), wantContain: "queue full"},
		{name: "protobuf negative rejected", body: encodeExportLogsResponseProto(-1, "invalid"), wantContain: "invalid"},
		{name: "protobuf length-123 edge case", body: encodeExportLogsResponseProto(2, strings.Repeat("x", 119)), wantContain: "rejected 2"},
		{name: "truncated protobuf", body: []byte{0x0a, 0x05, 0x08}, wantContain: "truncated"},
		{name: "plain text garbage", body: []byte("OK"), wantContain: "malformed"},
		{name: "html error page", body: []byte("<html>502</html>"), wantContain: "malformed"},
	}
	for _, tc := range rejectCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			err := checkOTLPPartialSuccess(tc.body)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if tc.wantContain != "" && !strings.Contains(err.Error(), tc.wantContain) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantContain)
			}
		})
	}
}

func TestTransportOTLPCanonicalResourceAndLogRecordFields(t *testing.T) {
	ctx := t.Context()
	b, err := New(ctx, Config{
		AgentID:        "agent-go-canonical-01",
		Hostname:       "app-node-07",
		ServiceName:    "checkout-go",
		ServiceVersion: "1.4.2",
		UpstreamMode:   "master",
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	var capturedPath, capturedQuery string
	var capturedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedPath = r.URL.Path
		capturedQuery = r.URL.RawQuery
		capturedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":0}}`))
	}))
	defer srv.Close()

	tr, err := StartTransport(ctx, b, TransportConfig{
		OTLPHTTPEndpoint: srv.URL + "/ingest/otlp?tenant=prod",
		FlushInterval:    time.Hour,
		HTTPClient:       srv.Client(),
	})
	if err != nil {
		t.Fatalf("StartTransport failed: %v", err)
	}
	defer func() { _ = tr.Close(ctx) }()

	eventTimeMS := int64(1_735_000_123_456)
	alertLine := `{"class_uid":6002,"activity_id":2,"severity_id":4,"time":1735000123456,"xdr":{"agent_id":"agent-go-canonical-01","priority":"critical","process_guid":"proc-guid-99","event_id":"evt-001","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","attributes":{"enforcement_action":"blocked","protection_mode":"enforcing","rule_id":"sql.token_escape","sink_kind":"sql","target":"SELECT * FROM users","matched_pattern":"OR 1=1","suppressed_count":3,"custom_flag":true}}}`
	keepaliveLine := `{"class_uid":5001,"activity_id":2,"severity_id":1,"time":1735000124000,"keepalive":true,"xdr":{"priority":"low","attributes":{"xdr.keepalive":"true","xdr.event_kind":"keepalive"}}}`

	if err := tr.postOTLPHTTP(ctx, []string{alertLine, keepaliveLine}); err != nil {
		t.Fatalf("postOTLPHTTP failed: %v", err)
	}
	if capturedPath != "/ingest/otlp" || capturedQuery != "tenant=prod" {
		t.Fatalf("custom path/query corrupted: path=%q query=%q", capturedPath, capturedQuery)
	}

	var doc struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes []struct {
					Key   string         `json:"key"`
					Value map[string]any `json:"value"`
				} `json:"attributes"`
			} `json:"resource"`
			ScopeLogs []struct {
				LogRecords []struct {
					TimeUnixNano         string `json:"timeUnixNano"`
					ObservedTimeUnixNano string `json:"observedTimeUnixNano"`
					SeverityNumber       int    `json:"severityNumber"`
					SeverityText         string `json:"severityText"`
					TraceID              string `json:"traceId"`
					SpanID               string `json:"spanId"`
					EventName            string `json:"eventName"`
					Body                 struct {
						StringValue string `json:"stringValue"`
					} `json:"body"`
					Attributes []struct {
						Key   string         `json:"key"`
						Value map[string]any `json:"value"`
					} `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal(capturedBody, &doc); err != nil {
		t.Fatalf("unmarshal OTLP body: %v", err)
	}
	if len(doc.ResourceLogs) != 1 || len(doc.ResourceLogs[0].ScopeLogs) != 1 {
		t.Fatalf("unexpected OTLP structure: %s", string(capturedBody))
	}

	resAttrs := make(map[string]map[string]any)
	for _, kv := range doc.ResourceLogs[0].Resource.Attributes {
		resAttrs[kv.Key] = kv.Value
	}
	wantRes := map[string]string{
		"xdr.agent.id":      "agent-go-canonical-01",
		"host.id":           "agent-go-canonical-01",
		"host.name":         "app-node-07",
		"os.type":           runtime.GOOS,
		"host.arch":         runtime.GOARCH,
		"xdr.probe_layer":   "application",
		"service.name":      "checkout-go",
		"service.version":   "1.4.2",
		"xdr.upstream.mode": "master",
	}
	for k, want := range wantRes {
		if got, _ := resAttrs[k]["stringValue"].(string); got != want {
			t.Fatalf("Resource attribute %q = %q, want %q", k, got, want)
		}
	}

	recs := doc.ResourceLogs[0].ScopeLogs[0].LogRecords
	if len(recs) != 2 {
		t.Fatalf("expected 2 LogRecords, got %d", len(recs))
	}

	// Verify record 0 (critical alert).
	r0 := recs[0]
	wantTimeNS := strconv.FormatInt(eventTimeMS*1_000_000, 10)
	if r0.TimeUnixNano != wantTimeNS {
		t.Fatalf("record[0].timeUnixNano = %q, want %q", r0.TimeUnixNano, wantTimeNS)
	}
	if r0.ObservedTimeUnixNano == "" || r0.ObservedTimeUnixNano == wantTimeNS {
		t.Fatalf("expected observedTimeUnixNano to reflect current wall clock, got %q", r0.ObservedTimeUnixNano)
	}
	if r0.SeverityNumber != 17 || r0.SeverityText != "ERROR" {
		t.Fatalf("record[0] severity = (%d, %q), want (17, ERROR)", r0.SeverityNumber, r0.SeverityText)
	}
	if r0.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || r0.SpanID != "00f067aa0ba902b7" {
		t.Fatalf("record[0] trace/span = (%q, %q)", r0.TraceID, r0.SpanID)
	}
	if r0.EventName != "ocsf.6002" || r0.Body.StringValue != alertLine {
		t.Fatalf("record[0] eventName/body mismatch: %q", r0.EventName)
	}
	r0Attrs := make(map[string]map[string]any)
	for _, kv := range r0.Attributes {
		if _, dup := r0Attrs[kv.Key]; dup {
			t.Fatalf("duplicate LogRecord attribute %q", kv.Key)
		}
		r0Attrs[kv.Key] = kv.Value
	}
	if r0Attrs["ocsf.class_uid"]["intValue"] != float64(6002) {
		t.Fatalf("ocsf.class_uid = %#v", r0Attrs["ocsf.class_uid"])
	}
	if r0Attrs["ocsf.activity_id"]["intValue"] != float64(2) {
		t.Fatalf("ocsf.activity_id = %#v", r0Attrs["ocsf.activity_id"])
	}
	for k, want := range map[string]string{
		"xdr.priority":       "critical",
		"xdr.process_guid":   "proc-guid-99",
		"xdr.event_id":       "evt-001",
		"enforcement_action": "blocked",
		"protection_mode":    "enforcing",
		"rule_id":            "sql.token_escape",
		"sink_kind":          "sql",
		"target":             "SELECT * FROM users",
		"matched_pattern":    "OR 1=1",
	} {
		if got, _ := r0Attrs[k]["stringValue"].(string); got != want {
			t.Fatalf("record[0] attr %q = %#v, want %q", k, r0Attrs[k], want)
		}
	}
	if r0Attrs["suppressed_count"]["intValue"] != float64(3) {
		t.Fatalf("suppressed_count = %#v", r0Attrs["suppressed_count"])
	}
	if r0Attrs["custom_flag"]["boolValue"] != true {
		t.Fatalf("custom_flag = %#v", r0Attrs["custom_flag"])
	}

	// Verify record 1 (keepalive low severity).
	r1 := recs[1]
	if r1.SeverityNumber != 5 || r1.SeverityText != "DEBUG" {
		t.Fatalf("record[1] severity = (%d, %q), want (5, DEBUG)", r1.SeverityNumber, r1.SeverityText)
	}
	r1Attrs := make(map[string]map[string]any)
	for _, kv := range r1.Attributes {
		r1Attrs[kv.Key] = kv.Value
	}
	if r1Attrs["xdr.keepalive"]["boolValue"] != true {
		t.Fatalf("record[1] xdr.keepalive = %#v, want boolValue:true", r1Attrs["xdr.keepalive"])
	}
	if r1Attrs["xdr.event_kind"]["stringValue"] != "keepalive" {
		t.Fatalf("record[1] xdr.event_kind = %#v, want keepalive", r1Attrs["xdr.event_kind"])
	}
}

type recordingWasmFunc struct {
	api.Function
	mu    sync.Mutex
	calls []uint64
}

func (f *recordingWasmFunc) Call(ctx context.Context, params ...uint64) ([]uint64, error) {
	f.mu.Lock()
	if len(params) > 0 {
		f.calls = append(f.calls, params[0])
	}
	f.mu.Unlock()
	if f.Function != nil {
		return f.Function.Call(ctx, params...)
	}
	return nil, nil
}

func (f *recordingWasmFunc) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *recordingWasmFunc) last() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return 0
	}
	return f.calls[len(f.calls)-1]
}

func TestBridgeWasmClockInjectionNon1970(t *testing.T) {
	ctx := t.Context()

	var clockReads atomic.Int64
	origClock := nowClockMS
	nowClockMS = func() int64 {
		clockReads.Add(1)
		return origClock()
	}
	defer func() { nowClockMS = origClock }()

	seed := bytes.Repeat([]byte{0x66}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	trustJSON := makeTestTrustStateJSON(t, pub, 1, 1)

	b, err := New(ctx, Config{
		AgentID:        "agent-clock-01",
		ServiceName:    "clock-svc",
		TrustStateJSON: string(trustJSON),
		PoolSize:       1,
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer func() { _ = b.Close(ctx) }()

	if clockReads.Load() < 1 {
		t.Fatalf("expected xdr_wasm_set_now_ms to be called during instance init, clockReads=%d", clockReads.Load())
	}

	// Wrap slot 0's fnSetNowMS to observe exact xdr_wasm_set_now_ms invocations.
	b.stateMu.Lock()
	inst := <-b.pool
	hasExport := inst.fnSetNowMS != nil
	rec := &recordingWasmFunc{Function: inst.fnSetNowMS}
	inst.fnSetNowMS = rec
	b.pool <- inst
	b.stateMu.Unlock()

	if !hasExport {
		t.Fatalf("expected embedded xdr_appsec_ffi.wasm to export xdr_wasm_set_now_ms")
	}

	const year2020MS = int64(1_577_836_800_000)

	// 1. EvalTLV must invoke xdr_wasm_set_now_ms with a realistic wall-clock timestamp.
	scope := &raspctx.RequestScope{
		RequestID:   "req-clock-1",
		Route:       "/clock-test",
		ParamValues: []string{"1 OR 1=1 --"},
	}
	v, err := b.EvalSQL(ctx, scope, raspctx.SQLDialectPostgres, "SELECT * FROM t WHERE id = 1 OR 1=1 --", false)
	if err != nil || !v.ShouldBlock() {
		t.Fatalf("expected SQLi block, v=%+v err=%v", v, err)
	}
	if rec.count() < 1 {
		t.Fatalf("expected xdr_wasm_set_now_ms to be called before EvalTLV")
	}
	if int64(rec.last()) < year2020MS {
		t.Fatalf("xdr_wasm_set_now_ms timestamp %d is before 2020", rec.last())
	}

	// 2. ApplyPolicyDSSE must also invoke xdr_wasm_set_now_ms before verification.
	beforeApply := rec.count()
	v2DSSE := signPolicyBundleDSSE(t, priv, "fleet", 2, 1, `{"version":2,"mode":"enforcing"}`)
	if err := b.ApplyPolicyDSSE(ctx, v2DSSE, nil); err != nil {
		t.Fatalf("ApplyPolicyDSSE failed: %v", err)
	}
	if rec.count() <= beforeApply {
		t.Fatalf("expected xdr_wasm_set_now_ms to be called before ApplyPolicyDSSE")
	}

	// 3. Popped OCSF JSONL event timestamp must be non-1970 (realistic Unix ms >= 2020).
	jsonl, err := b.PopEventsJSONL(ctx, 16)
	if err != nil || strings.TrimSpace(jsonl) == "" {
		t.Fatalf("expected OCSF JSONL event, err=%v jsonl=%q", err, jsonl)
	}
	firstLine := strings.Split(strings.TrimSpace(jsonl), "\n")[0]
	obj := decodeJSONObject(firstLine)
	evTimeMS, ok := mapInt64(obj, "time")
	if !ok || evTimeMS < year2020MS {
		t.Fatalf("expected non-1970 OCSF event timestamp (>= %d), got time=%d line=%s", year2020MS, evTimeMS, firstLine)
	}
}

func TestBridgeFailClosedXFFMultiHeaderAndEmptyGroupLabelFallback(t *testing.T) {
	ctx := t.Context()

	// 1. R2B-HIGH-02: Verify EncodeCheckEntryFrame / BoundHeaders drops unaligned older XFF
	//    header when newer header consumes 4086 bytes (remaining = 10), never slicing to "8.51.100.7".
	newer4086 := "10.0.0.1," + strings.Repeat(" ", 4069) + "10.0.0.1"
	if len(newer4086) != 4086 {
		t.Fatalf("expected newer4086 len 4086, got %d", len(newer4086))
	}
	frame := EncodeCheckEntryFrame(&raspctx.RequestScope{
		PeerIP: "10.0.0.5",
		Method: http.MethodGet,
		Path:   "/api/orders",
		Headers: []raspctx.HeaderKV{
			{Name: "X-Forwarded-For", Value: "1.2.3.4, 198.51.100.7"},
			{Name: "X-Forwarded-For", Value: newer4086},
		},
	})
	if bytes.Contains(frame, []byte("8.51.100.7")) {
		t.Fatalf("TLV frame sliced older XFF header mid-IP into 8.51.100.7")
	}

	// 2. R2B-LOW-01: Empty Labels["group"] falls back to Config.Group and XDR_GROUP (verified via
	//    "group:canary" DSSE policy), and whitespace TrustedProxies falls back to XDR_TRUSTED_PROXIES.
	seed := bytes.Repeat([]byte{0x63}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	trustJSON := makeTestTrustStateJSON(t, pub, 1, 1)

	canaryDSSE := signPolicyBundleDSSE(t, priv, "group:canary", 2, 1, `{"version":2,"mode":"compatible","blocked_client_cidrs":["198.51.100.0/24"]}`)
	defaultDSSE := signPolicyBundleDSSE(t, priv, "group:default", 2, 1, `{"version":2,"mode":"enforcing"}`)

	bCfg, err := New(ctx, Config{
		AgentID:        "bridge-r2b-low01-cfg",
		ServiceName:    "orders-svc",
		TrustStateJSON: string(trustJSON),
		Labels:         map[string]string{"group": ""},
		Group:          "canary",
		PoolSize:       1,
	})
	if err != nil {
		t.Fatalf("New bridge with empty Labels[group] + Group failed: %v", err)
	}
	defer func() { _ = bCfg.Close(ctx) }()

	if err := bCfg.ApplyPolicyDSSE(ctx, defaultDSSE, nil); err == nil {
		t.Fatalf("expected group:default DSSE policy to be rejected")
	}
	if err := bCfg.ApplyPolicyDSSE(ctx, canaryDSSE, nil); err != nil {
		t.Fatalf("expected group:canary DSSE policy to succeed, got: %v", err)
	}

	t.Setenv("XDR_GROUP", "canary")
	t.Setenv("XDR_TRUSTED_PROXIES", "10.0.0.0/8")

	bEnv, err := New(ctx, Config{
		AgentID:        "bridge-r2b-low01-env",
		ServiceName:    "orders-svc",
		TrustStateJSON: string(trustJSON),
		TrustedProxies: "  \t ",
		Labels:         map[string]string{"group": ""},
		PoolSize:       1,
	})
	if err != nil {
		t.Fatalf("New bridge with empty Labels[group] + XDR_GROUP failed: %v", err)
	}
	defer func() { _ = bEnv.Close(ctx) }()

	if err := bEnv.ApplyPolicyDSSE(ctx, canaryDSSE, nil); err != nil {
		t.Fatalf("expected group:canary DSSE policy via XDR_GROUP to succeed, got: %v", err)
	}
	v, err := bEnv.CheckEntry(ctx, &raspctx.RequestScope{
		PeerIP:  "10.0.0.1",
		Headers: []raspctx.HeaderKV{{Name: "X-Forwarded-For", Value: "198.51.100.7"}},
	})
	if err != nil {
		t.Fatalf("CheckEntry failed: %v", err)
	}
	if !v.ShouldBlock() || v.RuleID != "appsec.client_ip_blocked" {
		t.Fatalf("expected whitespace TrustedProxies fallback to XDR_TRUSTED_PROXIES to block, got %+v", v)
	}

	// Whitespace-only Labels["group"] (non-empty) and dirty/duplicate keys must fail closed!
	if bBadVal, err := New(ctx, Config{
		ServiceName: "bridge-r2b-bad-val",
		Labels:      map[string]string{"group": "   "},
		Group:       "canary",
		PoolSize:    1,
	}); err == nil {
		_ = bBadVal.Close(ctx)
		t.Fatalf("expected non-empty whitespace Labels[group] to fail closed")
	}
	if bDirtyKey, err := New(ctx, Config{
		ServiceName: "bridge-r2b-dirty-key",
		Labels:      map[string]string{"group\x00": ""},
		Group:       "canary",
		PoolSize:    1,
	}); err == nil {
		_ = bDirtyKey.Close(ctx)
		t.Fatalf("expected control-char group label key to fail closed")
	}
}

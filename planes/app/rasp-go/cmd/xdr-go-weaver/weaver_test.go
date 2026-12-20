package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsStaticConstantExpr(t *testing.T) {
	consts := map[string]bool{
		"baseQuery": true,
		"wherePart": true,
		"cfgPath":   true,
	}

	cases := []struct {
		name string
		expr string
		want bool
	}{
		{name: "string literal", expr: `"SELECT * FROM users WHERE id = $1"`, want: true},
		{name: "declared const ident", expr: `baseQuery`, want: true},
		{name: "const concatenation", expr: `baseQuery + " " + wherePart`, want: true},
		{name: "parenthesized const concat", expr: `(baseQuery + " LIMIT 10")`, want: true},
		{name: "runtime variable", expr: `dynSQL`, want: false},
		{name: "const plus runtime variable", expr: `baseQuery + userInput`, want: false},
		{name: "fmt.Sprintf call", expr: `fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)`, want: false},
		{name: "struct field selector", expr: `req.Query`, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expr, err := parser.ParseExpr(tc.expr)
			if err != nil {
				t.Fatalf("ParseExpr(%q): %v", tc.expr, err)
			}
			got := IsStaticConstantExpr(expr, consts)
			if got != tc.want {
				t.Fatalf("IsStaticConstantExpr(%q) = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
}

func TestWeaveFileSkipsConstantsAndRewritesDynamicSinks(t *testing.T) {
	const input = `package sample

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
)

const (
	staticSelect = "SELECT id, name FROM users WHERE id = $1"
	staticTail   = " LIMIT 10"
	staticConfig = "/etc/myapp/config.yaml"
)

func runQueries(ctx context.Context, db *sql.DB, userID string, sortCol string) (*sql.Rows, error) {
	// 1. Compile-time constant literal -> MUST be skipped (0ns)
	if _, err := db.QueryContext(ctx, "SELECT 1"); err != nil {
		return nil, err
	}

	// 2. Compile-time const + const concatenation -> MUST be skipped (0ns)
	if _, err := db.QueryContext(ctx, staticSelect+staticTail, userID); err != nil {
		return nil, err
	}

	// 3. Dynamic string concatenation -> MUST be woven
	dynSQL := "SELECT id FROM users ORDER BY " + sortCol
	rows, err := db.QueryContext(ctx, dynSQL)
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func readFiles(ctx context.Context, dynPath string) (*os.File, error) {
	// 4. Static constant path -> MUST be skipped (0ns)
	if f, err := os.Open(staticConfig); err == nil {
		_ = f.Close()
	}

	// 5. Dynamic path -> MUST be woven
	return os.Open(dynPath)
}

func runTool(ctx context.Context, userArg string) *exec.Cmd {
	// 6. All-constant exec -> MUST be skipped (0ns)
	_ = exec.CommandContext(ctx, "/usr/bin/env", "--version")

	// 7. Dynamic fmt.Sprintf argument -> MUST be woven and hoisted once
	return exec.CommandContext(ctx, "git", fmt.Sprintf("--upload-pack=%s", userArg))
}
`

	woven, stats, err := WeaveFile([]byte(input))
	if err != nil {
		t.Fatalf("WeaveFile failed: %v", err)
	}

	if stats.TotalSinks != 7 {
		t.Fatalf("TotalSinks = %d, want 7", stats.TotalSinks)
	}
	if stats.SkippedConstants != 4 {
		t.Fatalf("SkippedConstants = %d, want 4", stats.SkippedConstants)
	}
	if stats.WovenDynamic != 3 {
		t.Fatalf("WovenDynamic = %d, want 3", stats.WovenDynamic)
	}
	if stats.WovenSQL != 1 || stats.WovenFile != 1 || stats.WovenExec != 1 {
		t.Fatalf("unexpected category breakdown: %+v", stats)
	}

	wovenStr := string(woven)
	for _, mustContain := range []string{
		`_xdr_sinks "xdr/planes/app/rasp-go/sinks"`,
		`_xdr_sinks.GuardSQLAny(ctx, dynSQL, false)`,
		`_xdr_sinks.GuardOpen(ctx, dynPath, false)`,
		`_xdr_sinks.GuardCommand(ctx, "git", _xdrArg`,
	} {
		if !strings.Contains(wovenStr, mustContain) {
			t.Fatalf("woven output missing %q:\n%s", mustContain, wovenStr)
		}
	}

	// Constant queries/paths must NOT appear in any Guard* call.
	if strings.Contains(wovenStr, `GuardSQLAny(ctx, "SELECT 1"`) {
		t.Fatalf("static constant SQL was erroneously woven:\n%s", wovenStr)
	}
	if strings.Contains(wovenStr, `GuardOpen(ctx, staticConfig`) {
		t.Fatalf("static constant file open was erroneously woven:\n%s", wovenStr)
	}

	// Verify woven output parses cleanly as valid Go syntax.
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "woven.go", woven, parser.AllErrors); err != nil {
		t.Fatalf("woven Go source has syntax error: %v\n%s", err, wovenStr)
	}
}

func TestWeaveFileShadowedConstIsNotSkipped(t *testing.T) {
	const input = `package shadow

import "os"

const target = "/safe/constant.txt"

func openShadowed(target string) (*os.File, error) {
	return os.Open(target)
}
`

	woven, stats, err := WeaveFile([]byte(input))
	if err != nil {
		t.Fatalf("WeaveFile failed: %v", err)
	}
	if stats.SkippedConstants != 0 || stats.WovenDynamic != 1 || stats.WovenFile != 1 {
		t.Fatalf("parameter shadowing package const must be woven as dynamic, got stats=%+v\n%s", stats, string(woven))
	}
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "shadow_woven.go", woven, parser.AllErrors); err != nil {
		t.Fatalf("woven shadow source has syntax error: %v\n%s", err, string(woven))
	}
}

func TestWeaveFilePureConstantsReturnsUnmodifiedBytes(t *testing.T) {
	const input = `package pure

import "os"

func load() (*os.File, error) {
	return os.Open("/etc/hosts")
}
`
	woven, stats, err := WeaveFile([]byte(input))
	if err != nil {
		t.Fatalf("WeaveFile failed: %v", err)
	}
	if stats.SkippedConstants != 1 || stats.WovenDynamic != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if string(woven) != input {
		t.Fatalf("expected byte-identical source when nothing is woven")
	}
}

func TestWeaveFileChainedCallsDeferGoAndOpenFileFlagsHoist(t *testing.T) {
	const input = `package chains

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
)

func computeFlags() int {
	return os.O_CREATE | os.O_WRONLY
}

func runChained(ctx context.Context, db *sql.DB, q, c, u, p string) error {
	var x string

	// 1. Receiver-chained db.QueryRow(q).Scan(&x)
	if err := db.QueryRow(q).Scan(&x); err != nil {
		return err
	}

	// 2. Receiver-chained db.QueryRowContext(ctx, q).Scan(&x)
	if err := db.QueryRowContext(ctx, q).Scan(&x); err != nil {
		return err
	}

	// 3. Receiver-chained exec.Command("sh", "-c", u).CombinedOutput()
	if _, err := exec.Command("sh", "-c", u).CombinedOutput(); err != nil {
		return err
	}

	// 4. Receiver-chained exec.Command(c).CombinedOutput()
	_, _ = exec.Command(c).CombinedOutput()

	// 5. Receiver-chained exec.Command(c).Run()
	_ = exec.Command(c).Run()

	// 6. defer os.Open(p)
	defer os.Open(p)

	// 7. go exec.Command(c).Run()
	go exec.Command(c).Run()

	// 8. os.OpenFile(p, computeFlags(), 0o600) -> flags must be hoisted once!
	f, err := os.OpenFile(p, computeFlags(), 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
`

	woven, stats, err := WeaveFile([]byte(input))
	if err != nil {
		t.Fatalf("WeaveFile failed: %v", err)
	}
	if stats.WovenSQL != 2 || stats.WovenExec != 4 || stats.WovenFile != 2 || stats.WovenDynamic != 8 {
		t.Fatalf("unexpected weave stats: %+v\n%s", stats, string(woven))
	}

	wovenStr := string(woven)
	for _, mustContain := range []string{
		`_xdr_sinks.GuardSQLAny(ctx, q, false)`,
		`_xdr_sinks.GuardCommand(ctx, "sh", "-c", u)`,
		`_xdr_sinks.GuardCommand(ctx, c)`,
		`_xdr_sinks.GuardOpen(ctx, p, false)`,
		`_xdr_sinks.IsWriteFlag(_xdrFlags`,
	} {
		if !strings.Contains(wovenStr, mustContain) {
			t.Fatalf("woven output missing %q:\n%s", mustContain, wovenStr)
		}
	}

	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "chains_woven.go", woven, parser.AllErrors)
	if err != nil {
		t.Fatalf("woven chained source has syntax error: %v\n%s", err, wovenStr)
	}

	// Verify computeFlags() is invoked only ONCE (hoisted into _xdrFlags and reused in os.OpenFile).
	var flagCalls int
	ast.Inspect(parsed, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "computeFlags" {
				flagCalls++
			}
		}
		return true
	})
	if flagCalls != 1 {
		t.Fatalf("expected computeFlags() to be called exactly once after hoisting, got %d:\n%s", flagCalls, wovenStr)
	}
}

func TestWeaveFileShadowedConstInControlFlowScopes(t *testing.T) {
	const input = `package ctrlshadow

import (
	"context"
	"database/sql"
)

const q = "SELECT 1"

func runShadowed(ctx context.Context, db *sql.DB, dyn func() string, list []string, ch <-chan string, anyVal any) {
	// 1. IfStmt.Init shadows const q (both body and else must weave!)
	if q := dyn(); q != "" {
		_, _ = db.QueryContext(ctx, q)
	} else {
		_, _ = db.QueryContext(ctx, q)
	}

	// 2. ForStmt.Init shadows const q
	for q := dyn(); q != ""; q = "" {
		_, _ = db.QueryContext(ctx, q)
	}

	// 3. RangeStmt.Value shadows const q
	for _, q := range list {
		_, _ = db.QueryContext(ctx, q)
	}

	// 4. RangeStmt.Key shadows const q
	for q := range map[string]int{} {
		_, _ = db.QueryContext(ctx, q)
	}

	// 5. SwitchStmt.Init shadows const q
	switch q := dyn(); q {
	case "a":
		_, _ = db.QueryContext(ctx, q)
	default:
		_, _ = db.QueryContext(ctx, q)
	}

	// 6. TypeSwitchStmt.Assign shadows const q
	switch q := anyVal.(type) {
	case string:
		_, _ = db.QueryContext(ctx, q)
	}

	// 7. CommClause.Comm shadows const q in one case, while default still sees package const q
	select {
	case q := <-ch:
		_, _ = db.QueryContext(ctx, q)
	default:
		_, _ = db.QueryContext(ctx, q) // STILL CONST -> skipped!
	}

	// 8. Outside all inner blocks, package const q is still constant -> skipped!
	_, _ = db.QueryContext(ctx, q)
}
`

	woven, stats, err := WeaveFile([]byte(input))
	if err != nil {
		t.Fatalf("WeaveFile failed: %v", err)
	}
	// Expected: 9 dynamic shadowed sites woven, 2 unshadowed sites (select default + post-blocks) skipped!
	if stats.TotalSinks != 11 || stats.WovenSQL != 9 || stats.WovenDynamic != 9 || stats.SkippedConstants != 2 {
		t.Fatalf("unexpected shadowing weave stats: %+v\n%s", stats, string(woven))
	}

	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "ctrlshadow_woven.go", woven, parser.AllErrors); err != nil {
		t.Fatalf("woven control-flow shadow source has syntax error: %v\n%s", err, string(woven))
	}
}

func TestShouldSkipPackage(t *testing.T) {
	if !shouldSkipPackage("database/sql") {
		t.Fatalf("expected stdlib database/sql to be skipped")
	}
	if !shouldSkipPackage("xdr/planes/app/rasp-go/sinks") {
		t.Fatalf("expected self package to be skipped")
	}
	if shouldSkipPackage("main") {
		t.Fatalf("expected main package to be eligible for weaving")
	}
	if shouldSkipPackage("github.com/acme/checkout/handlers") {
		t.Fatalf("expected user module package to be eligible for weaving")
	}
}

func TestToolexecEndToEndCompileAndRunWovenBinary(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()

	// 1. Build the xdr-go-weaver binary with CGO_ENABLED=0.
	weaverBin := filepath.Join(tmpDir, "xdr-go-weaver")
	buildWeaver := exec.CommandContext(ctx, "go", "build", "-o", weaverBin, ".")
	buildWeaver.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildWeaver.CombinedOutput(); err != nil {
		t.Fatalf("build xdr-go-weaver failed: %v\n%s", err, string(out))
	}

	// 2. Locate planes/app/rasp-go module root for local replace directive.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	raspModRoot := filepath.Clean(filepath.Join(cwd, "..", ".."))

	// 3. Create a minimal target Go app with one constant os.Open and one dynamic os.Open.
	appDir := filepath.Join(tmpDir, "wovenapp")
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}
	goMod := "module example.com/wovenapp\n\ngo 1.24\n\nrequire (\n\txdr/planes/app/rasp-go v0.0.0\n\tgithub.com/tetratelabs/wazero v1.9.0 // indirect\n)\n\nreplace xdr/planes/app/rasp-go => " + raspModRoot + "\n"
	if err := os.WriteFile(filepath.Join(appDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatalf("write app go.mod: %v", err)
	}

	// Copy go.sum from raspModRoot so go build resolves wazero without touching network.
	if sumBytes, err := os.ReadFile(filepath.Join(raspModRoot, "go.sum")); err == nil {
		_ = os.WriteFile(filepath.Join(appDir, "go.sum"), sumBytes, 0o600)
	}

	const appSrc = `package main

import (
	"context"
	"fmt"
	"os"

	rasp "xdr/planes/app/rasp-go"
	"xdr/planes/app/rasp-go/raspctx"
	_ "xdr/planes/app/rasp-go/sinks"
)

const constShadow = "/etc/shadow"

func openDynamic(ctx context.Context, path string) (*os.File, error) {
	return os.Open(path)
}

func openConstant() (*os.File, error) {
	return os.Open(constShadow)
}

func main() {
	ctx := context.Background()
	eng, err := rasp.New(ctx, rasp.Config{ServiceName: "woven-demo"})
	if err != nil {
		panic(err)
	}
	defer func() { _ = eng.Close(ctx) }()
	rasp.SetDefault(eng)

	// 1. Dynamic os.Open must be woven and BLOCKED by RASP before hitting OS.
	reqCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "woven-1",
		ParamValues: []string{"../../../../etc/passwd"},
	})
	_, err = openDynamic(reqCtx, "/var/data/../../../../etc/passwd")
	if !raspctx.IsBlocked(err) {
		fmt.Fprintf(os.Stderr, "expected dynamic os.Open to be blocked by woven guard, got: %v\n", err)
		os.Exit(1)
	}

	// 2. Compile-time constant os.Open was skipped at compile time (not woven -> OS error, not RASP BlockedError).
	_, constErr := openConstant()
	if raspctx.IsBlocked(constErr) {
		fmt.Fprintf(os.Stderr, "constant os.Open should have been skipped by static constant prover\n")
		os.Exit(1)
	}
	fmt.Println("WOVEN_OK")
}
`
	if err := os.WriteFile(filepath.Join(appDir, "main.go"), []byte(appSrc), 0o600); err != nil {
		t.Fatalf("write app main.go: %v", err)
	}

	// 4. Compile target app using `go build -toolexec=<weaverBin>` with CGO_ENABLED=0!
	appBin := filepath.Join(tmpDir, "wovenapp-bin")
	buildApp := exec.CommandContext(ctx, "go", "build", "-toolexec="+weaverBin, "-o", appBin, ".")
	buildApp.Dir = appDir
	buildApp.Env = append(os.Environ(), "CGO_ENABLED=0", "XDR_WEAVER_VERBOSE=1")
	buildOut, err := buildApp.CombinedOutput()
	if err != nil {
		t.Fatalf("go build -toolexec failed: %v\n%s", err, string(buildOut))
	}
	if !strings.Contains(string(buildOut), "skipped_const=1 woven=1") {
		t.Fatalf("expected weaver verbose output reporting skipped_const=1 woven=1, got:\n%s", string(buildOut))
	}

	// 5. Execute the woven binary and confirm dynamic block + static skip!
	runOut, err := exec.CommandContext(ctx, appBin).CombinedOutput()
	if err != nil {
		t.Fatalf("woven binary execution failed: %v\n%s", err, string(runOut))
	}
	if !strings.Contains(string(runOut), "WOVEN_OK") {
		t.Fatalf("unexpected woven binary output: %q", string(runOut))
	}
}

func TestWeaveFileLabeledIfInitSwitchInitAndMultiReturnExec(t *testing.T) {
	const input = `package edgecases

import (
	"context"
	"database/sql"
	"os/exec"
)

func buildQ(u string) string { return "SELECT * FROM users WHERE name = '" + u + "'" }
func multiCmd(arg string) (string, string) { return "git", arg }

func runAll(ctx context.Context, db *sql.DB, u string, flag bool) error {
	var err error
	if flag {
		goto cleanup
	}
	_, err = db.ExecContext(ctx, "SELECT * FROM t WHERE a = "+u)
	if err != nil {
		return err
	}

	if q := buildQ(u); db.Exec(q) != nil {
		return nil
	}

	switch q := buildQ(u); db.Exec(q) {
	case nil:
	}

outer:
	for i := range 2 {
		if i == 1 {
			break outer
		}
		_, _ = db.Exec(buildQ(u))
	}

	_ = exec.Command(multiCmd(u))

cleanup:
	return nil
}
`

	woven, stats, err := WeaveFile([]byte(input))
	if err != nil {
		t.Fatalf("WeaveFile failed: %v", err)
	}
	// 4 SQL sites (ExecContext, IfStmt.Cond, SwitchStmt.Tag, labeled for body) + 1 Exec site.
	if stats.WovenSQL != 4 || stats.WovenExec != 1 || stats.WovenDynamic != 5 {
		t.Fatalf("unexpected weave stats: %+v\n%s", stats, string(woven))
	}
	wovenStr := string(woven)
	if !strings.Contains(wovenStr, "_xdr_sinks.GuardSQLAny(") {
		t.Fatalf("expected GuardSQLAny in woven output:\n%s", wovenStr)
	}
	if !strings.Contains(wovenStr, "_xdr_sinks.WithCommandGuard(ctx).Check(multiCmd(u))") {
		t.Fatalf("expected WithCommandGuard().Check(multiCmd(u)) in woven output:\n%s", wovenStr)
	}
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "edgecases_woven.go", woven, parser.AllErrors); err != nil {
		t.Fatalf("woven edgecases source has syntax error: %v\n%s", err, wovenStr)
	}
}

func TestToolexecRevH12NonSQLGotoLabeledIfInitAndMultiReturnExec(t *testing.T) {
	ctx := t.Context()
	tmpDir := t.TempDir()

	weaverBin := filepath.Join(tmpDir, "xdr-go-weaver")
	buildWeaver := exec.CommandContext(ctx, "go", "build", "-o", weaverBin, ".")
	buildWeaver.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildWeaver.CombinedOutput(); err != nil {
		t.Fatalf("build xdr-go-weaver failed: %v\n%s", err, string(out))
	}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	raspModRoot := filepath.Clean(filepath.Join(cwd, "..", ".."))

	appDir := filepath.Join(tmpDir, "revh12app")
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}
	goMod := "module example.com/revh12app\n\ngo 1.24\n\nrequire (\n\txdr/planes/app/rasp-go v0.0.0\n\tgithub.com/tetratelabs/wazero v1.9.0 // indirect\n)\n\nreplace xdr/planes/app/rasp-go => " + raspModRoot + "\n"
	if err := os.WriteFile(filepath.Join(appDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if sumBytes, err := os.ReadFile(filepath.Join(raspModRoot, "go.sum")); err == nil {
		_ = os.WriteFile(filepath.Join(appDir, "go.sum"), sumBytes, 0o600)
	}

	const appSrc = `package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	rasp "xdr/planes/app/rasp-go"
	"xdr/planes/app/rasp-go/raspctx"
	_ "xdr/planes/app/rasp-go/sinks"
)

type customPayload struct{ ID int }

type nonSQLClient struct{}

func (nonSQLClient) Query(code int) int                        { return code * 2 }
func (nonSQLClient) Exec(p customPayload) int                  { return p.ID + 1 }
func (nonSQLClient) QueryContext(k int, raw []byte) int        { return k + len(raw) }

type fakeDB struct {
	executed int
}

func (f *fakeDB) Exec(q string) error {
	f.executed++
	return nil
}

func (f *fakeDB) ExecContext(ctx context.Context, q string) error {
	f.executed++
	return nil
}

func buildSQL(u string) string {
	return "SELECT * FROM users WHERE name = '" + u + "'"
}

var multiCalls int

func multiReturnCmd(arg string) (string, string) {
	multiCalls++
	return "git", arg
}

func withGotoAndSinks(ctx context.Context, db *fakeDB, u string, skip bool) error {
	var err error
	if skip {
		goto done
	}
	err = db.ExecContext(ctx, "SELECT * FROM items WHERE name = '"+u+"'")
	if err != nil {
		return err
	}
done:
	return nil
}

func withIfInitCondAndLabeledFor(ctx context.Context, db *fakeDB, u string) error {
	if err := db.Exec(buildSQL(u)); err != nil {
		return err
	}
	if q := buildSQL(u); db.Exec(q) != nil {
		return nil
	}
outer:
	for i := range 2 {
		if err := db.Exec(buildSQL(u)); err != nil {
			return err
		}
		if i == 0 {
			break outer
		}
	}
	return nil
}

func runMultiReturnExec(ctx context.Context, arg string) (*exec.Cmd, error) {
	return exec.Command(multiReturnCmd(arg)), nil
}

func main() {
	ctx := context.Background()
	eng, err := rasp.New(ctx, rasp.Config{ServiceName: "rev-h12-demo"})
	if err != nil {
		panic(err)
	}
	defer func() { _ = eng.Close(ctx) }()
	rasp.SetDefault(eng)

	// (a) Non-SQL receivers with .Query(int), .Exec(struct{}), .QueryContext(int, []byte).
	var client nonSQLClient
	if client.Query(21) != 42 || client.Exec(customPayload{ID: 9}) != 10 || client.QueryContext(3, []byte("ab")) != 5 {
		fmt.Fprintln(os.Stderr, "non-SQL receiver returned unexpected value")
		os.Exit(1)
	}

	// (b) goto + guarded SQL: skip path skips cleanly, attack path blocks!
	db := &fakeDB{}
	if err := withGotoAndSinks(ctx, db, "ignored", true); err != nil {
		fmt.Fprintf(os.Stderr, "goto skip path failed: %v\n", err)
		os.Exit(1)
	}
	sqliCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "h12-sqli",
		ParamValues: []string{"' OR 1=1 --"},
	})
	if err := withGotoAndSinks(sqliCtx, db, "' OR 1=1 --", false); !raspctx.IsBlocked(err) {
		fmt.Fprintf(os.Stderr, "expected goto SQLi path to be blocked, got: %v\n", err)
		os.Exit(1)
	}

	// (c) if init + cond + labeled for: benign succeeds, attack blocks!
	if err := withIfInitCondAndLabeledFor(ctx, db, "alice"); err != nil {
		fmt.Fprintf(os.Stderr, "benign if/labeled path failed: %v\n", err)
		os.Exit(1)
	}
	if err := withIfInitCondAndLabeledFor(sqliCtx, db, "' OR 1=1 --"); !raspctx.IsBlocked(err) {
		fmt.Fprintf(os.Stderr, "expected if/labeled SQLi path to be blocked, got: %v\n", err)
		os.Exit(1)
	}

	// (d) exec.Command(multiReturnCmd(...)): benign runs & evaluates once; attack blocks!
	cmd, err := runMultiReturnExec(ctx, "--version")
	if err != nil || cmd == nil || multiCalls != 1 {
		fmt.Fprintf(os.Stderr, "benign multi-return exec failed: cmd=%v err=%v calls=%d\n", cmd, err, multiCalls)
		os.Exit(1)
	}
	cmdCtx := raspctx.WithRequestScope(ctx, &raspctx.RequestScope{
		RequestID:   "h12-cmd",
		ParamValues: []string{"--upload-pack=sh -c id"},
	})
	if _, err := runMultiReturnExec(cmdCtx, "--upload-pack=sh -c id"); !raspctx.IsBlocked(err) {
		fmt.Fprintf(os.Stderr, "expected multi-return exec.Command injection to be blocked, got: %v\n", err)
		os.Exit(1)
	}
	if multiCalls != 2 {
		fmt.Fprintf(os.Stderr, "expected multiReturnCmd to be evaluated exactly once per call, got %d\n", multiCalls)
		os.Exit(1)
	}

	fmt.Println("REV_H12_OK")
}
`
	if err := os.WriteFile(filepath.Join(appDir, "main.go"), []byte(appSrc), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	appBin := filepath.Join(tmpDir, "revh12app-bin")
	buildApp := exec.CommandContext(ctx, "go", "build", "-toolexec="+weaverBin, "-o", appBin, ".")
	buildApp.Dir = appDir
	buildApp.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildApp.CombinedOutput(); err != nil {
		t.Fatalf("go build -toolexec failed for REV-H12 app: %v\n%s", err, string(out))
	}

	runOut, err := exec.CommandContext(ctx, appBin).CombinedOutput()
	if err != nil {
		t.Fatalf("REV-H12 woven binary execution failed: %v\n%s", err, string(runOut))
	}
	if !strings.Contains(string(runOut), "REV_H12_OK") {
		t.Fatalf("unexpected REV-H12 output: %q", string(runOut))
	}
}

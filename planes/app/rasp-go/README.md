# XDR Go RASP (`planes/app/rasp-go`)

100% pure-Go (`CGO_ENABLED=0`), zero-JIT (`PROT_EXEC`-free) Runtime Application Self-Protection for Go services, sharing the deterministic Rust `xdr-appsec-engine` via an embedded zero-import WebAssembly binary (`xdr_appsec_ffi.wasm`) executed in `wazero`'s pure-Go Interpreter.

## Architecture (4-Part Isomorphic RASP)

- `raspctx/` (**`context/`**): Request-scoped `context.Context` propagation (`RequestScope`), W3C `traceparent` parser, shared `Verdict` / `BlockedError`, and `net/http` middleware enforcing HTTP 503 circuit isolation, entry virtual patches, and surgical HTTP 403 abort recovery.
- `sinks/` (**`sinks_common/`**):
  - `sql.go`: `CheckSQL` with pure-Go O(1) static parameterized fast-path (`FastPathHits`) + multi-dialect SQLi & `ORDER BY` identifier guard + `database/sql/driver` wrappers (`WrapDriver` / `WrapConnector` / `RegisterDriver`).
  - `exec.go`: `CommandContext` & `ShellCommandContext` inspecting shell metacharacters and direct `execve(argv[])` dangerous flag injection.
  - `fs.go`: `Open`, `OpenFile`, `ReadFile`, `WriteFile` blocking path traversal, NUL bytes, Windows UNC/ADS, and sensitive file access.
- `detectors/` (**`detectors_vm/`**):
  - `ssrf.go`: `SafeDialer` using `net.Dialer.Control` (post-DNS kernel socket check before `connect(2)` leaves the machine) + `SafeTransport` / `SafeHTTPClient`.
  - `archive.go`: `SafeExtractZip` & `SafeExtractTar` blocking Zip-Slip, escaping symlinks/hardlinks, and two-stage symlink directory escapes.
  - `template.go`: `CheckTemplate`, `SafeParseTextTemplate`, `SafeParseHTMLTemplate` parsing Go templates with `text/template/parse` to block SSTI gadgets (`call`, reflection/exec methods, sensitive field traversals, and tainted action injections).
- `internal/wasmbridge/` (**`bridge/`**): Embeds `xdr_appsec_ffi.wasm` via `//go:embed`, executes exclusively in `wazero.NewRuntimeConfigInterpreter()`, implements the compact `XDRB`/`XDRV` binary TLV codec, Ed25519 CNCF DSSE v1 policy hot-reloading, workload isolation, forensic dump staging, OCSF JSONL draining, and optional pure-Go background JSONL / OTLP-HTTP flushing & static DSSE file watching.
- `cmd/xdr-go-weaver/`: Compile-time `-toolexec` AST weaver (`go build -toolexec=xdr-go-weaver ...`) with a static constant prover (`IsStaticConstantExpr`) that skips compile-time constant SQL/paths with 0ns runtime cost while weaving RASP guards into dynamic sinks.

## Quick Verification

```bash
CGO_ENABLED=0 go test -v ./...
go vet ./...
```

## Compile-Time AST Weaving

```bash
go build -o ./bin/xdr-go-weaver ./cmd/xdr-go-weaver
go build -toolexec=$PWD/bin/xdr-go-weaver ./...
```

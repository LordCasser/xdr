# `xdr-rasp` (Python In-Process RASP Agent)

Zero-dependency Python 3.9–3.14+ (and free-threaded 3.13t safe) in-process RASP agent backed by the shared pure-Rust `libxdr_appsec_ffi` runtime via `ctypes`.

## Architecture

- `xdr_rasp.bridge`:
  - `tlv.py`: Zero-JSON binary TLV (`XDRB` v1) frame encoder and fixed 64-byte `VerdictWire` (`XDRV`) decoder matching `crates/xdr-appsec-engine/src/wire.rs`.
  - `native.py`: `ctypes.CDLL` binding for `libxdr_appsec_ffi.{dylib,so,dll}`, thread-safe `RaspAgent` with in-flight call draining on shutdown, automatic native buffer reclamation via `xdr_rasp_free_buf`, `RaspSecurityBlocked` (403), and `RaspCircuitIsolated` (503).
- `xdr_rasp.context`:
  - `scope.py`: `contextvars.ContextVar` `RequestScope` (sync & async) and W3C `traceparent` parser.
  - `middleware.py`: PEP 3333 `WSGIRaspMiddleware` and ASGI 3.0 `ASGIRaspMiddleware` with bounded query/form/JSON parameter extraction, 503 circuit isolation, and 403 surgical blocking.
- `xdr_rasp.sinks_common`:
  - `sql.py`: PEP 249 DB-API 2.0 `ProtectedConnection`/`ProtectedCursor` (`sqlite3`, `mysql`, `postgres`, `mssql`, `ansi`) with static parameterized query fast-path and `ORDER BY` injection protection.
  - `command.py`: `safe_popen`, `safe_run`, `safe_check_output`, and `safe_system` guarding shell metacharacter injection and direct `argv[]` dangerous flags.
  - `filesystem.py`: `safe_open`, `safe_extract_zip`, and `safe_extract_tar` guarding multi-layer encoded path traversal, sensitive file access, and Zip-Slip.
  - `ssrf.py`: Post-DNS `socket.getaddrinfo` single-resolution IP pinning (`safe_create_connection`, `safe_urlopen`, `check_ssrf`) defeating DNS Rebinding, IPv4-mapped IPv6 (`::ffff:169.254.169.254`), and cloud IMDS.
- `xdr_rasp.detectors_vm`:
  - `pickle_yaml.py`: Dual-layer Pickle protection (Rust `py_pickle.rs` raw opcode stream scan + `SafeUnpickler.find_class`) and `check_yaml_load` unsafe loader guard.
  - `ssti_eval.py`: Request-scoped tainted `safe_eval`/`safe_exec`/`safe_compile` and Jinja2 SSTI dunder-escape (`__subclasses__`, `__mro__`, `__globals__`, `__builtins__`, `__class__`) detection.
  - `memshell_routes.py`: `protect_web_app` guarding Flask/FastAPI/Starlette dynamic route and hook registration during active HTTP requests with `stage_class_dump` forensic staging.
  - `xxe_audit.py`: XML `<!ENTITY`/external `DOCTYPE` XXE guard and PEP 578 `sys.addaudithook` integration (`os.system`, `subprocess.Popen`, `pickle.find_class`).

## Shared Library Discovery

`xdr_rasp` locates `libxdr_appsec_ffi` in this order:
1. Explicit `lib_path=...` argument to `RaspAgent`
2. Environment variable `XDR_RASP_LIB_PATH`
3. Bundled library beside `xdr_rasp/bridge/native.py`
4. Workspace `target/release/` then `target/debug/` relative to package ancestors

## Verification

```bash
python3 -m unittest discover -s planes/app/rasp-python/tests -v
```

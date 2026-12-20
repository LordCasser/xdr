# XDR JVM RASP Agent (`planes/app/rasp-java`)

In-process JVM Runtime Application Self-Protection (RASP) and memory-shell defense module bridging OpenJDK 17–23 bytecode instrumentation and VM-native detectors to the shared Rust `xdr-appsec-ffi` / `xdr-appsec-engine` core via zero-JSON binary TLV (`XDRB` / `XDRV`) over JNI.

## Module Layout

- `rasp-bootstrap-spy/`: Zero-dependency Bootstrap ClassLoader dispatcher (`SpyDispatcher`, `SpyListener`) with volatile lock-free dispatch and per-thread re-entrancy guarding (zero `synchronized` blocks).
- `rasp-agent/`: `-javaagent` (`premain` / `agentmain`) with four-part architecture:
  - `io.xdr.rasp.bridge`: Exact JNI binding (`NativeBridge`), binary TLV codec (`TlvCodec`), 64-byte `Verdict`, `ReentrantReadWriteLock`-guarded `RaspRuntimeClient`, `RaspSecurityException`.
  - `io.xdr.rasp.context`: Strictly bounded `RequestScope` (< 1 KiB metadata cap decoupled from dedicated 64-param / 16 KiB parameter taint budget) with W3C `traceparent` parsing and plain `ThreadLocal` `ContextHolder` (opt-in `wrap(Runnable/Callable)` propagation, zero carrier-thread pinning).
  - `io.xdr.rasp.sinks`: JDBC `SqlInterceptor` (multi-dialect + parameterized zero-FP + `ORDER BY` guard), `CommandInterceptor` (with shell launcher reassembly in `checkRuntimeExec`), `FileInterceptor` (path traversal & Zip-Slip), `SsrfSocketInterceptor` (canonical pre-`connect(2)` post-DNS real IP & IMDS DNS-rebinding defense).
  - `io.xdr.rasp.detectors`: `DeserializationDetector` (runtime superclass/interface walk + 256-frame `StackWalker`), `JndiDetector` (remote URI including schemeless `corbaname:`/`iiopname:` & local `BeanFactory`/`MemoryUserDatabaseFactory`/`MailSessionFactory`/`SendMailFactory`/`JdbcDataSourceFactory`/`MethodInvokingFactoryBean` bypass blocker), `ExpressionDetector` (256-frame `StackWalker` SpEL/OGNL/MVEL/EL/Groovy/BeanShell/Thymeleaf/`javax.script` correlation with high-risk reflection target filtering), `MemshellTransformer` (OW2 ASM 9.7.1 codeless `0xCAFEBABE` class & `.class`-resource verification, bounded 1024-entry SHA-256 `DumpStore` tracking, and default JDK/container method-entry bytecode weaving), `RuntimeRegistrationGuard`, and `XxeHardener`.

## Running Tests

Ensure `target/release/libxdr_appsec_ffi.{dylib,so,dll}` is built (or set `XDR_RASP_LIB_PATH` / `-Dxdr.rasp.lib=...`), then run:

```bash
cd planes/app/rasp-java
mvn test
```

## Attaching as `-javaagent`

```bash
java \
  -Dxdr.rasp.lib=/path/to/libxdr_appsec_ffi.so \
  -javaagent:rasp-agent/target/rasp-agent-0.1.0-SNAPSHOT.jar=spyJar=rasp-bootstrap-spy/target/rasp-bootstrap-spy-0.1.0-SNAPSHOT.jar \
  -jar app.jar
```

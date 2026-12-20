package io.xdr.rasp.bridge;

import io.xdr.rasp.context.RequestScope;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe {@link AutoCloseable} handle over the native Rust {@code xdr-appsec-ffi} runtime.
 *
 * <p>Handles native library auto-discovery via {@link NativeBridge#ensureLoaded()}, binary TLV
 * framing via {@link TlvCodec}, DSSE policy updates, bytecode dump staging, OCSF JSONL draining,
 * and fail-safe {@link RaspSecurityException} enforcement.
 *
 * <p>All JNI operations hold a Virtual-Thread-safe {@link ReentrantReadWriteLock} read lock while
 * verifying {@code handle != 0}; {@link #close()} acquires the exclusive write lock, atomically
 * transitions the handle to {@code 0}, and only then invokes {@link NativeBridge#shutdown(long)},
 * eliminating native handle use-after-free races without carrier-thread pinning.
 */
public final class RaspRuntimeClient implements AutoCloseable {

    private static final String DEFAULT_CONFIG_JSON =
            "{\"runtime_kind\":\"jvm\",\"service_name\":\"xdr-rasp-java\"}";

    private final AtomicLong handle;
    private final ReentrantReadWriteLock handleLock = new ReentrantReadWriteLock();

    private RaspRuntimeClient(long nativeHandle) {
        this.handle = new AtomicLong(nativeHandle);
    }

    public static RaspRuntimeClient createDefault() {
        return create(DEFAULT_CONFIG_JSON);
    }

    public static RaspRuntimeClient create(String cfgJson) {
        NativeBridge.ensureLoaded();
        byte[] bytes =
                (cfgJson == null || cfgJson.isBlank() ? DEFAULT_CONFIG_JSON : cfgJson)
                        .getBytes(StandardCharsets.UTF_8);
        long h = NativeBridge.init(bytes);
        if (h == 0L) {
            throw new IllegalStateException("NativeBridge.init returned null handle for RASP config");
        }
        return new RaspRuntimeClient(h);
    }

    public static int nativeAbiVersion() {
        NativeBridge.ensureLoaded();
        return NativeBridge.abiVersion();
    }

    public int abiVersion() {
        return NativeBridge.abiVersion();
    }

    public boolean isOpen() {
        return handle.get() != 0L;
    }

    public int applyPolicyDsse(String dsseJson, String trustStateJson) {
        if (dsseJson == null) {
            return -1;
        }
        byte[] dsseBytes = dsseJson.getBytes(StandardCharsets.UTF_8);
        byte[] trustBytes =
                (trustStateJson == null || trustStateJson.isEmpty())
                        ? null
                        : trustStateJson.getBytes(StandardCharsets.UTF_8);
        handleLock.readLock().lock();
        try {
            long h = handle.get();
            if (h == 0L) {
                return -1;
            }
            return NativeBridge.applyPolicyDsse(h, dsseBytes, trustBytes);
        } finally {
            handleLock.readLock().unlock();
        }
    }

    public int setWorkloadIsolation(boolean isolated) {
        handleLock.readLock().lock();
        try {
            long h = handle.get();
            if (h == 0L) {
                return -1;
            }
            return NativeBridge.setWorkloadIsolation(h, isolated);
        } finally {
            handleLock.readLock().unlock();
        }
    }

    public Verdict evalTlv(byte[] frame) {
        if (frame == null) {
            return Verdict.allow();
        }
        byte[] raw;
        handleLock.readLock().lock();
        try {
            long h = handle.get();
            if (h == 0L) {
                return Verdict.allow();
            }
            raw = NativeBridge.evalTlv(h, frame);
        } finally {
            handleLock.readLock().unlock();
        }
        if (raw == null || raw.length != Verdict.WIRE_LEN) {
            return Verdict.allow();
        }
        return TlvCodec.decodeVerdict(raw);
    }

    public Verdict checkEntry(RequestScope scope) {
        return evalTlv(TlvCodec.encodeCheckEntry(scope));
    }

    public Verdict checkEntryOrThrow(RequestScope scope) {
        Verdict verdict = checkEntry(scope);
        enforceVerdict(verdict, "HTTP entry check", null);
        return verdict;
    }

    public Verdict evaluateSql(
            RequestScope scope,
            TlvCodec.SqlDialect dialect,
            String query,
            boolean parameterized) {
        return evalTlv(TlvCodec.encodeSqlSink(scope, dialect, query, parameterized));
    }

    public Verdict evaluateCommand(
            RequestScope scope, String program, List<String> args, boolean viaShell) {
        return evalTlv(TlvCodec.encodeCommandSink(scope, program, args, viaShell));
    }

    public Verdict evaluateFileAccess(
            RequestScope scope, String path, boolean write, String archiveRoot) {
        return evalTlv(TlvCodec.encodeFileAccessSink(scope, path, write, archiveRoot));
    }

    public Verdict evaluateSsrf(
            RequestScope scope, String hostOrUrl, List<String> resolvedIps, int port) {
        return evalTlv(TlvCodec.encodeSsrfSink(scope, hostOrUrl, resolvedIps, port));
    }

    public Verdict evaluateJvmClassLoad(
            RequestScope scope, String className, boolean hasCodeSource, byte[] bytecode) {
        return evalTlv(TlvCodec.encodeJvmClassLoadSink(scope, className, hasCodeSource, bytecode));
    }

    public Verdict evaluateDeserTarget(
            RequestScope scope, String typeName, List<String> hierarchy, String jndiUri) {
        return evalTlv(
                TlvCodec.encodeDeserTargetSink(scope, "jvm", typeName, hierarchy, jndiUri));
    }

    public Verdict reportVmDetection(
            RequestScope scope,
            String detectorId,
            String category,
            boolean highConfidence,
            String summary,
            String evidence,
            List<String> stackFrames,
            String dumpId) {
        return evalTlv(
                TlvCodec.encodeVmDetectionReport(
                        scope,
                        "jvm",
                        detectorId,
                        category,
                        highConfidence,
                        summary,
                        evidence,
                        stackFrames,
                        dumpId));
    }

    /**
     * Stages runtime bytecode in the native SHA-256 deduplicated {@code DumpStore}.
     *
     * @return 64-char lowercase hex SHA-256 {@code dump_id}, or {@code null} on failure.
     */
    public String stageClassDump(String label, byte[] bytecode) {
        if (bytecode == null || bytecode.length == 0) {
            return null;
        }
        byte[] labelBytes =
                (label == null ? "unknown" : label).getBytes(StandardCharsets.UTF_8);
        byte[] idBytes;
        handleLock.readLock().lock();
        try {
            long h = handle.get();
            if (h == 0L) {
                return null;
            }
            idBytes = NativeBridge.stageClassDump(h, labelBytes, bytecode);
        } finally {
            handleLock.readLock().unlock();
        }
        if (idBytes == null || idBytes.length != 64) {
            return null;
        }
        return new String(idBytes, StandardCharsets.UTF_8);
    }

    public String popEventsJsonl(int maxEvents) {
        if (maxEvents <= 0) {
            return "";
        }
        byte[] raw;
        handleLock.readLock().lock();
        try {
            long h = handle.get();
            if (h == 0L) {
                return "";
            }
            raw = NativeBridge.popEventsJsonl(h, maxEvents);
        } finally {
            handleLock.readLock().unlock();
        }
        return (raw == null || raw.length == 0) ? "" : new String(raw, StandardCharsets.UTF_8);
    }

    public String healthJson() {
        byte[] raw;
        handleLock.readLock().lock();
        try {
            long h = handle.get();
            if (h == 0L) {
                return "{}";
            }
            raw = NativeBridge.healthJson(h);
        } finally {
            handleLock.readLock().unlock();
        }
        return (raw == null || raw.length == 0) ? "{}" : new String(raw, StandardCharsets.UTF_8);
    }

    public void enforceVerdict(Verdict verdict, String contextDetail, String dumpId) {
        if (verdict != null && verdict.shouldBlock()) {
            throw new RaspSecurityException(verdict, contextDetail, dumpId);
        }
    }

    @Override
    public void close() {
        handleLock.writeLock().lock();
        try {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                NativeBridge.shutdown(h);
            }
        } finally {
            handleLock.writeLock().unlock();
        }
    }
}

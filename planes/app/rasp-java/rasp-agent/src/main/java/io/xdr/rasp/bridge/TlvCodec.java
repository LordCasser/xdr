package io.xdr.rasp.bridge;

import io.xdr.rasp.context.RequestScope;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Zero-JSON binary TLV request encoder ({@code "XDRB"} v1) and 64-byte {@code VerdictWire}
 * decoder matching {@code crates/xdr-appsec-engine/src/wire.rs}.
 *
 * <p>Uses an unsynchronized growable byte buffer so hot-path framing never acquires locks.
 */
public final class TlvCodec {

    public static final byte WIRE_VERSION = 1;
    public static final int WIRE_HEADER_LEN = 10;

    public static final byte FRAME_EVAL_LEXICAL_SINK = 1;
    public static final byte FRAME_REPORT_VM_DETECTION = 2;
    public static final byte FRAME_CHECK_ENTRY = 3;

    public static final byte SINK_FLAG_PRIMARY_BIT = 0x01;

    // Request context tags (0x01..=0x0D)
    public static final byte TAG_REQUEST_ID = 0x01;
    public static final byte TAG_TRACE_ID = 0x02;
    public static final byte TAG_SPAN_ID = 0x03;
    public static final byte TAG_CLIENT_IP = 0x04;
    public static final byte TAG_METHOD = 0x05;
    public static final byte TAG_PATH = 0x06;
    public static final byte TAG_ROUTE = 0x07;
    public static final byte TAG_USER_ID = 0x08;
    public static final byte TAG_PARAM_VALUE = 0x09;
    public static final byte TAG_HEADER_KV = 0x0A;
    public static final byte TAG_QUERY = 0x0B;
    public static final byte TAG_PEER_IP = 0x0C;
    public static final byte TAG_CLIENT_IP_TRUST = 0x0D;

    // Sink evaluation tags (0x20..=0x26)
    public static final byte TAG_SINK_KIND = 0x20;
    public static final byte TAG_DIALECT = 0x21;
    public static final byte TAG_SINK_FLAGS = 0x22;
    public static final byte TAG_TARGET_PRIMARY = 0x23;
    public static final byte TAG_TARGET_SECONDARY = 0x24;
    public static final byte TAG_PORT_U16 = 0x25;
    public static final byte TAG_RAW_BYTES = 0x26;

    // VM detection report tags (0x30..=0x37)
    public static final byte TAG_VM_RUNTIME = 0x30;
    public static final byte TAG_VM_DETECTOR_ID = 0x31;
    public static final byte TAG_VM_CATEGORY = 0x32;
    public static final byte TAG_VM_HIGH_CONFIDENCE = 0x33;
    public static final byte TAG_VM_SUMMARY = 0x34;
    public static final byte TAG_VM_EVIDENCE = 0x35;
    public static final byte TAG_VM_STACK_FRAME = 0x36;
    public static final byte TAG_VM_DUMP_ID = 0x37;

    public enum SinkKind {
        SQL((byte) 1),
        COMMAND_EXEC((byte) 2),
        FILE_ACCESS((byte) 3),
        SSRF_CONNECT((byte) 4),
        JVM_CLASS_LOAD((byte) 5),
        PYTHON_PICKLE((byte) 6),
        DESER_TARGET((byte) 7);

        private final byte code;

        SinkKind(byte code) {
            this.code = code;
        }

        public byte code() {
            return code;
        }
    }

    public enum SqlDialect {
        ANSI((byte) 0),
        MYSQL((byte) 1),
        POSTGRES((byte) 2),
        SQLITE((byte) 3),
        MSSQL((byte) 4);

        private final byte code;

        SqlDialect(byte code) {
            this.code = code;
        }

        public byte code() {
            return code;
        }
    }

    private TlvCodec() {}

    public static Verdict decodeVerdict(byte[] bytes) {
        return Verdict.fromWireBytes(bytes);
    }

    public static byte[] encodeCheckEntry(RequestScope scope) {
        Writer w = new Writer(FRAME_CHECK_ENTRY, 0, 256);
        w.pushRequest(scope);
        return w.finish();
    }

    public static byte[] encodeSqlSink(
            RequestScope scope, SqlDialect dialect, String query, boolean parameterized) {
        Writer w = new Writer(FRAME_EVAL_LEXICAL_SINK, 0, 256);
        w.pushRequest(scope);
        w.pushByte(TAG_SINK_KIND, SinkKind.SQL.code());
        w.pushByte(TAG_DIALECT, (dialect == null ? SqlDialect.ANSI : dialect).code());
        w.pushByte(TAG_SINK_FLAGS, parameterized ? SINK_FLAG_PRIMARY_BIT : 0);
        w.pushString(TAG_TARGET_PRIMARY, query == null ? "" : query);
        return w.finish();
    }

    public static byte[] encodeCommandSink(
            RequestScope scope, String program, List<String> args, boolean viaShell) {
        Writer w = new Writer(FRAME_EVAL_LEXICAL_SINK, 0, 256);
        w.pushRequest(scope);
        w.pushByte(TAG_SINK_KIND, SinkKind.COMMAND_EXEC.code());
        w.pushByte(TAG_SINK_FLAGS, viaShell ? SINK_FLAG_PRIMARY_BIT : 0);
        w.pushString(TAG_TARGET_PRIMARY, program == null ? "" : program);
        if (args != null) {
            for (String arg : args) {
                if (arg != null) {
                    w.pushString(TAG_TARGET_SECONDARY, arg);
                }
            }
        }
        return w.finish();
    }

    public static byte[] encodeFileAccessSink(
            RequestScope scope, String path, boolean write, String archiveRoot) {
        Writer w = new Writer(FRAME_EVAL_LEXICAL_SINK, 0, 256);
        w.pushRequest(scope);
        w.pushByte(TAG_SINK_KIND, SinkKind.FILE_ACCESS.code());
        w.pushByte(TAG_SINK_FLAGS, write ? SINK_FLAG_PRIMARY_BIT : 0);
        w.pushString(TAG_TARGET_PRIMARY, path == null ? "" : path);
        if (archiveRoot != null && !archiveRoot.isEmpty()) {
            w.pushString(TAG_TARGET_SECONDARY, archiveRoot);
        }
        return w.finish();
    }

    public static byte[] encodeSsrfSink(
            RequestScope scope, String hostOrUrl, List<String> resolvedIps, int port) {
        Writer w = new Writer(FRAME_EVAL_LEXICAL_SINK, 0, 256);
        w.pushRequest(scope);
        w.pushByte(TAG_SINK_KIND, SinkKind.SSRF_CONNECT.code());
        w.pushString(TAG_TARGET_PRIMARY, hostOrUrl == null ? "" : hostOrUrl);
        if (resolvedIps != null) {
            for (String ip : resolvedIps) {
                if (ip != null && !ip.isEmpty()) {
                    w.pushString(TAG_TARGET_SECONDARY, ip);
                }
            }
        }
        int clampedPort = Math.max(0, Math.min(65535, port));
        w.pushU16(TAG_PORT_U16, clampedPort);
        return w.finish();
    }

    public static byte[] encodeJvmClassLoadSink(
            RequestScope scope, String className, boolean hasCodeSource, byte[] bytecode) {
        int initialCap = 256 + (bytecode == null ? 0 : bytecode.length);
        Writer w = new Writer(FRAME_EVAL_LEXICAL_SINK, 0, initialCap);
        w.pushRequest(scope);
        w.pushByte(TAG_SINK_KIND, SinkKind.JVM_CLASS_LOAD.code());
        w.pushByte(TAG_SINK_FLAGS, hasCodeSource ? SINK_FLAG_PRIMARY_BIT : 0);
        w.pushString(TAG_TARGET_PRIMARY, className == null ? "" : className);
        w.pushBytes(TAG_RAW_BYTES, bytecode == null ? new byte[0] : bytecode);
        return w.finish();
    }

    public static byte[] encodeDeserTargetSink(
            RequestScope scope,
            String runtime,
            String typeName,
            List<String> hierarchy,
            String jndiUri) {
        Writer w = new Writer(FRAME_EVAL_LEXICAL_SINK, 0, 256);
        w.pushRequest(scope);
        w.pushByte(TAG_SINK_KIND, SinkKind.DESER_TARGET.code());
        w.pushNonEmptyString(TAG_DIALECT, runtime == null || runtime.isEmpty() ? "jvm" : runtime);
        w.pushNonEmptyString(TAG_TARGET_PRIMARY, typeName);
        if (hierarchy != null) {
            for (String cls : hierarchy) {
                if (cls != null && !cls.isEmpty()) {
                    w.pushString(TAG_TARGET_SECONDARY, cls);
                }
            }
        }
        if (jndiUri != null && !jndiUri.isEmpty()) {
            if (jndiUri.contains("://")) {
                w.pushString(TAG_TARGET_SECONDARY, jndiUri);
            } else {
                w.pushString(TAG_TARGET_SECONDARY, "jndi:" + jndiUri);
            }
        }
        return w.finish();
    }

    public static byte[] encodeVmDetectionReport(
            RequestScope scope,
            String runtime,
            String detectorId,
            String category,
            boolean highConfidence,
            String summary,
            String evidence,
            List<String> stackFrames,
            String dumpId) {
        Writer w = new Writer(FRAME_REPORT_VM_DETECTION, 0, 512);
        w.pushRequest(scope);
        w.pushNonEmptyString(TAG_VM_RUNTIME, runtime == null || runtime.isEmpty() ? "jvm" : runtime);
        w.pushNonEmptyString(TAG_VM_DETECTOR_ID, detectorId);
        w.pushNonEmptyString(TAG_VM_CATEGORY, category);
        w.pushByte(TAG_VM_HIGH_CONFIDENCE, (byte) (highConfidence ? 1 : 0));
        w.pushNonEmptyString(TAG_VM_SUMMARY, summary);
        w.pushNonEmptyString(TAG_VM_EVIDENCE, evidence);
        if (stackFrames != null) {
            for (String frame : stackFrames) {
                if (frame != null && !frame.isEmpty()) {
                    w.pushString(TAG_VM_STACK_FRAME, frame);
                }
            }
        }
        w.pushNonEmptyString(TAG_VM_DUMP_ID, dumpId);
        return w.finish();
    }

    private static final class Writer {
        private byte[] buf;
        private int pos;
        private int count;

        Writer(byte kind, int flags, int initialCapacity) {
            this.buf = new byte[Math.max(WIRE_HEADER_LEN + 32, initialCapacity)];
            this.buf[0] = 'X';
            this.buf[1] = 'D';
            this.buf[2] = 'R';
            this.buf[3] = 'B';
            this.buf[4] = WIRE_VERSION;
            this.buf[5] = kind;
            this.buf[6] = (byte) ((flags >>> 8) & 0xFF);
            this.buf[7] = (byte) (flags & 0xFF);
            this.buf[8] = 0;
            this.buf[9] = 0;
            this.pos = WIRE_HEADER_LEN;
        }

        void pushRequest(RequestScope scope) {
            if (scope == null || !scope.isPresent()) {
                return;
            }
            pushNonEmptyString(TAG_REQUEST_ID, scope.requestId());
            pushNonEmptyString(TAG_TRACE_ID, scope.traceId());
            pushNonEmptyString(TAG_SPAN_ID, scope.spanId());
            pushNonEmptyString(TAG_CLIENT_IP, scope.clientIp());
            pushNonEmptyString(TAG_PEER_IP, scope.peerIp());
            if (scope.clientIpTrust() != 0) {
                pushByte(TAG_CLIENT_IP_TRUST, scope.clientIpTrust());
            }
            pushNonEmptyString(TAG_METHOD, scope.method());
            pushNonEmptyString(TAG_PATH, scope.path());
            pushNonEmptyString(TAG_ROUTE, scope.route());
            pushNonEmptyString(TAG_USER_ID, scope.userId());
            pushNonEmptyString(TAG_QUERY, scope.query());
            for (String param : scope.paramValues()) {
                pushString(TAG_PARAM_VALUE, param);
            }
            for (Map.Entry<String, String> h : scope.headers()) {
                pushString(TAG_HEADER_KV, h.getKey() + ":" + h.getValue());
            }
        }

        void pushByte(byte tag, byte value) {
            if (count >= 0xFFFF) {
                return;
            }
            ensureCapacity(6);
            count++;
            buf[pos++] = tag;
            buf[pos++] = 0;
            buf[pos++] = 0;
            buf[pos++] = 0;
            buf[pos++] = 1;
            buf[pos++] = value;
        }

        void pushU16(byte tag, int value) {
            if (count >= 0xFFFF) {
                return;
            }
            ensureCapacity(7);
            count++;
            buf[pos++] = tag;
            buf[pos++] = 0;
            buf[pos++] = 0;
            buf[pos++] = 0;
            buf[pos++] = 2;
            buf[pos++] = (byte) ((value >>> 8) & 0xFF);
            buf[pos++] = (byte) (value & 0xFF);
        }

        void pushNonEmptyString(byte tag, String value) {
            if (value != null && !value.isEmpty()) {
                pushString(tag, value);
            }
        }

        void pushString(byte tag, String value) {
            pushBytes(tag, value.getBytes(StandardCharsets.UTF_8));
        }

        void pushBytes(byte tag, byte[] value) {
            if (count >= 0xFFFF) {
                return;
            }
            int len = value.length;
            ensureCapacity(5 + len);
            count++;
            buf[pos++] = tag;
            buf[pos++] = (byte) ((len >>> 24) & 0xFF);
            buf[pos++] = (byte) ((len >>> 16) & 0xFF);
            buf[pos++] = (byte) ((len >>> 8) & 0xFF);
            buf[pos++] = (byte) (len & 0xFF);
            if (len > 0) {
                System.arraycopy(value, 0, buf, pos, len);
                pos += len;
            }
        }

        byte[] finish() {
            buf[8] = (byte) ((count >>> 8) & 0xFF);
            buf[9] = (byte) (count & 0xFF);
            return Arrays.copyOf(buf, pos);
        }

        private void ensureCapacity(int additional) {
            int required = pos + additional;
            if (required <= buf.length) {
                return;
            }
            int nextCap = Math.max(required, buf.length * 2);
            buf = Arrays.copyOf(buf, nextCap);
        }
    }
}

package io.xdr.rasp.bridge;

import java.nio.charset.StandardCharsets;

/**
 * Decoded 64-byte {@code VerdictWire} ({@code "XDRV"}) returned by the native Rust RASP engine.
 */
public final class Verdict {

    public static final int WIRE_LEN = 64;
    public static final byte FLAG_SHOULD_BLOCK = 0x01;
    public static final byte FLAG_EMIT_EVENT = 0x02;
    public static final byte FLAG_BUDGET_EXCEEDED = 0x04;

    public static final int OCSF_CLASS_RASP_DETECTION = 6002;
    public static final int OCSF_CLASS_ENTRY_PATCH = 6003;

    public enum Action {
        ALLOW(0),
        AUDIT_WOULD_BLOCK(1),
        BLOCK_REQUEST(2),
        CIRCUIT_ISOLATED(3),
        FAIL_OPEN_BUDGET(4);

        private final int wireCode;

        Action(int wireCode) {
            this.wireCode = wireCode;
        }

        public int wireCode() {
            return wireCode;
        }

        public static Action fromWireCode(int code) {
            return switch (code) {
                case 0 -> ALLOW;
                case 1 -> AUDIT_WOULD_BLOCK;
                case 2 -> BLOCK_REQUEST;
                case 3 -> CIRCUIT_ISOLATED;
                case 4 -> FAIL_OPEN_BUDGET;
                default -> throw new IllegalArgumentException("Unknown verdict action code: " + code);
            };
        }
    }

    private final Action action;
    private final int httpStatus;
    private final int flags;
    private final String ruleId;
    private final String ioaId;
    private final long detailCode;
    private final int classUid;

    public Verdict(
            Action action,
            int httpStatus,
            int flags,
            String ruleId,
            String ioaId,
            long detailCode,
            int classUid) {
        this.action = action;
        this.httpStatus = httpStatus;
        this.flags = flags;
        this.ruleId = ruleId == null ? "" : ruleId;
        this.ioaId = ioaId == null ? "" : ioaId;
        this.detailCode = detailCode;
        this.classUid = classUid;
    }

    public static Verdict allow() {
        return new Verdict(Action.ALLOW, 200, 0, "", "", 0L, OCSF_CLASS_RASP_DETECTION);
    }

    /** Parses an exact 64-byte {@code VerdictWire} buffer ({@code "XDRV"}). */
    public static Verdict fromWireBytes(byte[] buf) {
        if (buf == null || buf.length != WIRE_LEN) {
            int got = buf == null ? -1 : buf.length;
            throw new IllegalArgumentException(
                    "Invalid VerdictWire length: expected " + WIRE_LEN + ", got " + got);
        }
        if (buf[0] != 'X' || buf[1] != 'D' || buf[2] != 'R' || buf[3] != 'V') {
            throw new IllegalArgumentException("Invalid VerdictWire magic header");
        }
        Action action = Action.fromWireCode(buf[4] & 0xFF);
        int httpStatus = ((buf[5] & 0xFF) << 8) | (buf[6] & 0xFF);
        int flags = buf[7] & 0xFF;
        String ruleId = decodeNulTrimmedUtf8(buf, 8, 28);
        String ioaId = decodeNulTrimmedUtf8(buf, 36, 20);
        long detailCode = readU32Be(buf, 56);
        int classUid = (int) readU32Be(buf, 60);
        return new Verdict(action, httpStatus, flags, ruleId, ioaId, detailCode, classUid);
    }

    public Action action() {
        return action;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public int flags() {
        return flags;
    }

    public String ruleId() {
        return ruleId;
    }

    public String ioaId() {
        return ioaId;
    }

    public long detailCode() {
        return detailCode;
    }

    public int classUid() {
        return classUid;
    }

    public boolean shouldBlock() {
        return (flags & FLAG_SHOULD_BLOCK) != 0
                || action == Action.BLOCK_REQUEST
                || action == Action.CIRCUIT_ISOLATED;
    }

    public boolean shouldEmitEvent() {
        return (flags & FLAG_EMIT_EVENT) != 0 || action != Action.ALLOW;
    }

    public boolean isBudgetExceeded() {
        return (flags & FLAG_BUDGET_EXCEEDED) != 0 || action == Action.FAIL_OPEN_BUDGET;
    }

    public boolean isCircuitIsolated() {
        return action == Action.CIRCUIT_ISOLATED;
    }

    private static String decodeNulTrimmedUtf8(byte[] buf, int offset, int maxLen) {
        int end = 0;
        while (end < maxLen && buf[offset + end] != 0) {
            end++;
        }
        return end == 0 ? "" : new String(buf, offset, end, StandardCharsets.UTF_8);
    }

    private static long readU32Be(byte[] buf, int offset) {
        return ((long) (buf[offset] & 0xFF) << 24)
                | ((long) (buf[offset + 1] & 0xFF) << 16)
                | ((long) (buf[offset + 2] & 0xFF) << 8)
                | ((long) (buf[offset + 3] & 0xFF));
    }

    @Override
    public String toString() {
        return "Verdict{"
                + "action="
                + action
                + ", httpStatus="
                + httpStatus
                + ", ruleId='"
                + ruleId
                + '\''
                + ", ioaId='"
                + ioaId
                + '\''
                + ", classUid="
                + classUid
                + '}';
    }
}

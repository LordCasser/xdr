package io.xdr.rasp.bridge;

/**
 * Runtime security exception thrown when the XDR RASP engine enforces a
 * {@link Verdict.Action#BLOCK_REQUEST} or {@link Verdict.Action#CIRCUIT_ISOLATED} verdict.
 */
public final class RaspSecurityException extends SecurityException {

    private static final long serialVersionUID = 1L;

    private final transient Verdict verdict;
    private final String dumpId;

    public RaspSecurityException(Verdict verdict, String detail) {
        this(verdict, detail, null);
    }

    public RaspSecurityException(Verdict verdict, String detail, String dumpId) {
        super(formatMessage(verdict, detail, dumpId));
        this.verdict = verdict;
        this.dumpId = dumpId == null ? "" : dumpId;
    }

    public Verdict getVerdict() {
        return verdict;
    }

    public int getHttpStatus() {
        return verdict == null ? 403 : verdict.httpStatus();
    }

    public String getRuleId() {
        return verdict == null ? "" : verdict.ruleId();
    }

    public String getIoaId() {
        return verdict == null ? "" : verdict.ioaId();
    }

    public String getDumpId() {
        return dumpId;
    }

    private static String formatMessage(Verdict verdict, String detail, String dumpId) {
        StringBuilder sb = new StringBuilder("XDR RASP blocked request");
        if (verdict != null) {
            sb.append(" [action=").append(verdict.action());
            sb.append(", status=").append(verdict.httpStatus());
            if (!verdict.ruleId().isEmpty()) {
                sb.append(", rule=").append(verdict.ruleId());
            }
            if (!verdict.ioaId().isEmpty()) {
                sb.append(", ioa=").append(verdict.ioaId());
            }
            sb.append(']');
        }
        if (dumpId != null && !dumpId.isEmpty()) {
            sb.append(" dump_id=").append(dumpId);
        }
        if (detail != null && !detail.isEmpty()) {
            sb.append(": ").append(detail);
        }
        return sb.toString();
    }
}

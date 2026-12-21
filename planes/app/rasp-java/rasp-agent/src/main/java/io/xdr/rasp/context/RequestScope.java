package io.xdr.rasp.context;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Immutable, strictly bounded per-request security metadata and parameter taint carrier
 * propagated explicitly across thread and Virtual Thread boundaries.
 *
 * <p>Request metadata ({@code requestId}, {@code traceId}, {@code spanId}, {@code clientIp},
 * {@code peerIp}, {@code method}, {@code path}, {@code route}, {@code query}, {@code userId}, and
 * general {@code headers}) is strictly capped below {@link #MAX_SCOPE_BYTES} (1 KiB). Parameter
 * taint storage is decoupled into a dedicated bounded budget ({@link #MAX_PARAM_COUNT} parameters /
 * {@link #MAX_PARAM_BYTES} = 16 KiB), and {@code X-Forwarded-For} headers are decoupled into a
 * dedicated bounded budget ({@link #MAX_XFF_HEADERS} headers / {@link #MAX_XFF_BYTES} = 4 KiB,
 * trimming from the left on comma boundaries to retain rightmost reverse-proxy hops) so large
 * benign paths or padding headers can never evict malicious parameters or trusted proxy chains.
 *
 * <p>Includes a strict W3C Trace Context {@code traceparent} parser extracting
 * 32-hex {@code trace_id} and 16-hex {@code span_id} for OCSF 6002/6003 correlation.
 */
public final class RequestScope {

    /** Strict upper bound (&lt; 1 KiB) on retained request metadata bytes per active request. */
    public static final int MAX_SCOPE_BYTES = 1024;

    /** Dedicated upper bound on retained taint parameter count (decoupled from metadata cap). */
    public static final int MAX_PARAM_COUNT = 64;

    /** Dedicated upper bound (16 KiB) on retained parameter taint bytes (decoupled from metadata cap). */
    public static final int MAX_PARAM_BYTES = 16 * 1024;

    /** Client IP trust wire values matching {@code xdr-appsec-engine} {@code ClientIpTrust}. */
    public static final byte CLIENT_IP_TRUST_UNTRUSTED = 0;

    public static final byte CLIENT_IP_TRUST_DIRECT_SOCKET = 1;
    public static final byte CLIENT_IP_TRUST_TRUSTED_PROXY = 2;

    /** Dedicated upper bound on retained {@code X-Forwarded-For} header count (exempt from 1 KiB cap). */
    public static final int MAX_XFF_HEADERS = 16;

    /** Dedicated upper bound (4 KiB) on retained {@code X-Forwarded-For} UTF-8 bytes (exempt from 1 KiB cap). */
    public static final int MAX_XFF_BYTES = 4096;

    /**
     * Unparseable fail-closed sentinel emitted (or {@code "_"} when {@code maxBytes < 19}) when the
     * rightmost {@code X-Forwarded-For} header exceeds {@link #MAX_XFF_BYTES} with no valid
     * comma-delimited rightmost suffix.
     */
    public static final String XFF_TRUNCATED_SENTINEL = "_xdr_xff_truncated_";

    /** Per-parameter byte ceiling preventing one oversized benign parameter from starving others. */
    private static final int MAX_SINGLE_PARAM_BYTES = 1024;

    private final String requestId;
    private final String traceId;
    private final String spanId;
    private final String clientIp;
    private final String peerIp;
    private final byte clientIpTrust;
    private final String method;
    private final String path;
    private final String route;
    private final String query;
    private final String userId;
    private final List<Map.Entry<String, String>> headers;
    private final List<String> paramValues;
    private final int estimatedBytes;
    private final int estimatedParamBytes;
    private final int estimatedXffBytes;

    private RequestScope(
            String requestId,
            String traceId,
            String spanId,
            String clientIp,
            String peerIp,
            byte clientIpTrust,
            String method,
            String path,
            String route,
            String query,
            String userId,
            List<Map.Entry<String, String>> headers,
            List<String> paramValues,
            int estimatedBytes,
            int estimatedParamBytes,
            int estimatedXffBytes) {
        this.requestId = requestId;
        this.traceId = traceId;
        this.spanId = spanId;
        this.clientIp = clientIp;
        this.peerIp = peerIp;
        this.clientIpTrust = clientIpTrust;
        this.method = method;
        this.path = path;
        this.route = route;
        this.query = query;
        this.userId = userId;
        this.headers = Collections.unmodifiableList(headers);
        this.paramValues = Collections.unmodifiableList(paramValues);
        this.estimatedBytes = estimatedBytes;
        this.estimatedParamBytes = estimatedParamBytes;
        this.estimatedXffBytes = estimatedXffBytes;
    }

    public static Builder builder() {
        return new Builder();
    }

    public String requestId() {
        return requestId;
    }

    public String traceId() {
        return traceId;
    }

    public String spanId() {
        return spanId;
    }

    public String clientIp() {
        return clientIp;
    }

    public String peerIp() {
        return peerIp;
    }

    public byte clientIpTrust() {
        return clientIpTrust;
    }

    public String method() {
        return method;
    }

    public String path() {
        return path;
    }

    public String route() {
        return route;
    }

    public String query() {
        return query;
    }

    public String userId() {
        return userId;
    }

    public List<Map.Entry<String, String>> headers() {
        return headers;
    }

    public List<String> paramValues() {
        return paramValues;
    }

    /** Returns retained metadata UTF-8 byte count (strictly &lt; {@link #MAX_SCOPE_BYTES}). */
    public int estimatedBytes() {
        return estimatedBytes;
    }

    /** Returns retained parameter taint UTF-8 byte count (&lt;= {@link #MAX_PARAM_BYTES}). */
    public int estimatedParamBytes() {
        return estimatedParamBytes;
    }

    /** Returns retained {@code X-Forwarded-For} UTF-8 byte count (&lt;= {@link #MAX_XFF_BYTES}). */
    public int estimatedXffBytes() {
        return estimatedXffBytes;
    }

    public boolean isPresent() {
        return !requestId.isEmpty()
                || !traceId.isEmpty()
                || !spanId.isEmpty()
                || !clientIp.isEmpty()
                || !peerIp.isEmpty()
                || !method.isEmpty()
                || !path.isEmpty()
                || !route.isEmpty()
                || !query.isEmpty()
                || !userId.isEmpty()
                || !headers.isEmpty()
                || !paramValues.isEmpty();
    }

    /**
     * Parses a W3C Trace Context {@code traceparent} header ({@code vv-traceid-spanid-flags}).
     *
     * @return a 2-element array {@code [traceId, spanId]} in lowercase hex, or {@code null} if invalid.
     */
    public static String[] parseTraceparent(String traceparent) {
        if (traceparent == null) {
            return null;
        }
        String trimmed = traceparent.trim();
        String[] parts = trimmed.split("-");
        if (parts.length < 4) {
            return null;
        }
        String version = parts[0].toLowerCase(Locale.ROOT);
        String traceId = parts[1].toLowerCase(Locale.ROOT);
        String spanId = parts[2].toLowerCase(Locale.ROOT);
        String flags = parts[3].toLowerCase(Locale.ROOT);

        if (!isLowerHex(version, 2) || "ff".equals(version)) {
            return null;
        }
        if (!isLowerHex(traceId, 32) || isAllZeros(traceId)) {
            return null;
        }
        if (!isLowerHex(spanId, 16) || isAllZeros(spanId)) {
            return null;
        }
        if (!isLowerHex(flags, 2)) {
            return null;
        }
        return new String[] {traceId, spanId};
    }

    private static boolean isLowerHex(String value, int expectedLen) {
        if (value == null || value.length() != expectedLen) {
            return false;
        }
        for (int i = 0; i < expectedLen; i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAllZeros(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) != '0') {
                return false;
            }
        }
        return true;
    }

    private static String truncateUtf8(String value, int maxBytes) {
        if (value == null || value.isEmpty() || maxBytes <= 0) {
            return "";
        }
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        if (raw.length <= maxBytes) {
            return value;
        }
        int end = maxBytes;
        // Back off continuation bytes (10xxxxxx) to stay on a valid UTF-8 codepoint boundary.
        while (end > 0 && (raw[end] & 0xC0) == 0x80) {
            end--;
        }
        return new String(raw, 0, end, StandardCharsets.UTF_8);
    }

    private static int utf8Length(String value) {
        return value.isEmpty() ? 0 : value.getBytes(StandardCharsets.UTF_8).length;
    }

    private static int trimmedRightLengthAsciiOws(byte[] raw) {
        if (raw == null) {
            return 0;
        }
        int end = raw.length;
        while (end > 0 && (raw[end - 1] == ' ' || raw[end - 1] == '\t')) {
            end--;
        }
        return end;
    }

    /**
     * Trims an oversized {@code X-Forwarded-For} UTF-8 value from the LEFT on comma boundaries
     * so the rightmost reverse-proxy hops fit within {@code maxBytes}.
     *
     * <p>Fail-closed semantics: trailing ASCII OWS is stripped first; if no valid comma-delimited
     * rightmost suffix fits (including trailing-comma values), older headers
     * ({@code !allowRawTailFallback}) are dropped cleanly ({@code ""}) while the rightmost header
     * ({@code allowRawTailFallback}) emits {@link #XFF_TRUNCATED_SENTINEL} (or {@code "_"} when
     * {@code maxBytes < 19}) so {@code TrustedProxyExtractor} fails closed to {@code UntrustedClaim}.
     */
    private static String trimXffLeftOnCommaUtf8(
            byte[] raw, int maxBytes, boolean allowRawTailFallback) {
        if (raw == null || raw.length == 0 || maxBytes <= 0) {
            return "";
        }
        int len = trimmedRightLengthAsciiOws(raw);
        if (len == 0) {
            return "";
        }
        if (len <= maxBytes) {
            return new String(raw, 0, len, StandardCharsets.UTF_8);
        }
        int bestStart = -1;
        // Trailing comma leaves an empty rightmost hop; fail closed rather than stripping it.
        if (raw[len - 1] != ',') {
            int firstNonSpace = len;
            for (int i = len - 1; i >= 0; i--) {
                byte b = raw[i];
                if (b == ',') {
                    if (firstNonSpace < len && (len - firstNonSpace) <= maxBytes) {
                        bestStart = firstNonSpace;
                    }
                } else if (b != ' ' && b != '\t') {
                    firstNonSpace = i;
                    if ((len - firstNonSpace) > maxBytes) {
                        break;
                    }
                }
            }
        }
        if (bestStart >= 0) {
            return new String(raw, bestStart, len - bestStart, StandardCharsets.UTF_8);
        }
        if (!allowRawTailFallback) {
            return "";
        }
        return maxBytes >= XFF_TRUNCATED_SENTINEL.length() ? XFF_TRUNCATED_SENTINEL : "_";
    }

    public static final class Builder {
        private String requestId = "";
        private String traceId = "";
        private String spanId = "";
        private String clientIp = "";
        private String peerIp = "";
        private byte clientIpTrust = CLIENT_IP_TRUST_UNTRUSTED;
        private String method = "";
        private String path = "";
        private String route = "";
        private String query = "";
        private String userId = "";
        private final List<Map.Entry<String, String>> headers = new ArrayList<>();
        private final List<String> paramValues = new ArrayList<>();

        public Builder requestId(String requestId) {
            this.requestId = nonNull(requestId);
            return this;
        }

        public Builder traceId(String traceId) {
            this.traceId = nonNull(traceId);
            return this;
        }

        public Builder spanId(String spanId) {
            this.spanId = nonNull(spanId);
            return this;
        }

        public Builder traceparent(String headerValue) {
            String[] parsed = parseTraceparent(headerValue);
            if (parsed != null) {
                this.traceId = parsed[0];
                this.spanId = parsed[1];
            }
            return this;
        }

        public Builder clientIp(String clientIp) {
            this.clientIp = nonNull(clientIp);
            return this;
        }

        public Builder peerIp(String peerIp) {
            this.peerIp = nonNull(peerIp);
            return this;
        }

        public Builder clientIpTrust(byte clientIpTrust) {
            this.clientIpTrust = clientIpTrust;
            return this;
        }

        public Builder method(String method) {
            this.method = nonNull(method);
            return this;
        }

        public Builder path(String path) {
            this.path = nonNull(path);
            return this;
        }

        public Builder route(String route) {
            this.route = nonNull(route);
            return this;
        }

        public Builder query(String query) {
            this.query = nonNull(query);
            return this;
        }

        public Builder userId(String userId) {
            this.userId = nonNull(userId);
            return this;
        }

        public Builder addHeader(String name, String value) {
            if (name != null && !name.isEmpty()) {
                String cleanVal = nonNull(value);
                if ("traceparent".equalsIgnoreCase(name) && traceId.isEmpty()) {
                    traceparent(cleanVal);
                }
                headers.add(Map.entry(name, cleanVal));
            }
            return this;
        }

        public Builder addParam(String value) {
            if (value != null && !value.isEmpty()) {
                paramValues.add(value);
            }
            return this;
        }

        public RequestScope build() {
            // Metadata budget: strictly < MAX_SCOPE_BYTES (at most 1023 bytes).
            int remainingMeta = MAX_SCOPE_BYTES - 1;
            int usedMeta = 0;

            String reqId = truncateUtf8(requestId, Math.min(64, remainingMeta));
            usedMeta += utf8Length(reqId);
            remainingMeta -= utf8Length(reqId);

            String tId = truncateUtf8(traceId, Math.min(64, remainingMeta));
            usedMeta += utf8Length(tId);
            remainingMeta -= utf8Length(tId);

            String sId = truncateUtf8(spanId, Math.min(32, remainingMeta));
            usedMeta += utf8Length(sId);
            remainingMeta -= utf8Length(sId);

            String ip = truncateUtf8(clientIp, Math.min(64, remainingMeta));
            usedMeta += utf8Length(ip);
            remainingMeta -= utf8Length(ip);

            String pIp = truncateUtf8(peerIp, Math.min(64, remainingMeta));
            usedMeta += utf8Length(pIp);
            remainingMeta -= utf8Length(pIp);

            String m = truncateUtf8(method, Math.min(16, remainingMeta));
            usedMeta += utf8Length(m);
            remainingMeta -= utf8Length(m);

            String p = truncateUtf8(path, Math.min(192, remainingMeta));
            usedMeta += utf8Length(p);
            remainingMeta -= utf8Length(p);

            String r = truncateUtf8(route, Math.min(128, remainingMeta));
            usedMeta += utf8Length(r);
            remainingMeta -= utf8Length(r);

            String q = truncateUtf8(query, Math.min(128, remainingMeta));
            usedMeta += utf8Length(q);
            remainingMeta -= utf8Length(q);

            String u = truncateUtf8(userId, Math.min(64, remainingMeta));
            usedMeta += utf8Length(u);
            remainingMeta -= utf8Length(u);

            List<Map.Entry<String, String>> boundedHeaders = new ArrayList<>();
            List<Map.Entry<String, String>> rawXffHeaders = new ArrayList<>();
            for (Map.Entry<String, String> h : headers) {
                if ("x-forwarded-for".equalsIgnoreCase(h.getKey())) {
                    rawXffHeaders.add(h);
                    continue;
                }
                if (remainingMeta <= 2) {
                    continue;
                }
                String k = truncateUtf8(h.getKey(), Math.min(48, remainingMeta - 1));
                if (k.isEmpty()) {
                    continue;
                }
                int keyCost = utf8Length(k) + 1; // +1 for ':' separator
                if (keyCost > remainingMeta) {
                    continue;
                }
                String v = truncateUtf8(h.getValue(), Math.min(128, remainingMeta - keyCost));
                int totalCost = keyCost + utf8Length(v);
                boundedHeaders.add(Map.entry(k, v));
                usedMeta += totalCost;
                remainingMeta -= totalCost;
            }

            // Dedicated X-Forwarded-For budget exempt from MAX_SCOPE_BYTES (1 KiB) and 128 B
            // per-header truncation: retain up to MAX_XFF_HEADERS (16) and MAX_XFF_BYTES (4096)
            // total UTF-8 bytes, trimming from the LEFT on comma boundaries so rightmost
            // reverse-proxy hops are always preserved (R1-CRIT-01).
            int usedXffBytes = 0;
            if (!rawXffHeaders.isEmpty()) {
                int startIdx = Math.max(0, rawXffHeaders.size() - MAX_XFF_HEADERS);
                int remainingXff = MAX_XFF_BYTES;
                boolean hasNonEmptyRetained = false;
                List<Map.Entry<String, String>> keptXffRev =
                        new ArrayList<>(rawXffHeaders.size() - startIdx);
                for (int i = rawXffHeaders.size() - 1; i >= startIdx; i--) {
                    if (remainingXff <= 0) {
                        break;
                    }
                    Map.Entry<String, String> entry = rawXffHeaders.get(i);
                    byte[] rawVal = entry.getValue().getBytes(StandardCharsets.UTF_8);
                    int trimmedLen = trimmedRightLengthAsciiOws(rawVal);
                    if (trimmedLen == 0) {
                        keptXffRev.add(Map.entry(entry.getKey(), ""));
                        continue;
                    }
                    if (trimmedLen <= remainingXff) {
                        String retained =
                                trimmedLen == rawVal.length
                                        ? entry.getValue()
                                        : new String(rawVal, 0, trimmedLen, StandardCharsets.UTF_8);
                        keptXffRev.add(Map.entry(entry.getKey(), retained));
                        remainingXff -= trimmedLen;
                        usedXffBytes += trimmedLen;
                        hasNonEmptyRetained = true;
                    } else {
                        String trimmed =
                                trimXffLeftOnCommaUtf8(rawVal, remainingXff, !hasNonEmptyRetained);
                        if (!trimmed.isEmpty()) {
                            keptXffRev.add(Map.entry(entry.getKey(), trimmed));
                            usedXffBytes += utf8Length(trimmed);
                        }
                        break;
                    }
                }
                Collections.reverse(keptXffRev);
                boundedHeaders.addAll(keptXffRev);
            }

            // Dedicated parameter taint budget decoupled from the 1 KiB metadata cap
            // (up to MAX_PARAM_COUNT params and MAX_PARAM_BYTES total).
            int remainingParamBytes = MAX_PARAM_BYTES;
            int usedParamBytes = 0;
            List<String> boundedParams = new ArrayList<>();
            for (String pv : paramValues) {
                if (boundedParams.size() >= MAX_PARAM_COUNT || remainingParamBytes <= 0) {
                    break;
                }
                String clipped =
                        truncateUtf8(pv, Math.min(MAX_SINGLE_PARAM_BYTES, remainingParamBytes));
                if (!clipped.isEmpty()) {
                    int len = utf8Length(clipped);
                    boundedParams.add(clipped);
                    usedParamBytes += len;
                    remainingParamBytes -= len;
                }
            }

            return new RequestScope(
                    reqId,
                    tId,
                    sId,
                    ip,
                    pIp,
                    clientIpTrust,
                    m,
                    p,
                    r,
                    q,
                    u,
                    boundedHeaders,
                    boundedParams,
                    usedMeta,
                    usedParamBytes,
                    usedXffBytes);
        }

        private static String nonNull(String s) {
            return s == null ? "" : s;
        }
    }
}

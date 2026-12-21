package raspctx

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

const (
	defaultMaxBodyInspectBytes int64 = 64 * 1024
	defaultMaxParamValues      int   = 64
	maxJSONDepth               int   = 8

	// Header retention caps: general (non-XFF) headers are capped at 64 while
	// X-Forwarded-For headers are exempted and retained in wire order up to
	// 16 headers / 4096 UTF-8 bytes total (retaining rightmost comma-delimited hops).
	MaxGeneralHeaders int = 64
	MaxXFFHeaders     int = 16
	MaxXFFTotalBytes  int = 4096

	// XFFTruncatedSentinel is emitted (or "_" when remaining < 19) when the
	// rightmost X-Forwarded-For header exceeds the byte budget with no valid
	// comma-delimited rightmost suffix, forcing TrustedProxyExtractor to fail
	// closed to IpTrust::UntrustedClaim rather than slicing mid-IP or spaces.
	XFFTruncatedSentinel string = "_xdr_xff_truncated_"
)

var requestSeq atomic.Uint64

// EntryChecker evaluates request entry virtual patches and workload circuit isolation.
// Satisfied directly by *wasmbridge.Bridge and *rasp.Engine.
type EntryChecker interface {
	CheckEntry(ctx context.Context, scope *RequestScope) (Verdict, error)
}

// MiddlewareOption customizes HTTP middleware behavior.
type MiddlewareOption func(*middlewareConfig)

type middlewareConfig struct {
	maxBodyInspectBytes int64
	maxParamValues      int
	routeResolver       func(*http.Request) string
	userIDResolver      func(*http.Request) string
	onBlocked           func(w http.ResponseWriter, r *http.Request, v Verdict)
}

// WithMaxBodyInspectBytes limits how many request body bytes are inspected for parameter extraction.
func WithMaxBodyInspectBytes(limit int64) MiddlewareOption {
	return func(c *middlewareConfig) {
		if limit > 0 {
			c.maxBodyInspectBytes = limit
		}
	}
}

// WithMaxParamValues limits how many extracted user parameter values are attached to RequestScope.
func WithMaxParamValues(limit int) MiddlewareOption {
	return func(c *middlewareConfig) {
		if limit > 0 {
			c.maxParamValues = limit
		}
	}
}

// WithRouteResolver supplies a custom route template extractor (e.g. from a router).
func WithRouteResolver(fn func(*http.Request) string) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.routeResolver = fn
	}
}

// WithUserIDResolver supplies a custom authenticated user ID extractor.
func WithUserIDResolver(fn func(*http.Request) string) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.userIDResolver = fn
	}
}

// WithBlockedHandler overrides the default HTTP 403/503 JSON block response renderer.
func WithBlockedHandler(fn func(w http.ResponseWriter, r *http.Request, v Verdict)) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.onBlocked = fn
	}
}

// Middleware returns a standard net/http middleware constructor that populates RequestScope,
// enforces 503 circuit isolation and entry virtual patches, and recovers surgical *BlockedError aborts.
func Middleware(checker EntryChecker, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	cfg := middlewareConfig{
		maxBodyInspectBytes: defaultMaxBodyInspectBytes,
		maxParamValues:      defaultMaxParamValues,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scope := extractRequestScope(r, &cfg)
			ctx := WithRequestScope(r.Context(), scope)
			r = r.WithContext(ctx)

			if checker != nil {
				verdict, err := checker.CheckEntry(ctx, scope)
				if err == nil && verdict.ShouldBlock() {
					renderBlocked(w, r, verdict, cfg.onBlocked)
					return
				}
			}

			tracker := &responseTracker{ResponseWriter: w}
			defer func() {
				rec := recover()
				if rec == nil {
					return
				}
				if err, ok := rec.(error); ok {
					if be, ok := AsBlocked(err); ok {
						if !tracker.wroteHeader {
							renderBlocked(w, r, be.Verdict, cfg.onBlocked)
						}
						return
					}
				}
				panic(rec)
			}()

			next.ServeHTTP(tracker, r)
		})
	}
}

// WrapHandler is a convenience wrapper applying Middleware directly to next.
func WrapHandler(checker EntryChecker, next http.Handler, opts ...MiddlewareOption) http.Handler {
	return Middleware(checker, opts...)(next)
}

// WriteBlockedResponse writes a deterministic JSON error response (403 or 503) for a blocking verdict.
func WriteBlockedResponse(w http.ResponseWriter, v Verdict) {
	status := v.EffectiveHTTPStatus()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-XDR-RASP-Action", v.Action.String())
	if v.RuleID != "" {
		w.Header().Set("X-XDR-RASP-Rule", v.RuleID)
	}
	if v.IOAID != "" {
		w.Header().Set("X-XDR-RASP-IOA", v.IOAID)
	}
	w.WriteHeader(status)

	msg := "request blocked by XDR runtime protection"
	if v.Action == VerdictCircuitIsolated {
		msg = "service temporarily isolated by XDR security control plane"
	}
	_ = json.NewEncoder(w).Encode(struct {
		Error  string `json:"error"`
		Action string `json:"action"`
		RuleID string `json:"rule_id,omitempty"`
		IOAID  string `json:"ioa_id,omitempty"`
	}{
		Error:  msg,
		Action: v.Action.String(),
		RuleID: v.RuleID,
		IOAID:  v.IOAID,
	})
}

func renderBlocked(
	w http.ResponseWriter,
	r *http.Request,
	v Verdict,
	custom func(http.ResponseWriter, *http.Request, Verdict),
) {
	if custom != nil {
		custom(w, r, v)
		return
	}
	WriteBlockedResponse(w, v)
}

type responseTracker struct {
	http.ResponseWriter
	wroteHeader bool
}

func (rt *responseTracker) WriteHeader(code int) {
	rt.wroteHeader = true
	rt.ResponseWriter.WriteHeader(code)
}

func (rt *responseTracker) Write(p []byte) (int, error) {
	rt.wroteHeader = true
	return rt.ResponseWriter.Write(p)
}

// Unwrap supports http.ResponseController.
func (rt *responseTracker) Unwrap() http.ResponseWriter {
	return rt.ResponseWriter
}

func extractRequestScope(r *http.Request, cfg *middlewareConfig) *RequestScope {
	reqID := cmp.Or(
		strings.TrimSpace(r.Header.Get("X-Request-Id")),
		strings.TrimSpace(r.Header.Get("X-Correlation-Id")),
		fmt.Sprintf("req-%d", requestSeq.Add(1)),
	)

	traceID, spanID, _ := ParseTraceparent(r.Header.Get("Traceparent"))

	route := ""
	if cfg.routeResolver != nil {
		route = cfg.routeResolver(r)
	}
	if route == "" {
		route = cmp.Or(r.Pattern, r.URL.Path)
	}

	userID := ""
	if cfg.userIDResolver != nil {
		userID = cfg.userIDResolver(r)
	}

	headers := extractBoundedHeadersFromHTTP(r.Header)
	params := extractParamValues(r, cfg.maxBodyInspectBytes, cfg.maxParamValues)
	peerIP := extractPeerIP(r)

	return &RequestScope{
		RequestID:     reqID,
		TraceID:       traceID,
		SpanID:        spanID,
		ClientIP:      peerIP,
		PeerIP:        peerIP,
		ClientIPTrust: ClientIPTrustUntrusted,
		Method:        r.Method,
		Path:          r.URL.Path,
		Route:         route,
		Query:         r.URL.RawQuery,
		UserID:        userID,
		Headers:       headers,
		ParamValues:   params,
	}
}

func extractPeerIP(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	host, _, err := net.SplitHostPort(addr)
	if err == nil && host != "" {
		return host
	}
	return addr
}

// BoundHeaders enforces the general header count cap (MaxGeneralHeaders) while exempting
// X-Forwarded-For headers in wire order up to MaxXFFHeaders / MaxXFFTotalBytes (retaining
// the rightmost comma-delimited proxy hops on overflow).
func BoundHeaders(headers []HeaderKV) []HeaderKV {
	if len(headers) == 0 {
		return nil
	}
	var general []HeaderKV
	var xff []HeaderKV
	for _, h := range headers {
		if strings.EqualFold(h.Name, "x-forwarded-for") {
			xff = append(xff, h)
			continue
		}
		if len(general) < MaxGeneralHeaders {
			general = append(general, h)
		}
	}
	keptXFF := boundXFFHeaders(xff)
	out := make([]HeaderKV, 0, len(general)+len(keptXFF))
	out = append(out, general...)
	out = append(out, keptXFF...)
	return out
}

func extractBoundedHeadersFromHTTP(h http.Header) []HeaderKV {
	if len(h) == 0 {
		return nil
	}
	general := make([]HeaderKV, 0, min(len(h), MaxGeneralHeaders))
	var xff []HeaderKV
	var nonCanonicalXFFKeys []string

	for name, vals := range h {
		if strings.EqualFold(name, "x-forwarded-for") {
			if name != "X-Forwarded-For" {
				nonCanonicalXFFKeys = append(nonCanonicalXFFKeys, name)
			}
			continue
		}
		for _, v := range vals {
			if len(general) >= MaxGeneralHeaders {
				break
			}
			general = append(general, HeaderKV{Name: name, Value: v})
		}
	}

	if len(nonCanonicalXFFKeys) > 0 {
		slices.Sort(nonCanonicalXFFKeys)
		for _, k := range nonCanonicalXFFKeys {
			for _, v := range h[k] {
				xff = append(xff, HeaderKV{Name: k, Value: v})
			}
		}
	}
	for _, v := range h["X-Forwarded-For"] {
		xff = append(xff, HeaderKV{Name: "X-Forwarded-For", Value: v})
	}

	keptXFF := boundXFFHeaders(xff)
	return append(general, keptXFF...)
}

func trimRightASCIIOWS(val string) string {
	end := len(val)
	for end > 0 && (val[end-1] == ' ' || val[end-1] == '\t') {
		end--
	}
	return val[:end]
}

func boundXFFHeaders(xff []HeaderKV) []HeaderKV {
	if len(xff) == 0 {
		return nil
	}
	if len(xff) > MaxXFFHeaders {
		xff = xff[len(xff)-MaxXFFHeaders:]
	}
	remaining := MaxXFFTotalBytes
	hasNonEmptyRetained := false
	keptRev := make([]HeaderKV, 0, len(xff))
	for i := len(xff) - 1; i >= 0; i-- {
		if remaining <= 0 {
			break
		}
		trimmedRight := trimRightASCIIOWS(xff[i].Value)
		if trimmedRight == "" {
			keptRev = append(keptRev, HeaderKV{Name: xff[i].Name, Value: ""})
			continue
		}
		if len(trimmedRight) <= remaining {
			keptRev = append(keptRev, HeaderKV{Name: xff[i].Name, Value: trimmedRight})
			remaining -= len(trimmedRight)
			hasNonEmptyRetained = true
			continue
		}
		trimmed := trimXFFLeftOnComma(trimmedRight, remaining, !hasNonEmptyRetained)
		if trimmed != "" {
			keptRev = append(keptRev, HeaderKV{Name: xff[i].Name, Value: trimmed})
		}
		break
	}
	slices.Reverse(keptRev)
	return keptRev
}

// trimXFFLeftOnComma trims an oversized X-Forwarded-For value from the LEFT on comma
// boundaries so the rightmost reverse-proxy hops fit within maxBytes UTF-8 bytes.
// When no valid comma-delimited rightmost suffix fits (including trailing-comma values),
// older headers (!allowRawTailFallback) are dropped cleanly ("") while the rightmost
// header (allowRawTailFallback) emits XFFTruncatedSentinel (or "_" if maxBytes < 19)
// so TrustedProxyExtractor fails closed to IpTrust::UntrustedClaim without raw tail slicing.
func trimXFFLeftOnComma(val string, maxBytes int, allowRawTailFallback bool) string {
	if maxBytes <= 0 {
		return ""
	}
	trimmedRight := trimRightASCIIOWS(val)
	if trimmedRight == "" {
		return ""
	}
	if len(trimmedRight) <= maxBytes {
		return trimmedRight
	}
	bestStart := -1
	// Trailing comma leaves an empty rightmost hop; fail closed rather than stripping it.
	if trimmedRight[len(trimmedRight)-1] != ',' {
		firstNonSpace := len(trimmedRight)
		for i := len(trimmedRight) - 1; i >= 0; i-- {
			c := trimmedRight[i]
			if c == ',' {
				if firstNonSpace < len(trimmedRight) && len(trimmedRight)-firstNonSpace <= maxBytes {
					bestStart = firstNonSpace
				}
			} else if c != ' ' && c != '\t' {
				firstNonSpace = i
				if len(trimmedRight)-firstNonSpace > maxBytes {
					break
				}
			}
		}
	}
	if bestStart >= 0 {
		return trimmedRight[bestStart:]
	}
	if !allowRawTailFallback {
		return ""
	}
	if maxBytes >= len(XFFTruncatedSentinel) {
		return XFFTruncatedSentinel
	}
	return "_"
}

func extractParamValues(r *http.Request, maxBodyBytes int64, maxParams int) []string {
	var params []string
	appendUnique := func(v string) {
		if v == "" || len(params) >= maxParams {
			return
		}
		if !slices.Contains(params, v) {
			params = append(params, v)
		}
	}

	// 1. URL query parameters.
	for _, vals := range r.URL.Query() {
		for _, v := range vals {
			appendUnique(v)
		}
	}

	// 2. Bounded request body inspection (restoring r.Body losslessly for downstream handlers).
	if r.Body == nil || r.Body == http.NoBody || maxBodyBytes <= 0 {
		return params
	}

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	isForm := strings.HasPrefix(ct, "application/x-www-form-urlencoded")
	isJSON := strings.HasPrefix(ct, "application/json") || strings.Contains(ct, "+json")
	if !isForm && !isJSON {
		return params
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		return params
	}
	origBody := r.Body
	if int64(len(raw)) > maxBodyBytes {
		// Body exceeded inspection limit: re-stitch prefix + remaining stream without losing bytes.
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(raw), origBody),
			Closer: origBody,
		}
		return params
	}
	_ = origBody.Close()
	r.Body = io.NopCloser(bytes.NewReader(raw))

	if isForm {
		if formVals, err := url.ParseQuery(string(raw)); err == nil {
			for _, vals := range formVals {
				for _, v := range vals {
					appendUnique(v)
				}
			}
		}
		return params
	}

	if isJSON {
		var parsed any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			collectJSONStrings(parsed, 0, appendUnique)
		}
	}

	return params
}

func collectJSONStrings(v any, depth int, emit func(string)) {
	if depth > maxJSONDepth {
		return
	}
	switch x := v.(type) {
	case string:
		emit(x)
	case json.Number:
		emit(x.String())
	case float64:
		emit(strconv.FormatFloat(x, 'f', -1, 64))
	case []any:
		for _, item := range x {
			collectJSONStrings(item, depth+1, emit)
		}
	case map[string]any:
		for _, item := range x {
			collectJSONStrings(item, depth+1, emit)
		}
	}
}

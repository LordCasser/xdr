// Package raspctx provides request-scoped context propagation, W3C traceparent
// parsing, shared RASP verdict types, and net/http enforcement middleware.
package raspctx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// OCSF class UIDs matching xdr-appsec-engine.
const (
	OCSFClassRASPDetection uint32 = 6002
	OCSFClassEntryPatch    uint32 = 6003
)

// Verdict wire flag bits matching xdr-appsec-engine/src/wire.rs.
const (
	VerdictFlagShouldBlock    uint8 = 0x01
	VerdictFlagEmitEvent      uint8 = 0x02
	VerdictFlagBudgetExceeded uint8 = 0x04
)

// VerdictAction is the enforcement action returned by the XDR AppSec engine.
type VerdictAction uint8

const (
	VerdictAllow           VerdictAction = 0
	VerdictAuditWouldBlock VerdictAction = 1
	VerdictBlockRequest    VerdictAction = 2
	VerdictCircuitIsolated VerdictAction = 3
	VerdictFailOpenBudget  VerdictAction = 4
)

// String returns the canonical snake_case action name.
func (a VerdictAction) String() string {
	switch a {
	case VerdictAllow:
		return "allow"
	case VerdictAuditWouldBlock:
		return "audit_would_block"
	case VerdictBlockRequest:
		return "block_request"
	case VerdictCircuitIsolated:
		return "circuit_isolated"
	case VerdictFailOpenBudget:
		return "fail_open_budget"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(a))
	}
}

// Verdict represents a decoded 64-byte VerdictWire decision from the engine.
type Verdict struct {
	Action     VerdictAction
	HTTPStatus uint16
	Flags      uint8
	RuleID     string
	IOAID      string
	DetailCode uint32
	ClassUID   uint32
}

// ShouldBlock reports whether the caller must abort the active request.
func (v Verdict) ShouldBlock() bool {
	return v.Flags&VerdictFlagShouldBlock != 0 ||
		v.Action == VerdictBlockRequest ||
		v.Action == VerdictCircuitIsolated
}

// EmitEvent reports whether a security telemetry event was triggered.
func (v Verdict) EmitEvent() bool {
	return v.Flags&VerdictFlagEmitEvent != 0 || v.Action != VerdictAllow
}

// BudgetExceeded reports whether deterministic fuel exhaustion forced fail-open.
func (v Verdict) BudgetExceeded() bool {
	return v.Flags&VerdictFlagBudgetExceeded != 0 || v.Action == VerdictFailOpenBudget
}

// EffectiveHTTPStatus returns the HTTP status code to send when blocking.
func (v Verdict) EffectiveHTTPStatus() int {
	if v.HTTPStatus >= 400 && v.HTTPStatus <= 599 {
		return int(v.HTTPStatus)
	}
	if v.Action == VerdictCircuitIsolated {
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

// ErrBlocked is the sentinel error wrapped by every BlockedError.
var ErrBlocked = errors.New("xdr rasp: request blocked")

// BlockedError is returned by RASP sinks and detectors when a request must be aborted.
type BlockedError struct {
	Verdict Verdict
	Message string
}

// Error implements the error interface.
func (e *BlockedError) Error() string {
	if e == nil {
		return ErrBlocked.Error()
	}
	if e.Message != "" {
		return fmt.Sprintf(
			"xdr rasp blocked (%s, rule=%s, ioa=%s, status=%d): %s",
			e.Verdict.Action,
			e.Verdict.RuleID,
			e.Verdict.IOAID,
			e.Verdict.EffectiveHTTPStatus(),
			e.Message,
		)
	}
	return fmt.Sprintf(
		"xdr rasp blocked (%s, rule=%s, ioa=%s, status=%d)",
		e.Verdict.Action,
		e.Verdict.RuleID,
		e.Verdict.IOAID,
		e.Verdict.EffectiveHTTPStatus(),
	)
}

// Unwrap allows errors.Is(err, raspctx.ErrBlocked) matching.
func (e *BlockedError) Unwrap() error {
	return ErrBlocked
}

// IsBlocked reports whether err represents a RASP enforcement block.
func IsBlocked(err error) bool {
	return errors.Is(err, ErrBlocked)
}

// AsBlocked extracts the *BlockedError from err if present.
func AsBlocked(err error) (*BlockedError, bool) {
	var be *BlockedError
	if errors.As(err, &be) {
		return be, true
	}
	return nil, false
}

// SQLDialect identifies the SQL lexical dialect evaluated by the engine.
type SQLDialect uint8

const (
	SQLDialectANSI     SQLDialect = 0
	SQLDialectMySQL    SQLDialect = 1
	SQLDialectPostgres SQLDialect = 2
	SQLDialectSQLite   SQLDialect = 3
	SQLDialectMSSQL    SQLDialect = 4
)

// VMDetectionReport carries a language-native detector finding adjudicated on Path B.
type VMDetectionReport struct {
	Runtime        string
	DetectorID     string
	Category       string
	HighConfidence bool
	Summary        string
	Evidence       string
	StackFrames    []string
	DumpID         string
}

// HeaderKV stores a single request header pair for virtual patch inspection.
type HeaderKV struct {
	Name  string
	Value string
}

// ClientIPTrust wire values matching xdr-appsec-engine ClientIpTrust.
const (
	ClientIPTrustUntrusted    uint8 = 0
	ClientIPTrustDirectSocket uint8 = 1
	ClientIPTrustTrustedProxy uint8 = 2
)

// RequestScope holds request metadata and user-supplied parameter values propagated
// through Go's context.Context across goroutines, SQL calls, execs, and dialers.
type RequestScope struct {
	RequestID     string
	TraceID       string
	SpanID        string
	ClientIP      string
	PeerIP        string
	ClientIPTrust uint8
	Method        string
	Path          string
	Route         string
	Query         string
	UserID        string
	Headers       []HeaderKV
	ParamValues   []string
}

// IsPresent reports whether any request metadata or parameter is populated.
func (s *RequestScope) IsPresent() bool {
	if s == nil {
		return false
	}
	return s.RequestID != "" ||
		s.TraceID != "" ||
		s.SpanID != "" ||
		s.ClientIP != "" ||
		s.PeerIP != "" ||
		s.Method != "" ||
		s.Path != "" ||
		s.Route != "" ||
		s.Query != "" ||
		s.UserID != "" ||
		len(s.Headers) > 0 ||
		len(s.ParamValues) > 0
}

type scopeContextKey struct{}

// WithRequestScope returns a derived context carrying scope.
func WithRequestScope(ctx context.Context, scope *RequestScope) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, scopeContextKey{}, scope)
}

// FromContext retrieves the active RequestScope from ctx, or nil if absent.
func FromContext(ctx context.Context) *RequestScope {
	if ctx == nil {
		return nil
	}
	scope, _ := ctx.Value(scopeContextKey{}).(*RequestScope)
	return scope
}

// ParseTraceparent parses a W3C Trace Context traceparent header
// ("00-<32-hex-trace-id>-<16-hex-parent-id>-<2-hex-flags>").
func ParseTraceparent(raw string) (traceID, spanID string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}

	parts := strings.Split(trimmed, "-")
	if len(parts) < 4 {
		return "", "", false
	}

	version := strings.ToLower(parts[0])
	if len(version) != 2 || !isHexLower(version) || version == "ff" {
		return "", "", false
	}
	if version == "00" && len(parts) != 4 {
		return "", "", false
	}

	tid := strings.ToLower(parts[1])
	sid := strings.ToLower(parts[2])
	flags := strings.ToLower(parts[3])

	if len(tid) != 32 || !isHexLower(tid) || isAllZero(tid) {
		return "", "", false
	}
	if len(sid) != 16 || !isHexLower(sid) || isAllZero(sid) {
		return "", "", false
	}
	if len(flags) != 2 || !isHexLower(flags) {
		return "", "", false
	}

	return tid, sid, true
}

func isHexLower(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isAllZero(s string) bool {
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

// Package detectors provides Go-runtime-native security detectors for post-DNS SSRF,
// archive extraction (Zip-Slip & symlink escape), and untrusted template SSTI.
package detectors

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"

	"xdr/planes/app/rasp-go/raspctx"
)

// SSRFEvaluator evaluates outbound connection targets against the XDR SSRF policy.
type SSRFEvaluator interface {
	EvalSSRF(
		ctx context.Context,
		scope *raspctx.RequestScope,
		hostOrURL string,
		resolvedIPs []string,
		port uint16,
	) (raspctx.Verdict, error)
}

type ssrfTargetHostKey struct{}

// WithSSRFTargetHost attaches the original pre-DNS destination hostname to ctx so
// net.Dialer.ControlContext can evaluate policy allowed_hosts alongside post-DNS IPs.
func WithSSRFTargetHost(ctx context.Context, host string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ctx
	}
	return context.WithValue(ctx, ssrfTargetHostKey{}, host)
}

// SSRFTargetHostFromContext retrieves the pre-DNS destination hostname stored by WithSSRFTargetHost.
func SSRFTargetHostFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	host, _ := ctx.Value(ssrfTargetHostKey{}).(string)
	return host
}

// CheckSSRF inspects hostOrURL and resolvedIPs:port against the XDR AppSec engine.
func CheckSSRF(
	ctx context.Context,
	eval SSRFEvaluator,
	hostOrURL string,
	resolvedIPs []string,
	port uint16,
) error {
	if eval == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope := raspctx.FromContext(ctx)
	verdict, err := eval.EvalSSRF(ctx, scope, hostOrURL, resolvedIPs, port)
	if err != nil {
		return nil
	}
	if verdict.ShouldBlock() {
		return &raspctx.BlockedError{
			Verdict: verdict,
			Message: "outbound SSRF connection blocked",
		}
	}
	return nil
}

// DialerOption configures the *net.Dialer returned by SafeDialer.
type DialerOption func(*safeDialerConfig)

type safeDialerConfig struct {
	timeout     time.Duration
	keepAlive   time.Duration
	baseControl func(network, address string, c syscall.RawConn) error
}

// WithDialTimeout sets the connection timeout on the dialer returned by SafeDialer.
func WithDialTimeout(d time.Duration) DialerOption {
	return func(c *safeDialerConfig) {
		c.timeout = d
	}
}

// WithBaseControl chains an existing net.Dialer.Control callback after the SSRF check succeeds.
func WithBaseControl(fn func(network, address string, c syscall.RawConn) error) DialerOption {
	return func(c *safeDialerConfig) {
		c.baseControl = fn
	}
}

// SafeDialer returns a reusable *net.Dialer whose ControlContext hook intercepts every
// post-DNS socket target BEFORE the kernel connect(2) syscall leaves the machine,
// preserving each DialContext call's per-request RequestScope and optional pre-DNS
// target hostname (via WithSSRFTargetHost) without capturing a stale construction context.
func SafeDialer(eval SSRFEvaluator, _ context.Context, opts ...DialerOption) *net.Dialer {
	cfg := safeDialerConfig{
		timeout:   30 * time.Second,
		keepAlive: 30 * time.Second,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &net.Dialer{
		Timeout:   cfg.timeout,
		KeepAlive: cfg.keepAlive,
		ControlContext: func(dialCtx context.Context, network, address string, c syscall.RawConn) error {
			resolvedIP, portStr, err := net.SplitHostPort(address)
			if err != nil {
				resolvedIP = address
			}
			// Strip IPv6 zone index (e.g. fe80::1%eth0) before evaluation.
			resolvedIP, _, _ = strings.Cut(resolvedIP, "%")

			var port uint16
			if portStr != "" {
				if p, err := strconv.ParseUint(portStr, 10, 16); err == nil {
					port = uint16(p)
				}
			}

			targetHost := SSRFTargetHostFromContext(dialCtx)
			if targetHost == "" {
				targetHost = resolvedIP
			}

			if err := CheckSSRF(dialCtx, eval, targetHost, []string{resolvedIP}, port); err != nil {
				return err
			}
			if cfg.baseControl != nil {
				return cfg.baseControl(network, address, c)
			}
			return nil
		},
	}
}

// SafeTransport returns an *http.Transport enforcing both pre-DNS metadata hostname checks
// and post-DNS kernel socket ControlContext checks per outbound request context.
func SafeTransport(eval SSRFEvaluator, base *http.Transport) *http.Transport {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}

	dialer := SafeDialer(eval, nil)

	tr.DialContext = func(reqCtx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		host, _, _ = strings.Cut(host, "%")

		var port uint16
		if portStr != "" {
			if p, err := strconv.ParseUint(portStr, 10, 16); err == nil {
				port = uint16(p)
			}
		}

		// Pre-DNS check blocks cloud metadata hostnames (e.g. metadata.google.internal) immediately.
		if err := CheckSSRF(reqCtx, eval, host, nil, port); err != nil {
			return nil, err
		}
		// Post-DNS ControlContext check preserves reqCtx's RequestScope and original target hostname.
		dialCtx := WithSSRFTargetHost(reqCtx, host)
		return dialer.DialContext(dialCtx, network, addr)
	}
	return tr
}

// SafeHTTPClient returns an *http.Client backed by SafeTransport.
func SafeHTTPClient(eval SSRFEvaluator) *http.Client {
	return &http.Client{
		Transport: SafeTransport(eval, nil),
		Timeout:   30 * time.Second,
	}
}

package wasmbridge

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	defaultFlushInterval  = 250 * time.Millisecond
	defaultPollInterval   = time.Second
	defaultMaxBatchEvents = uint32(256)
	maxRetryRingEvents    = 4096
	maxOTLPRespBodyBytes  = 1 << 20
)

// TransportConfig configures the optional pure-Go background JSONL / OTLP-HTTP event flusher
// and static DSSE policy file watcher.
type TransportConfig struct {
	AgentID              string
	Hostname             string
	ServiceName          string
	ServiceVersion       string
	UpstreamMode         string
	JSONLPath            string
	OTLPHTTPEndpoint     string
	StaticPolicyDSSEPath string
	FlushInterval        time.Duration
	PollInterval         time.Duration
	MaxBatchEvents       uint32
	HTTPClient           *http.Client
	OnError              func(error)
}

// Transport manages pure-Go background telemetry flushing and static DSSE file watching
// on behalf of an embedded zero-import Wasm Bridge.
type Transport struct {
	bridge *Bridge
	cfg    TransportConfig
	client *http.Client

	cancel context.CancelFunc
	wg     sync.WaitGroup

	flushMu      sync.Mutex
	pendingJSONL []string
	pendingOTLP  []string

	fileMu      sync.Mutex
	lastModTime time.Time
	lastSize    int64
	lastSHA256  [32]byte
	hasLastHash bool

	flushedEvents atomic.Int64
	policyReloads atomic.Int64
	closeOnce     sync.Once
}

// StartTransport launches background workers for configured sinks/watchers.
// Call Close to stop goroutines cleanly and flush remaining buffered events.
func StartTransport(ctx context.Context, bridge *Bridge, cfg TransportConfig) (*Transport, error) {
	if bridge == nil {
		return nil, errors.New("xdr wasmbridge: nil bridge for transport")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cfg.AgentID = cmp.Or(strings.TrimSpace(cfg.AgentID), bridge.agentID)
	cfg.Hostname = cmp.Or(sanitizeHostname(cfg.Hostname), bridge.hostname, sanitizeHostname(os.Getenv("XDR_HOSTNAME")))
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = sanitizeHostname(h)
		}
	}
	cfg.ServiceName = cmp.Or(strings.TrimSpace(cfg.ServiceName), bridge.serviceName, "xdr-rasp-go")
	cfg.ServiceVersion = cmp.Or(strings.TrimSpace(cfg.ServiceVersion), bridge.serviceVersion)
	cfg.UpstreamMode = cmp.Or(strings.TrimSpace(cfg.UpstreamMode), bridge.upstreamMode)
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = defaultFlushInterval
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if cfg.MaxBatchEvents == 0 {
		cfg.MaxBatchEvents = defaultMaxBatchEvents
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	runCtx, cancel := context.WithCancel(ctx)
	t := &Transport{
		bridge: bridge,
		cfg:    cfg,
		client: client,
		cancel: cancel,
	}

	// Perform an immediate initial load if a static DSSE file already exists.
	if cfg.StaticPolicyDSSEPath != "" {
		if _, err := t.PollStaticPolicyOnce(runCtx); err != nil {
			t.reportErr(err)
		}
		t.wg.Add(1)
		go t.watchPolicyLoop(runCtx)
	}

	if cfg.JSONLPath != "" || cfg.OTLPHTTPEndpoint != "" {
		t.wg.Add(1)
		go t.flushLoop(runCtx)
	}

	return t, nil
}

// FlushedEvents returns the cumulative number of OCSF events successfully exported.
func (t *Transport) FlushedEvents() int64 {
	return t.flushedEvents.Load()
}

// PolicyReloads returns the number of DSSE policy files successfully hot-applied.
func (t *Transport) PolicyReloads() int64 {
	return t.policyReloads.Load()
}

// PendingRetryEvents returns the number of undelivered events currently held in the retry ring.
func (t *Transport) PendingRetryEvents() int {
	t.flushMu.Lock()
	defer t.flushMu.Unlock()
	return max(len(t.pendingJSONL), len(t.pendingOTLP))
}

// Close stops all background loops, waits for them to exit, and runs one final event flush.
func (t *Transport) Close(ctx context.Context) error {
	var finalErr error
	t.closeOnce.Do(func() {
		t.cancel()
		t.wg.Wait()
		if ctx == nil {
			ctx = context.Background()
		}
		if t.cfg.JSONLPath != "" || t.cfg.OTLPHTTPEndpoint != "" {
			_, finalErr = t.FlushOnce(ctx)
		}
	})
	return finalErr
}

func (t *Transport) flushLoop(ctx context.Context) {
	defer t.wg.Done()
	ticker := time.NewTicker(t.cfg.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := t.FlushOnce(ctx); err != nil {
				t.reportErr(err)
			}
		}
	}
}

func (t *Transport) watchPolicyLoop(ctx context.Context) {
	defer t.wg.Done()
	ticker := time.NewTicker(t.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := t.PollStaticPolicyOnce(ctx); err != nil {
				t.reportErr(err)
			}
		}
	}
}

// FlushOnce drains up to MaxBatchEvents from the Wasm outbox and delivers them (along with
// any previously retained retry-ring events) to the configured JSONL file and/or OTLP/HTTP endpoint.
// On transient delivery failure, undelivered events remain in the bounded retry ring (max 4096).
func (t *Transport) FlushOnce(ctx context.Context) (int, error) {
	t.flushMu.Lock()
	defer t.flushMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	jsonl, popErr := t.bridge.PopEventsJSONL(ctx, t.cfg.MaxBatchEvents)
	if popErr != nil && len(t.pendingJSONL) == 0 && len(t.pendingOTLP) == 0 {
		return 0, popErr
	}

	if trimmed := strings.TrimSpace(jsonl); trimmed != "" {
		var fresh []string
		for line := range strings.SplitSeq(trimmed, "\n") {
			if s := strings.TrimSpace(line); s != "" {
				fresh = append(fresh, s)
			}
		}
		if len(fresh) > 0 {
			if t.cfg.JSONLPath != "" {
				t.pendingJSONL = appendBounded(t.pendingJSONL, fresh, maxRetryRingEvents)
			}
			if t.cfg.OTLPHTTPEndpoint != "" {
				t.pendingOTLP = appendBounded(t.pendingOTLP, fresh, maxRetryRingEvents)
			}
		}
	}

	if len(t.pendingJSONL) == 0 && len(t.pendingOTLP) == 0 {
		return 0, popErr
	}

	// Once events have been popped from Wasm linear memory, detach from loop cancellation
	// (with a bounded delivery timeout) so graceful shutdown completes in-flight delivery.
	deliverCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	batchLimit := max(int(t.cfg.MaxBatchEvents), 1)

	var errs []error
	if popErr != nil {
		errs = append(errs, popErr)
	}

	var jsonlDelivered int
	if t.cfg.JSONLPath != "" {
		for len(t.pendingJSONL) > 0 {
			n := min(len(t.pendingJSONL), batchLimit)
			if err := t.appendJSONL(t.pendingJSONL[:n]); err != nil {
				errs = append(errs, err)
				break
			}
			t.pendingJSONL = consumeFront(t.pendingJSONL, n)
			jsonlDelivered += n
		}
	}

	var otlpDelivered int
	if t.cfg.OTLPHTTPEndpoint != "" {
		for len(t.pendingOTLP) > 0 {
			n := min(len(t.pendingOTLP), batchLimit)
			if err := t.postOTLPHTTP(deliverCtx, t.pendingOTLP[:n]); err != nil {
				errs = append(errs, err)
				break
			}
			t.pendingOTLP = consumeFront(t.pendingOTLP, n)
			otlpDelivered += n
		}
	}

	if len(errs) > 0 {
		return 0, errors.Join(errs...)
	}

	delivered := max(jsonlDelivered, otlpDelivered)
	t.flushedEvents.Add(int64(delivered))
	return delivered, nil
}

func appendBounded(ring []string, incoming []string, limit int) []string {
	if len(incoming) == 0 {
		return ring
	}
	ring = append(ring, incoming...)
	if len(ring) > limit {
		drop := len(ring) - limit
		copy(ring, ring[drop:])
		clear(ring[limit:])
		ring = ring[:limit]
	}
	return ring
}

func consumeFront(ring []string, n int) []string {
	if n <= 0 {
		return ring
	}
	if n >= len(ring) {
		clear(ring)
		return ring[:0]
	}
	remaining := len(ring) - n
	copy(ring, ring[n:])
	clear(ring[remaining:])
	return ring[:remaining]
}

// PollStaticPolicyOnce checks mtime/size/SHA-256 of StaticPolicyDSSEPath and applies it if changed.
func (t *Transport) PollStaticPolicyOnce(ctx context.Context) (bool, error) {
	path := strings.TrimSpace(t.cfg.StaticPolicyDSSEPath)
	if path == "" {
		return false, nil
	}

	t.fileMu.Lock()
	defer t.fileMu.Unlock()

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat static policy %q: %w", path, err)
	}

	if t.hasLastHash && info.ModTime().Equal(t.lastModTime) && info.Size() == t.lastSize {
		return false, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read static policy %q: %w", path, err)
	}
	sum := sha256.Sum256(raw)

	if t.hasLastHash && t.lastSHA256 == sum {
		t.lastModTime = info.ModTime()
		t.lastSize = info.Size()
		return false, nil
	}

	if len(bytes.TrimSpace(raw)) == 0 {
		return false, nil
	}
	if err := t.bridge.ApplyPolicyDSSE(ctx, raw, nil); err != nil {
		// Surface static DSSE verification failure as policyIntegrityTampered in health telemetry,
		// and record hash/mtime so an invalid file does not spam verification every tick.
		t.bridge.SetPolicyIntegrityTampered(true)
		t.lastModTime = info.ModTime()
		t.lastSize = info.Size()
		t.lastSHA256 = sum
		t.hasLastHash = true
		return false, err
	}

	t.lastModTime = info.ModTime()
	t.lastSize = info.Size()
	t.lastSHA256 = sum
	t.hasLastHash = true
	t.policyReloads.Add(1)
	return true, nil
}

func (t *Transport) appendJSONL(lines []string) error {
	dir := filepath.Dir(t.cfg.JSONLPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create jsonl directory %q: %w", dir, err)
		}
	}

	f, err := openJSONLSinkFile(t.cfg.JSONLPath)
	if err != nil {
		return fmt.Errorf("open jsonl sink %q: %w", t.cfg.JSONLPath, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()

	if info, statErr := f.Stat(); statErr != nil {
		return fmt.Errorf("stat jsonl sink %q: %w", t.cfg.JSONLPath, statErr)
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to write non-regular jsonl sink %q", t.cfg.JSONLPath)
	}

	var buf bytes.Buffer
	for _, line := range lines {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write jsonl sink %q: %w", t.cfg.JSONLPath, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync jsonl sink %q: %w", t.cfg.JSONLPath, err)
	}
	closed = true
	if err := f.Close(); err != nil {
		return fmt.Errorf("close jsonl sink %q: %w", t.cfg.JSONLPath, err)
	}
	return nil
}

// normalizeOTLPHTTPEndpoint appends "/v1/logs" if and only if the endpoint path is empty or "/",
// preserving custom gateway paths and query parameters verbatim.
func normalizeOTLPHTTPEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty otlp-http endpoint")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid otlp-http endpoint %q: %w", raw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("otlp-http endpoint %q must include scheme and host", raw)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/logs"
		u.RawPath = ""
	}
	return u.String(), nil
}

// checkOTLPPartialSuccess validates an OTLP/HTTP ExportLogsServiceResponse body fail-closed:
//   - Empty / ASCII-whitespace-only body indicates full acceptance.
//   - JSON bodies (`{...}`) must decode cleanly with no trailing tokens, inspecting both
//     camelCase (`partialSuccess`/`rejectedLogRecords`/`errorMessage`) and snake_case
//     (`partial_success`/`rejected_log_records`/`error_message`) forms.
//   - Non-JSON bodies are parsed strictly as Protobuf `ExportLogsServiceResponse` wire format
//     (field 1 = `ExportLogsPartialSuccess`, subfields 1 = varint `rejected_log_records`,
//     2 = string `error_message`), rejecting malformed wire payloads or non-zero rejections.
func checkOTLPPartialSuccess(body []byte) error {
	trimmed := bytes.Trim(body, " \t\r\n\v\f")
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '{' {
		// ExportLogsServiceResponse.partial_success tag is 0x0a ('\n'); if its encoded length
		// happens to be 123 (0x7b = '{'), stripping leading ASCII whitespace leaves '{'.
		// Only fall through to Protobuf when body starts with '\n', JSON fails, AND raw bytes
		// decode as a valid Protobuf response carrying field 1 (partial_success).
		jsonErr := checkOTLPJSONResponse(trimmed)
		if jsonErr == nil {
			return nil
		}
		if len(body) > 0 && body[0] == '\n' {
			hasPS, protoErr := checkOTLPProtobufResponse(body)
			if hasPS {
				return protoErr
			}
		}
		return jsonErr
	}
	_, err := checkOTLPProtobufResponse(body)
	return err
}

func checkOTLPJSONResponse(trimmed []byte) error {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var parsed map[string]any
	if err := dec.Decode(&parsed); err != nil {
		return fmt.Errorf("malformed OTLP/HTTP JSON response: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("malformed OTLP/HTTP JSON response: trailing data after JSON object")
	}
	if parsed == nil {
		return errors.New("malformed OTLP/HTTP JSON response: expected JSON object")
	}

	for _, psKey := range []string{"partialSuccess", "partial_success"} {
		psVal, exists := parsed[psKey]
		if !exists || psVal == nil {
			continue
		}
		psObj, ok := psVal.(map[string]any)
		if !ok {
			return fmt.Errorf("malformed OTLP/HTTP response: %s must be a JSON object or null", psKey)
		}

		var errMsg string
		for _, msgKey := range []string{"errorMessage", "error_message"} {
			if rawMsg, ok := psObj[msgKey].(string); ok {
				if s := strings.TrimSpace(rawMsg); s != "" {
					errMsg = s
					break
				}
			}
		}

		for _, countKey := range []string{"rejectedLogRecords", "rejected_log_records"} {
			rawCount, exists := psObj[countKey]
			if !exists || rawCount == nil {
				continue
			}
			rejected, err := parseOTLPRejectedCount(rawCount, psKey, countKey, errMsg)
			if err != nil {
				return err
			}
			if rejected > 0 {
				return formatOTLPPartialSuccessErr(strconv.FormatUint(rejected, 10), errMsg)
			}
		}
	}
	return nil
}

func parseOTLPRejectedCount(raw any, psKey, countKey, errMsg string) (uint64, error) {
	switch v := raw.(type) {
	case json.Number:
		s := strings.TrimSpace(v.String())
		if !isASCIIDigits(s) {
			return 0, formatOTLPInvalidCountErr(psKey, countKey, s, errMsg)
		}
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, formatOTLPPartialSuccessErr(s, errMsg)
		}
		return n, nil
	case string:
		s := strings.TrimSpace(v)
		if !isASCIIDigits(s) {
			return 0, formatOTLPInvalidCountErr(psKey, countKey, v, errMsg)
		}
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, formatOTLPPartialSuccessErr(s, errMsg)
		}
		return n, nil
	default:
		return 0, formatOTLPInvalidCountErr(psKey, countKey, fmt.Sprint(raw), errMsg)
	}
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func formatOTLPPartialSuccessErr(rejected, errMsg string) error {
	if errMsg != "" {
		return fmt.Errorf("OTLP/HTTP partial failure: rejected %s log records (%s)", rejected, errMsg)
	}
	return fmt.Errorf("OTLP/HTTP partial failure: rejected %s log records", rejected)
}

func formatOTLPInvalidCountErr(psKey, countKey, raw, errMsg string) error {
	if errMsg != "" {
		return fmt.Errorf("malformed OTLP/HTTP response field %s.%s=%q (%s)", psKey, countKey, raw, errMsg)
	}
	return fmt.Errorf("malformed OTLP/HTTP response field %s.%s=%q", psKey, countKey, raw)
}

func decodeProtoVarint(buf []byte) (uint64, int, error) {
	var val uint64
	for i := 0; i < len(buf) && i < 10; i++ {
		b := buf[i]
		if i == 9 && b > 1 {
			return 0, 0, errors.New("protobuf varint overflow")
		}
		val |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return val, i + 1, nil
		}
	}
	return 0, 0, errors.New("truncated protobuf varint")
}

// checkOTLPProtobufResponse strictly validates raw Protobuf ExportLogsServiceResponse bytes.
// Returns (hasPartialSuccess, err).
func checkOTLPProtobufResponse(body []byte) (bool, error) {
	var (
		hasPartialSuccess bool
		rejected          uint64
		errMsg            string
	)
	pos := 0
	for pos < len(body) {
		tag, n, err := decodeProtoVarint(body[pos:])
		if err != nil {
			return false, fmt.Errorf("malformed OTLP/HTTP protobuf response: %w", err)
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 {
			return false, errors.New("malformed OTLP/HTTP protobuf response: invalid field number 0")
		}
		switch wireType {
		case 0: // varint
			if fieldNum == 1 {
				return false, errors.New("malformed OTLP/HTTP protobuf response: partial_success must be length-delimited")
			}
			_, vn, err := decodeProtoVarint(body[pos:])
			if err != nil {
				return false, fmt.Errorf("malformed OTLP/HTTP protobuf response: %w", err)
			}
			pos += vn
		case 1: // 64-bit
			if fieldNum == 1 {
				return false, errors.New("malformed OTLP/HTTP protobuf response: partial_success must be length-delimited")
			}
			if len(body)-pos < 8 {
				return false, errors.New("malformed OTLP/HTTP protobuf response: truncated 64-bit field")
			}
			pos += 8
		case 2: // length-delimited
			length, ln, err := decodeProtoVarint(body[pos:])
			if err != nil {
				return false, fmt.Errorf("malformed OTLP/HTTP protobuf response: %w", err)
			}
			pos += ln
			if length > uint64(len(body)-pos) {
				return false, errors.New("malformed OTLP/HTTP protobuf response: truncated length-delimited field")
			}
			sub := body[pos : pos+int(length)]
			pos += int(length)
			if fieldNum == 1 {
				hasPartialSuccess = true
				if err := decodeProtoPartialSuccess(sub, &rejected, &errMsg); err != nil {
					return false, err
				}
			}
		case 5: // 32-bit
			if fieldNum == 1 {
				return false, errors.New("malformed OTLP/HTTP protobuf response: partial_success must be length-delimited")
			}
			if len(body)-pos < 4 {
				return false, errors.New("malformed OTLP/HTTP protobuf response: truncated 32-bit field")
			}
			pos += 4
		default:
			return false, fmt.Errorf("malformed OTLP/HTTP protobuf response: unsupported wire type %d", wireType)
		}
	}

	if hasPartialSuccess && rejected != 0 {
		return true, formatOTLPPartialSuccessErr(strconv.FormatInt(int64(rejected), 10), strings.TrimSpace(errMsg))
	}
	return hasPartialSuccess, nil
}

func decodeProtoPartialSuccess(sub []byte, rejected *uint64, errMsg *string) error {
	pos := 0
	for pos < len(sub) {
		tag, n, err := decodeProtoVarint(sub[pos:])
		if err != nil {
			return fmt.Errorf("malformed OTLP/HTTP partial_success protobuf: %w", err)
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 {
			return errors.New("malformed OTLP/HTTP partial_success protobuf: invalid field number 0")
		}
		switch wireType {
		case 0: // varint
			if fieldNum == 2 {
				return errors.New("malformed OTLP/HTTP partial_success protobuf: error_message must be length-delimited")
			}
			val, vn, err := decodeProtoVarint(sub[pos:])
			if err != nil {
				return fmt.Errorf("malformed OTLP/HTTP partial_success protobuf: %w", err)
			}
			pos += vn
			if fieldNum == 1 {
				*rejected = val
			}
		case 1: // 64-bit
			if fieldNum == 1 || fieldNum == 2 {
				return fmt.Errorf("malformed OTLP/HTTP partial_success protobuf: invalid wire type 1 for field %d", fieldNum)
			}
			if len(sub)-pos < 8 {
				return errors.New("malformed OTLP/HTTP partial_success protobuf: truncated 64-bit field")
			}
			pos += 8
		case 2: // length-delimited
			if fieldNum == 1 {
				return errors.New("malformed OTLP/HTTP partial_success protobuf: rejected_log_records must be varint")
			}
			length, ln, err := decodeProtoVarint(sub[pos:])
			if err != nil {
				return fmt.Errorf("malformed OTLP/HTTP partial_success protobuf: %w", err)
			}
			pos += ln
			if length > uint64(len(sub)-pos) {
				return errors.New("malformed OTLP/HTTP partial_success protobuf: truncated length-delimited field")
			}
			val := sub[pos : pos+int(length)]
			pos += int(length)
			if fieldNum == 2 {
				if !utf8.Valid(val) {
					return errors.New("malformed OTLP/HTTP partial_success protobuf: error_message is not valid UTF-8")
				}
				*errMsg = string(val)
			}
		case 5: // 32-bit
			if fieldNum == 1 || fieldNum == 2 {
				return fmt.Errorf("malformed OTLP/HTTP partial_success protobuf: invalid wire type 5 for field %d", fieldNum)
			}
			if len(sub)-pos < 4 {
				return errors.New("malformed OTLP/HTTP partial_success protobuf: truncated 32-bit field")
			}
			pos += 4
		default:
			return fmt.Errorf("malformed OTLP/HTTP partial_success protobuf: unsupported wire type %d", wireType)
		}
	}
	return nil
}

func otlpKV(key string, val map[string]any) map[string]any {
	return map[string]any{
		"key":   key,
		"value": val,
	}
}

func otlpStrKV(key, val string) map[string]any {
	return otlpKV(key, map[string]any{"stringValue": val})
}

func otlpIntKV(key string, val int64) map[string]any {
	return otlpKV(key, map[string]any{"intValue": val})
}

func otlpBoolKV(key string, val bool) map[string]any {
	return otlpKV(key, map[string]any{"boolValue": val})
}

func otlpAnyValue(raw any) (map[string]any, bool) {
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil, false
		}
		return map[string]any{"stringValue": v}, true
	case bool:
		return map[string]any{"boolValue": v}, true
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return map[string]any{"intValue": n}, true
		}
		if f, err := v.Float64(); err == nil {
			return map[string]any{"doubleValue": f}, true
		}
		if s := v.String(); s != "" {
			return map[string]any{"stringValue": s}, true
		}
		return nil, false
	case int:
		return map[string]any{"intValue": int64(v)}, true
	case int64:
		return map[string]any{"intValue": v}, true
	case uint64:
		if v <= mathMaxInt64 {
			return map[string]any{"intValue": int64(v)}, true
		}
		return map[string]any{"stringValue": strconv.FormatUint(v, 10)}, true
	case float64:
		return map[string]any{"doubleValue": v}, true
	default:
		return nil, false
	}
}

const mathMaxInt64 = uint64(^uint64(0) >> 1)

func decodeJSONObject(line string) map[string]any {
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil
	}
	return obj
}

func mapAsObject(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

func mapString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

func mapInt64(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n, true
		}
		if f, err := v.Float64(); err == nil {
			return int64(f), true
		}
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

func mapBoolTrue(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	switch v := m[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return false
}

func normalizeHexID(raw string, expectedBytes int) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != expectedBytes*2 {
		return ""
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != expectedBytes {
		return ""
	}
	return hex.EncodeToString(decoded)
}

func resolveSeverityAndPriority(priorityRaw string, severityID int64, classUID int64) (int, string, string) {
	switch strings.ToLower(strings.TrimSpace(priorityRaw)) {
	case "critical", "high", "fatal", "alert", "error":
		return 17, "ERROR", "critical"
	case "standard", "medium", "warn", "warning":
		return 9, "INFO", "standard"
	case "low", "info", "debug":
		return 5, "DEBUG", "low"
	}

	switch {
	case severityID >= 4:
		return 17, "ERROR", "critical"
	case severityID == 2 || severityID == 3:
		return 9, "INFO", "standard"
	case severityID == 1:
		return 5, "DEBUG", "low"
	}

	if classUID == 2005 || classUID == 2004 || classUID == 6002 {
		return 17, "ERROR", "critical"
	}
	return 9, "INFO", "standard"
}

func resolveEventTimeUnixNano(obj map[string]any, fallbackNS int64) string {
	if tsNS, ok := mapInt64(obj, "ts_unix_ns"); ok && tsNS > 0 {
		return strconv.FormatInt(tsNS, 10)
	}
	if tsNS, ok := mapInt64(obj, "time_unix_nano"); ok && tsNS > 0 {
		return strconv.FormatInt(tsNS, 10)
	}
	if xdrObj := mapAsObject(obj, "xdr"); xdrObj != nil {
		if tsNS, ok := mapInt64(xdrObj, "ts_unix_ns"); ok && tsNS > 0 {
			return strconv.FormatInt(tsNS, 10)
		}
	}
	if t, ok := mapInt64(obj, "time"); ok && t > 0 {
		// Values >= 1e15 are already Unix nanoseconds; otherwise treat as OCSF Unix milliseconds.
		if t >= 1_000_000_000_000_000 {
			return strconv.FormatInt(t, 10)
		}
		return strconv.FormatInt(t*1_000_000, 10)
	}
	return strconv.FormatInt(fallbackNS, 10)
}

var reservedXDRObjKeys = map[string]bool{
	"agent_id":            true,
	"priority":            true,
	"process_guid":        true,
	"parent_process_guid": true,
	"username":            true,
	"conn_tuple":          true,
	"nat_conn_tuple":      true,
	"community_id":        true,
	"trace_id":            true,
	"span_id":             true,
	"session_uid":         true,
	"cgroup_id":           true,
	"target_path":         true,
	"dropped_events":      true,
	"event_id":            true,
	"keepalive":           true,
	"event_kind":          true,
	"attributes":          true,
	"upstream_mode":       true,
	"ts_unix_ns":          true,
}

func (t *Transport) buildOTLPLogsPayload(lines []string, now time.Time) map[string]any {
	nowNS := now.UnixNano()
	observedNS := strconv.FormatInt(nowNS, 10)

	parsedObjs := make([]map[string]any, len(lines))
	agentID := strings.TrimSpace(t.cfg.AgentID)
	hostname := strings.TrimSpace(t.cfg.Hostname)
	upstreamMode := strings.TrimSpace(t.cfg.UpstreamMode)

	for i, line := range lines {
		obj := decodeJSONObject(line)
		parsedObjs[i] = obj
		if obj == nil {
			continue
		}
		xdrObj := mapAsObject(obj, "xdr")
		devObj := mapAsObject(obj, "device")
		if agentID == "" {
			agentID = cmp.Or(mapString(xdrObj, "agent_id"), mapString(devObj, "uid"))
		}
		if hostname == "" {
			hostname = mapString(devObj, "hostname")
		}
		if upstreamMode == "" {
			upstreamMode = mapString(xdrObj, "upstream_mode")
		}
	}

	if hostname == "" {
		hostname = cmp.Or(agentID, t.cfg.ServiceName)
	}
	if agentID == "" {
		agentID = cmp.Or(hostname, t.cfg.ServiceName)
	}

	resourceAttrs := []map[string]any{
		otlpStrKV("xdr.agent.id", agentID),
		otlpStrKV("host.id", agentID),
		otlpStrKV("host.name", hostname),
		otlpStrKV("os.type", runtime.GOOS),
		otlpStrKV("host.arch", runtime.GOARCH),
		otlpStrKV("xdr.probe_layer", "application"),
		otlpStrKV("service.name", t.cfg.ServiceName),
	}
	if t.cfg.ServiceVersion != "" {
		resourceAttrs = append(resourceAttrs, otlpStrKV("service.version", t.cfg.ServiceVersion))
	}
	if upstreamMode != "" {
		resourceAttrs = append(resourceAttrs, otlpStrKV("xdr.upstream.mode", upstreamMode))
	}
	resourceAttrs = append(
		resourceAttrs,
		otlpStrKV("telemetry.sdk.language", "go"),
		otlpStrKV("process.runtime.version", runtime.Version()),
	)

	records := make([]map[string]any, 0, len(lines))
	for i, line := range lines {
		records = append(records, buildOTLPLogRecord(line, parsedObjs[i], nowNS, observedNS))
	}

	scopeObj := map[string]any{
		"name": "xdr.telemetry",
	}
	if t.cfg.ServiceVersion != "" {
		scopeObj["version"] = t.cfg.ServiceVersion
	}

	return map[string]any{
		"resourceLogs": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": resourceAttrs,
				},
				"scopeLogs": []map[string]any{
					{
						"scope":      scopeObj,
						"logRecords": records,
					},
				},
			},
		},
	}
}

func buildOTLPLogRecord(line string, obj map[string]any, nowNS int64, observedNS string) map[string]any {
	xdrObj := mapAsObject(obj, "xdr")
	xdrAttrs := mapAsObject(xdrObj, "attributes")
	raspObj := mapAsObject(obj, "xdr_rasp")

	classUID, _ := mapInt64(obj, "class_uid")
	activityID, _ := mapInt64(obj, "activity_id")
	severityID, _ := mapInt64(obj, "severity_id")

	priorityRaw := cmp.Or(mapString(xdrObj, "priority"), mapString(obj, "priority"))
	severityNum, severityText, priorityLabel := resolveSeverityAndPriority(priorityRaw, severityID, classUID)

	timeUnixNano := resolveEventTimeUnixNano(obj, nowNS)
	traceID := normalizeHexID(cmp.Or(mapString(xdrObj, "trace_id"), mapString(obj, "trace_id")), 16)
	spanID := normalizeHexID(cmp.Or(mapString(xdrObj, "span_id"), mapString(obj, "span_id")), 8)

	attrs := make([]map[string]any, 0, 16)
	seen := make(map[string]bool, 24)
	addStr := func(k, v string) {
		if k == "" || v == "" || seen[k] {
			return
		}
		seen[k] = true
		attrs = append(attrs, otlpStrKV(k, v))
	}
	addInt := func(k string, v int64) {
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		attrs = append(attrs, otlpIntKV(k, v))
	}
	addBool := func(k string, v bool) {
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		attrs = append(attrs, otlpBoolKV(k, v))
	}
	addAny := func(k string, v any) {
		if k == "" || seen[k] {
			return
		}
		if anyVal, ok := otlpAnyValue(v); ok {
			seen[k] = true
			attrs = append(attrs, otlpKV(k, anyVal))
		}
	}

	if classUID > 0 {
		addInt("ocsf.class_uid", classUID)
	}
	if activityID > 0 {
		addInt("ocsf.activity_id", activityID)
	}
	addStr("xdr.priority", priorityLabel)
	addStr("xdr.process_guid", cmp.Or(mapString(xdrObj, "process_guid"), mapString(obj, "process_guid")))
	addStr("xdr.parent_process_guid", mapString(xdrObj, "parent_process_guid"))
	addStr("xdr.username", mapString(xdrObj, "username"))
	addStr("xdr.conn_tuple", mapString(xdrObj, "conn_tuple"))
	addStr("xdr.nat_conn_tuple", mapString(xdrObj, "nat_conn_tuple"))
	addStr("xdr.community_id", mapString(xdrObj, "community_id"))
	addStr("xdr.session_uid", mapString(xdrObj, "session_uid"))
	addStr("xdr.target_path", mapString(xdrObj, "target_path"))
	if cgroupID, ok := mapInt64(xdrObj, "cgroup_id"); ok && cgroupID > 0 {
		addInt("xdr.cgroup_id", cgroupID)
	}
	if dropped, ok := mapInt64(xdrObj, "dropped_events"); ok && dropped > 0 {
		addInt("xdr.dropped_events", dropped)
	}

	eventID := cmp.Or(
		mapString(xdrObj, "event_id"),
		mapString(obj, "event_id"),
		mapString(xdrAttrs, "xdr.event_id"),
	)
	addStr("xdr.event_id", eventID)

	eventKind := cmp.Or(
		mapString(xdrObj, "event_kind"),
		mapString(xdrAttrs, "xdr.event_kind"),
		mapString(obj, "event_kind"),
	)
	isKeepalive := mapBoolTrue(obj, "keepalive") ||
		mapBoolTrue(xdrObj, "keepalive") ||
		mapBoolTrue(xdrAttrs, "xdr.keepalive") ||
		eventKind == "keepalive"
	if isKeepalive {
		addBool("xdr.keepalive", true)
		if eventKind == "" {
			eventKind = "keepalive"
		}
	}
	addStr("xdr.event_kind", eventKind)

	// Forward all xdr.attributes entries deterministically without shadowing canonical keys.
	if xdrAttrs != nil {
		for _, k := range slices.Sorted(maps.Keys(xdrAttrs)) {
			addAny(k, xdrAttrs[k])
		}
	}
	// Forward any extra scalar fields directly under xdr.
	if xdrObj != nil {
		for _, k := range slices.Sorted(maps.Keys(xdrObj)) {
			if reservedXDRObjKeys[k] {
				continue
			}
			addAny(k, xdrObj[k])
		}
	}
	// Forward scalar fields under xdr_rasp (enforcement_action, protection_mode, rule_id, sink_kind, etc.).
	if raspObj != nil {
		for _, k := range slices.Sorted(maps.Keys(raspObj)) {
			addAny(k, raspObj[k])
		}
	}

	rec := map[string]any{
		"timeUnixNano":         timeUnixNano,
		"observedTimeUnixNano": observedNS,
		"severityNumber":       severityNum,
		"severityText":         severityText,
		"body": map[string]any{
			"stringValue": line,
		},
		"attributes": attrs,
	}
	if classUID > 0 {
		rec["eventName"] = fmt.Sprintf("ocsf.%d", classUID)
	}
	if traceID != "" {
		rec["traceId"] = traceID
	}
	if spanID != "" {
		rec["spanId"] = spanID
	}
	return rec
}

func (t *Transport) postOTLPHTTP(ctx context.Context, lines []string) error {
	payload := t.buildOTLPLogsPayload(lines, time.Now())

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal otlp-http payload: %w", err)
	}

	endpoint, err := normalizeOTLPHTTPEndpoint(t.cfg.OTLPHTTPEndpoint)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build otlp-http request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("post otlp-http %q: %w", endpoint, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxOTLPRespBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("otlp-http endpoint %q returned status %d", endpoint, resp.StatusCode)
	}
	if err := checkOTLPPartialSuccess(respBody); err != nil {
		return fmt.Errorf("otlp-http endpoint %q: %w", endpoint, err)
	}
	return nil
}

func (t *Transport) reportErr(err error) {
	if err != nil && t.cfg.OnError != nil {
		t.cfg.OnError(err)
	}
}

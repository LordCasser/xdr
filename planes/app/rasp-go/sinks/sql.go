// Package sinks provides guarded wrappers for common application sinks
// (SQL queries, OS command execution, and filesystem access).
package sinks

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync/atomic"

	"xdr/planes/app/rasp-go/raspctx"
)

// FastPathHits counts parameterized SQL queries cleared in O(1) pure Go without entering Wasm.
var FastPathHits atomic.Int64

// SQLEvaluator evaluates SQL sink payloads against the XDR AppSec engine.
type SQLEvaluator interface {
	EvalSQL(
		ctx context.Context,
		scope *raspctx.RequestScope,
		dialect raspctx.SQLDialect,
		query string,
		parameterized bool,
	) (raspctx.Verdict, error)
}

// DefaultEvaluator combines the sink evaluation methods used by woven Guard* helpers.
type DefaultEvaluator interface {
	SQLEvaluator
	CommandEvaluator
	FileEvaluator
}

type defaultHolder struct {
	eval DefaultEvaluator
}

var (
	defaultEvaluator  atomic.Pointer[defaultHolder]
	defaultSQLDialect atomic.Uint32
)

type sqlDialectContextKey struct{}

// SetDefaultEvaluator registers the process-wide evaluator used by woven Guard* calls.
// Passing nil clears the default evaluator (fail-open).
func SetDefaultEvaluator(eval DefaultEvaluator) {
	if eval == nil {
		defaultEvaluator.Store(nil)
		return
	}
	defaultEvaluator.Store(&defaultHolder{eval: eval})
}

// Default returns the currently registered default evaluator, or nil if unset.
func Default() DefaultEvaluator {
	h := defaultEvaluator.Load()
	if h == nil {
		return nil
	}
	return h.eval
}

// SetDefaultSQLDialect configures the default SQL dialect used by GuardSQL and
// driver wrappers created with SQLDialectANSI when no per-context dialect is set.
func SetDefaultSQLDialect(dialect raspctx.SQLDialect) {
	defaultSQLDialect.Store(uint32(dialect))
}

// DefaultSQLDialect returns the currently configured default SQL dialect.
func DefaultSQLDialect() raspctx.SQLDialect {
	return raspctx.SQLDialect(defaultSQLDialect.Load())
}

// WithSQLDialect attaches an explicit SQLDialect to ctx for GuardSQL and driver wrappers.
func WithSQLDialect(ctx context.Context, dialect raspctx.SQLDialect) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, sqlDialectContextKey{}, dialect)
}

// SQLDialectFromContext retrieves the SQLDialect attached by WithSQLDialect, if any.
func SQLDialectFromContext(ctx context.Context) (raspctx.SQLDialect, bool) {
	if ctx == nil {
		return raspctx.SQLDialectANSI, false
	}
	d, ok := ctx.Value(sqlDialectContextKey{}).(raspctx.SQLDialect)
	return d, ok
}

func resolveDialect(ctx context.Context, explicit raspctx.SQLDialect) raspctx.SQLDialect {
	if explicit != raspctx.SQLDialectANSI {
		return explicit
	}
	if d, ok := SQLDialectFromContext(ctx); ok {
		return d
	}
	return DefaultSQLDialect()
}

// GuardSQL checks a dynamic SQL query using the process-wide default evaluator
// and the effective SQL dialect (from WithSQLDialect or SetDefaultSQLDialect).
// Intended for code woven at compile time by xdr-go-weaver.
func GuardSQL(ctx context.Context, query string, parameterized bool) error {
	return GuardSQLWithDialect(ctx, resolveDialect(ctx, raspctx.SQLDialectANSI), query, parameterized)
}

// GuardSQLAny checks a dynamic SQL query when query is a string, safely no-oping for
// non-SQL receivers whose Query/Exec/Prepare methods accept non-string arguments or a
// non-context.Context first argument. Intended for code woven at compile time by xdr-go-weaver.
func GuardSQLAny(ctx any, query any, parameterized bool) error {
	q, ok := query.(string)
	if !ok {
		return nil
	}
	var goCtx context.Context
	if c, ok := ctx.(context.Context); ok {
		goCtx = c
	}
	return GuardSQL(goCtx, q, parameterized)
}

// GuardSQLWithDialect checks a dynamic SQL query using the process-wide default evaluator
// and an explicit SQL dialect.
func GuardSQLWithDialect(
	ctx context.Context,
	dialect raspctx.SQLDialect,
	query string,
	parameterized bool,
) error {
	eval := Default()
	if eval == nil {
		return nil
	}
	return CheckSQL(ctx, eval, dialect, query, parameterized)
}

// CheckSQL enforces SQL injection and ORDER BY identifier guards.
//
// Pure-Go O(1) fast-path: when parameterized is true, query contains no high-risk
// SQL markers or keywords (";", "UNION", "INTO OUTFILE", "SLEEP", "PG_SLEEP",
// "BENCHMARK", "WAITFOR", "ORDER BY", "/*", "--", "#"), and none of the active
// RequestScope's ParamValues appear literally inside query, CheckSQL returns nil
// immediately without invoking the Wasm engine and increments FastPathHits.
func CheckSQL(
	ctx context.Context,
	eval SQLEvaluator,
	dialect raspctx.SQLDialect,
	query string,
	parameterized bool,
) error {
	if query == "" {
		return nil
	}

	scope := raspctx.FromContext(ctx)
	if parameterized && !hasFastPathDisqualifier(query) && !containsAnyScopeParam(query, scope) {
		FastPathHits.Add(1)
		return nil
	}

	if eval == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	verdict, err := eval.EvalSQL(ctx, scope, dialect, query, parameterized)
	if err != nil {
		// Fail-open on runtime bridge errors so application availability is preserved.
		return nil
	}
	if verdict.ShouldBlock() {
		return &raspctx.BlockedError{
			Verdict: verdict,
			Message: "SQL sink blocked",
		}
	}
	return nil
}

// hasFastPathDisqualifier rejects any query containing stacked-statement, comment,
// UNION, file-write, time-based blind, or ORDER BY tokens from skipping Wasm evaluation.
func hasFastPathDisqualifier(query string) bool {
	if strings.ContainsAny(query, ";#") || strings.Contains(query, "--") || strings.Contains(query, "/*") {
		return true
	}
	if containsASCIIFold(query, "UNION") ||
		containsASCIIFold(query, "SLEEP") ||
		containsASCIIFold(query, "PG_SLEEP") ||
		containsASCIIFold(query, "BENCHMARK") ||
		containsASCIIFold(query, "WAITFOR") {
		return true
	}
	if containsTwoWordsASCIIFold(query, "INTO", "OUTFILE") ||
		containsTwoWordsASCIIFold(query, "ORDER", "BY") {
		return true
	}
	return false
}

// containsASCIIFold reports whether s contains upperNeedle using zero-allocation ASCII case folding.
// upperNeedle must contain only uppercase ASCII letters or non-letter ASCII characters.
func containsASCIIFold(s, upperNeedle string) bool {
	nLen := len(upperNeedle)
	if nLen == 0 {
		return true
	}
	if len(s) < nLen {
		return false
	}
	first := upperNeedle[0]
	limit := len(s) - nLen
	for i := 0; i <= limit; i++ {
		if toASCIIUpper(s[i]) != first {
			continue
		}
		match := true
		for j := 1; j < nLen; j++ {
			if toASCIIUpper(s[i+j]) != upperNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// containsTwoWordsASCIIFold reports whether s contains upperFirst followed by one or more
// ASCII whitespace characters and then upperSecond (case-insensitive ASCII).
func containsTwoWordsASCIIFold(s, upperFirst, upperSecond string) bool {
	fLen := len(upperFirst)
	sLen := len(upperSecond)
	if len(s) < fLen+1+sLen {
		return false
	}
	first0 := upperFirst[0]
	limit := len(s) - (fLen + 1 + sLen)
	for i := 0; i <= limit; i++ {
		if toASCIIUpper(s[i]) != first0 {
			continue
		}
		matchFirst := true
		for j := 1; j < fLen; j++ {
			if toASCIIUpper(s[i+j]) != upperFirst[j] {
				matchFirst = false
				break
			}
		}
		if !matchFirst {
			continue
		}
		k := i + fLen
		wsStart := k
		for k < len(s) && isASCIIWhitespace(s[k]) {
			k++
		}
		if k == wsStart || k+sLen > len(s) {
			continue
		}
		matchSecond := true
		for j := range sLen {
			if toASCIIUpper(s[k+j]) != upperSecond[j] {
				matchSecond = false
				break
			}
		}
		if matchSecond {
			return true
		}
	}
	return false
}

func toASCIIUpper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

func containsAnyScopeParam(query string, scope *raspctx.RequestScope) bool {
	if scope == nil || len(scope.ParamValues) == 0 {
		return false
	}
	for _, p := range scope.ParamValues {
		if len(p) >= 2 && strings.Contains(query, p) {
			return true
		}
	}
	return false
}

// RegisterDriver wraps drv with RASP SQL inspection and registers it under name with database/sql.
func RegisterDriver(name string, drv driver.Driver, eval SQLEvaluator, dialect raspctx.SQLDialect) {
	sql.Register(name, WrapDriver(drv, eval, dialect))
}

// WrapDriver returns a database/sql/driver.Driver that inspects all queries and prepared
// statements with CheckSQL before delegating to drv.
func WrapDriver(drv driver.Driver, eval SQLEvaluator, dialect raspctx.SQLDialect) driver.Driver {
	return &raspDriver{
		inner:   drv,
		eval:    eval,
		dialect: dialect,
	}
}

// WrapConnector wraps a database/sql/driver.Connector so sql.OpenDB enforces CheckSQL on every connection.
func WrapConnector(connector driver.Connector, eval SQLEvaluator, dialect raspctx.SQLDialect) driver.Connector {
	return &raspConnector{
		inner:   connector,
		eval:    eval,
		dialect: dialect,
	}
}

type raspDriver struct {
	inner   driver.Driver
	eval    SQLEvaluator
	dialect raspctx.SQLDialect
}

func (d *raspDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	return &raspConn{inner: conn, eval: d.eval, dialect: d.dialect}, nil
}

func (d *raspDriver) OpenConnector(name string) (driver.Connector, error) {
	if dc, ok := d.inner.(driver.DriverContext); ok {
		connector, err := dc.OpenConnector(name)
		if err != nil {
			return nil, err
		}
		return WrapConnector(connector, d.eval, d.dialect), nil
	}
	return &dsnConnector{dsn: name, driver: d}, nil
}

type dsnConnector struct {
	dsn    string
	driver driver.Driver
}

func (c *dsnConnector) Connect(context.Context) (driver.Conn, error) {
	return c.driver.Open(c.dsn)
}

func (c *dsnConnector) Driver() driver.Driver {
	return c.driver
}

type raspConnector struct {
	inner   driver.Connector
	eval    SQLEvaluator
	dialect raspctx.SQLDialect
}

func (c *raspConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &raspConn{inner: conn, eval: c.eval, dialect: c.dialect}, nil
}

func (c *raspConnector) Driver() driver.Driver {
	return WrapDriver(c.inner.Driver(), c.eval, c.dialect)
}

type raspConn struct {
	inner   driver.Conn
	eval    SQLEvaluator
	dialect raspctx.SQLDialect
}

func (c *raspConn) Prepare(query string) (driver.Stmt, error) {
	ctx := context.Background()
	dialect := resolveDialect(ctx, c.dialect)
	if err := CheckSQL(ctx, c.eval, dialect, query, true); err != nil {
		return nil, err
	}
	stmt, err := c.inner.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &raspStmt{inner: stmt, query: query, eval: c.eval, dialect: c.dialect}, nil
}

func (c *raspConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	dialect := resolveDialect(ctx, c.dialect)
	if err := CheckSQL(ctx, c.eval, dialect, query, true); err != nil {
		return nil, err
	}
	var (
		stmt driver.Stmt
		err  error
	)
	if pc, ok := c.inner.(driver.ConnPrepareContext); ok {
		stmt, err = pc.PrepareContext(ctx, query)
	} else {
		stmt, err = c.inner.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	return &raspStmt{inner: stmt, query: query, eval: c.eval, dialect: c.dialect}, nil
}

func (c *raspConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	dialect := resolveDialect(ctx, c.dialect)
	if err := CheckSQL(ctx, c.eval, dialect, query, len(args) > 0); err != nil {
		return nil, err
	}
	if qc, ok := c.inner.(driver.QueryerContext); ok {
		return qc.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *raspConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	dialect := resolveDialect(ctx, c.dialect)
	if err := CheckSQL(ctx, c.eval, dialect, query, len(args) > 0); err != nil {
		return nil, err
	}
	if ec, ok := c.inner.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *raspConn) Close() error {
	return c.inner.Close()
}

// Begin satisfies driver.Conn for legacy callers; database/sql prefers BeginTx.
func (c *raspConn) Begin() (driver.Tx, error) {
	return c.inner.Begin() //nolint:staticcheck // required by driver.Conn interface
}

func (c *raspConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if bt, ok := c.inner.(driver.ConnBeginTx); ok {
		return bt.BeginTx(ctx, opts)
	}
	if opts.Isolation != 0 || opts.ReadOnly {
		return nil, errors.New("xdr rasp sql: underlying driver does not support non-default TxOptions")
	}
	return c.inner.Begin() //nolint:staticcheck // fallback when driver.ConnBeginTx is absent
}

func (c *raspConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *raspConn) ResetSession(ctx context.Context) error {
	if r, ok := c.inner.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *raspConn) IsValid() bool {
	if v, ok := c.inner.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

type raspStmt struct {
	inner   driver.Stmt
	query   string
	eval    SQLEvaluator
	dialect raspctx.SQLDialect
}

func (s *raspStmt) Close() error {
	return s.inner.Close()
}

func (s *raspStmt) NumInput() int {
	return s.inner.NumInput()
}

func (s *raspStmt) Exec(args []driver.Value) (driver.Result, error) {
	ctx := context.Background()
	dialect := resolveDialect(ctx, s.dialect)
	if err := CheckSQL(ctx, s.eval, dialect, s.query, len(args) > 0); err != nil {
		return nil, err
	}
	return s.inner.Exec(args) //nolint:staticcheck // required by driver.Stmt interface
}

func (s *raspStmt) Query(args []driver.Value) (driver.Rows, error) {
	ctx := context.Background()
	dialect := resolveDialect(ctx, s.dialect)
	if err := CheckSQL(ctx, s.eval, dialect, s.query, len(args) > 0); err != nil {
		return nil, err
	}
	return s.inner.Query(args) //nolint:staticcheck // required by driver.Stmt interface
}

func (s *raspStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	dialect := resolveDialect(ctx, s.dialect)
	if err := CheckSQL(ctx, s.eval, dialect, s.query, len(args) > 0); err != nil {
		return nil, err
	}
	if ec, ok := s.inner.(driver.StmtExecContext); ok {
		return ec.ExecContext(ctx, args)
	}
	vals, err := namedValuesToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Exec(vals) //nolint:staticcheck // fallback when StmtExecContext is absent
}

func (s *raspStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	dialect := resolveDialect(ctx, s.dialect)
	if err := CheckSQL(ctx, s.eval, dialect, s.query, len(args) > 0); err != nil {
		return nil, err
	}
	if qc, ok := s.inner.(driver.StmtQueryContext); ok {
		return qc.QueryContext(ctx, args)
	}
	vals, err := namedValuesToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Query(vals) //nolint:staticcheck // fallback when StmtQueryContext is absent
}

func namedValuesToValues(named []driver.NamedValue) ([]driver.Value, error) {
	vals := make([]driver.Value, len(named))
	for i, nv := range named {
		if nv.Name != "" {
			return nil, errors.New("xdr rasp sql: driver does not support named parameters")
		}
		vals[i] = nv.Value
	}
	return vals, nil
}

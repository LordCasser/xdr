package sinks

import (
	"context"
	"os"

	"xdr/planes/app/rasp-go/raspctx"
)

// FileEvaluator evaluates filesystem open/read/write and archive extraction paths.
type FileEvaluator interface {
	EvalFileAccess(
		ctx context.Context,
		scope *raspctx.RequestScope,
		path string,
		write bool,
		archiveRoot string,
	) (raspctx.Verdict, error)
}

// IsWriteFlag reports whether an os.OpenFile flag bitmask permits modifying or creating a file.
func IsWriteFlag(flag int) bool {
	return flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0
}

// GuardOpen checks a dynamic filesystem path using the process-wide default evaluator.
// Intended for code woven at compile time by xdr-go-weaver.
func GuardOpen(ctx context.Context, path string, write bool) error {
	eval := Default()
	if eval == nil {
		return nil
	}
	return CheckFileAccess(ctx, eval, path, write, "")
}

// CheckFileAccess inspects path for directory traversal, NUL-byte injection, Windows UNC/ADS,
// Zip-Slip (when archiveRoot is non-empty), and sensitive system file access.
func CheckFileAccess(
	ctx context.Context,
	eval FileEvaluator,
	path string,
	write bool,
	archiveRoot string,
) error {
	if eval == nil || path == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope := raspctx.FromContext(ctx)
	verdict, err := eval.EvalFileAccess(ctx, scope, path, write, archiveRoot)
	if err != nil {
		return nil
	}
	if verdict.ShouldBlock() {
		return &raspctx.BlockedError{
			Verdict: verdict,
			Message: "filesystem sink blocked",
		}
	}
	return nil
}

// OpenFile validates name before delegating to os.OpenFile.
func OpenFile(ctx context.Context, eval FileEvaluator, name string, flag int, perm os.FileMode) (*os.File, error) {
	if err := CheckFileAccess(ctx, eval, name, IsWriteFlag(flag), ""); err != nil {
		return nil, err
	}
	return os.OpenFile(name, flag, perm)
}

// Open validates name for read access before delegating to os.Open.
func Open(ctx context.Context, eval FileEvaluator, name string) (*os.File, error) {
	return OpenFile(ctx, eval, name, os.O_RDONLY, 0)
}

// ReadFile validates name for read access before delegating to os.ReadFile.
func ReadFile(ctx context.Context, eval FileEvaluator, name string) ([]byte, error) {
	if err := CheckFileAccess(ctx, eval, name, false, ""); err != nil {
		return nil, err
	}
	return os.ReadFile(name)
}

// WriteFile validates name for write access before delegating to os.WriteFile.
func WriteFile(ctx context.Context, eval FileEvaluator, name string, data []byte, perm os.FileMode) error {
	if err := CheckFileAccess(ctx, eval, name, true, ""); err != nil {
		return err
	}
	return os.WriteFile(name, data, perm)
}

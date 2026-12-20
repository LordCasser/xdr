package detectors

import (
	"archive/tar"
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"xdr/planes/app/rasp-go/raspctx"
)

const (
	defaultMaxArchiveEntries = 10_000
	defaultMaxArchiveBytes   = int64(256 << 20) // 256 MiB
	maxSymlinkTargetBytes    = 4096
)

// ArchiveEvaluator combines Path A file-access checks (Zip-Slip) and Path B VM reports (symlink escape).
type ArchiveEvaluator interface {
	EvalFileAccess(
		ctx context.Context,
		scope *raspctx.RequestScope,
		path string,
		write bool,
		archiveRoot string,
	) (raspctx.Verdict, error)
	ReportVMDetection(
		ctx context.Context,
		scope *raspctx.RequestScope,
		report raspctx.VMDetectionReport,
	) (raspctx.Verdict, error)
}

// SafeExtractZip extracts the zip archive at zipPath into destDir while blocking
// Zip-Slip path escapes and refusing untrusted symlink/hardlink entries using
// kernel-level os.OpenRoot containment.
func SafeExtractZip(ctx context.Context, eval ArchiveEvaluator, zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip %q: %w", zipPath, err)
	}
	defer func() { _ = zr.Close() }()
	return SafeExtractZipReader(ctx, eval, &zr.Reader, destDir)
}

// SafeExtractZipReader extracts a *zip.Reader into destDir with Zip-Slip protection,
// symlink refusal, and kernel-level os.OpenRoot containment.
func SafeExtractZipReader(ctx context.Context, eval ArchiveEvaluator, zr *zip.Reader, destDir string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if zr == nil {
		return errors.New("xdr rasp archive: nil zip reader")
	}

	absRoot, err := prepareExtractionRoot(destDir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return fmt.Errorf("open extraction root %q: %w", absRoot, err)
	}
	defer func() { _ = root.Close() }()

	var totalBytes int64
	if len(zr.File) > defaultMaxArchiveEntries {
		return fmt.Errorf("xdr rasp archive: zip entry count %d exceeds limit %d", len(zr.File), defaultMaxArchiveEntries)
	}

	for _, f := range zr.File {
		relSlash, err := checkArchiveEntryPath(ctx, eval, absRoot, f.Name)
		if err != nil {
			return err
		}

		// Refuse creating symlinks from untrusted archives by default (defeats chained symlink escapes).
		if f.Mode()&os.ModeSymlink != 0 {
			linkTarget := ""
			if rc, openErr := f.Open(); openErr == nil {
				linkBytes, _ := io.ReadAll(io.LimitReader(rc, maxSymlinkTargetBytes))
				_ = rc.Close()
				linkTarget = string(linkBytes)
			}
			evidence := f.Name
			if linkTarget != "" {
				evidence = f.Name + " -> " + linkTarget
			}
			return blockedArchiveError(
				ctx,
				eval,
				raspctx.FromContext(ctx),
				"go.archive.symlink_escape",
				evidence,
				"untrusted archive symlink entry refused",
			)
		}

		if f.FileInfo().IsDir() {
			if relSlash == "." {
				continue
			}
			if err := mkdirAllInRoot(ctx, eval, root, relSlash, f.Name, 0o750); err != nil {
				return err
			}
			continue
		}

		if relSlash == "." {
			return blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.zip_slip", f.Name, "invalid archive file entry targeting root")
		}
		if parentDir := path.Dir(relSlash); parentDir != "." {
			if err := mkdirAllInRoot(ctx, eval, root, parentDir, f.Name, 0o750); err != nil {
				return err
			}
		}

		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("open zip entry %q: %w", f.Name, err)
		}
		written, copyErr := writeExtractedFileInRoot(
			ctx,
			eval,
			root,
			relSlash,
			f.Name,
			rc,
			f.Mode().Perm(),
			defaultMaxArchiveBytes-totalBytes,
		)
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		totalBytes += written
	}
	return nil
}

// SafeExtractTar extracts a tar stream from r into destDir while blocking Zip-Slip,
// refusing untrusted symlinks/hardlinks, and enforcing kernel-level os.OpenRoot containment.
func SafeExtractTar(ctx context.Context, eval ArchiveEvaluator, r io.Reader, destDir string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return errors.New("xdr rasp archive: nil tar reader")
	}

	absRoot, err := prepareExtractionRoot(destDir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return fmt.Errorf("open extraction root %q: %w", absRoot, err)
	}
	defer func() { _ = root.Close() }()

	tr := tar.NewReader(r)
	var entries int
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar header: %w", err)
		}
		entries++
		if entries > defaultMaxArchiveEntries {
			return fmt.Errorf("xdr rasp archive: tar entry count exceeds limit %d", defaultMaxArchiveEntries)
		}

		relSlash, err := checkArchiveEntryPath(ctx, eval, absRoot, hdr.Name)
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if relSlash == "." {
				continue
			}
			if err := mkdirAllInRoot(ctx, eval, root, relSlash, hdr.Name, 0o750); err != nil {
				return err
			}

		case tar.TypeSymlink:
			return blockedArchiveError(
				ctx,
				eval,
				raspctx.FromContext(ctx),
				"go.archive.symlink_escape",
				hdr.Name+" -> "+hdr.Linkname,
				"untrusted archive symlink entry refused",
			)

		case tar.TypeLink:
			return blockedArchiveError(
				ctx,
				eval,
				raspctx.FromContext(ctx),
				"go.archive.symlink_escape",
				hdr.Name+" -> "+hdr.Linkname,
				"untrusted archive hardlink entry refused",
			)

		case tar.TypeReg, tar.TypeRegA:
			if relSlash == "." {
				return blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.zip_slip", hdr.Name, "invalid archive file entry targeting root")
			}
			if parentDir := path.Dir(relSlash); parentDir != "." {
				if err := mkdirAllInRoot(ctx, eval, root, parentDir, hdr.Name, 0o750); err != nil {
					return err
				}
			}
			written, err := writeExtractedFileInRoot(
				ctx,
				eval,
				root,
				relSlash,
				hdr.Name,
				tr,
				os.FileMode(hdr.Mode)&0o777,
				defaultMaxArchiveBytes-totalBytes,
			)
			if err != nil {
				return err
			}
			totalBytes += written

		default:
			// Ignore metadata/extended headers (PAX/GNU) and never extract special device nodes.
		}
	}
	return nil
}

func prepareExtractionRoot(destDir string) (string, error) {
	if strings.TrimSpace(destDir) == "" {
		return "", errors.New("xdr rasp archive: empty destination directory")
	}
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return "", fmt.Errorf("create extraction root %q: %w", destDir, err)
	}
	absRoot, err := filepath.Abs(destDir)
	if err != nil {
		return "", fmt.Errorf("resolve extraction root %q: %w", destDir, err)
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	return filepath.Clean(absRoot), nil
}

func checkArchiveEntryPath(
	ctx context.Context,
	eval ArchiveEvaluator,
	absRoot string,
	entryName string,
) (string, error) {
	scope := raspctx.FromContext(ctx)
	if eval != nil {
		verdict, err := eval.EvalFileAccess(ctx, scope, entryName, true, absRoot)
		if err == nil && verdict.ShouldBlock() {
			return "", &raspctx.BlockedError{
				Verdict: verdict,
				Message: fmt.Sprintf("archive entry %q blocked (Zip-Slip)", entryName),
			}
		}
	}

	// Secondary Go-side canonical containment guard (handles backslash/Windows-style paths on Unix too).
	normalized := strings.ReplaceAll(entryName, "\\", "/")
	if strings.HasPrefix(normalized, "/") || strings.ContainsRune(normalized, 0) || hasDrivePrefix(normalized) {
		return "", blockedArchiveError(ctx, eval, scope, "go.archive.zip_slip", entryName, "absolute or NUL archive entry path")
	}
	target := filepath.Clean(filepath.Join(absRoot, filepath.FromSlash(normalized)))
	if !isPathWithinRoot(absRoot, target) {
		return "", blockedArchiveError(ctx, eval, scope, "go.archive.zip_slip", entryName, "archive entry escapes extraction root")
	}
	rel, err := filepath.Rel(absRoot, target)
	if err != nil {
		return "", blockedArchiveError(ctx, eval, scope, "go.archive.zip_slip", entryName, "archive entry escapes extraction root")
	}
	return filepath.ToSlash(rel), nil
}

func hasDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// mkdirAllInRoot creates relSlash and every intermediate parent inside root while verifying
// via root.Lstat that no path component is an existing symlink.
func mkdirAllInRoot(
	ctx context.Context,
	eval ArchiveEvaluator,
	root *os.Root,
	relSlash string,
	entryName string,
	perm os.FileMode,
) error {
	perm &= 0o777
	cur := ""
	for part := range strings.SplitSeq(relSlash, "/") {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		info, err := root.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.symlink_escape", entryName, "archive entry traverses symlink directory")
			}
			if !info.IsDir() {
				return fmt.Errorf("xdr rasp archive: path component %q is not a directory", cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.symlink_escape", entryName, fmt.Sprintf("archive directory rejected by root containment: %v", err))
		}
		if mkErr := root.Mkdir(cur, perm); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				reInfo, reErr := root.Lstat(cur)
				if reErr == nil && reInfo.Mode()&os.ModeSymlink == 0 && reInfo.IsDir() {
					continue
				}
			}
			return blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.symlink_escape", entryName, fmt.Sprintf("create archive directory %q: %v", cur, mkErr))
		}
	}
	return nil
}

func blockedArchiveError(
	ctx context.Context,
	eval ArchiveEvaluator,
	scope *raspctx.RequestScope,
	detectorID string,
	evidence string,
	summary string,
) error {
	if eval != nil {
		verdict, err := eval.ReportVMDetection(ctx, scope, raspctx.VMDetectionReport{
			Runtime:        "golang",
			DetectorID:     detectorID,
			Category:       "path_traversal",
			HighConfidence: true,
			Summary:        summary,
			Evidence:       evidence,
			StackFrames:    captureStackFrames(3, 6),
		})
		if err == nil && verdict.ShouldBlock() {
			return &raspctx.BlockedError{
				Verdict: verdict,
				Message: summary,
			}
		}
	}
	return &raspctx.BlockedError{
		Verdict: raspctx.Verdict{
			Action:     raspctx.VerdictBlockRequest,
			HTTPStatus: 403,
			Flags:      raspctx.VerdictFlagShouldBlock | raspctx.VerdictFlagEmitEvent,
			RuleID:     detectorID,
			IOAID:      "IOA-APP-PATH-003",
			ClassUID:   raspctx.OCSFClassRASPDetection,
		},
		Message: summary,
	}
}

func isPathWithinRoot(absRoot, target string) bool {
	rel, err := filepath.Rel(absRoot, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func writeExtractedFileInRoot(
	ctx context.Context,
	eval ArchiveEvaluator,
	root *os.Root,
	relSlash string,
	entryName string,
	r io.Reader,
	perm os.FileMode,
	remaining int64,
) (int64, error) {
	if remaining <= 0 {
		return 0, errors.New("xdr rasp archive: extraction byte budget exceeded")
	}
	if perm == 0 {
		perm = 0o600
	}
	// Strip setuid/setgid/sticky bits defensively (also required by os.Root.OpenFile).
	perm &= 0o777

	relOS := filepath.FromSlash(relSlash)

	// Reject any existing symlink (or non-regular file) at the destination before opening.
	if info, err := root.Lstat(relOS); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return 0, blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.symlink_escape", entryName, "refusing to overwrite symlink target during archive extraction")
		}
		if !info.Mode().IsRegular() {
			return 0, fmt.Errorf("xdr rasp archive: refusing to overwrite non-regular file %q", relSlash)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.symlink_escape", entryName, fmt.Sprintf("archive target rejected by root containment: %v", err))
	}

	out, err := root.OpenFile(relOS, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|archiveOpenNoFollowFlag, perm)
	if err != nil {
		if isSymlinkLoopErr(err) || strings.Contains(err.Error(), "escapes from parent") {
			return 0, blockedArchiveError(ctx, eval, raspctx.FromContext(ctx), "go.archive.symlink_escape", entryName, fmt.Sprintf("symlink/root containment blocked write: %v", err))
		}
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(r, remaining+1))
	closeErr := out.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if n > remaining {
		_ = root.Remove(relOS)
		return 0, errors.New("xdr rasp archive: extracted file exceeds byte budget")
	}
	return n, nil
}

func captureStackFrames(skip, maxFrames int) []string {
	pcs := make([]uintptr, maxFrames)
	n := runtime.Callers(skip, pcs)
	if n == 0 {
		return nil
	}
	frames := runtime.CallersFrames(pcs[:n])
	out := make([]string, 0, n)
	for {
		fr, more := frames.Next()
		if fr.Function != "" {
			out = append(out, fmt.Sprintf("%s:%d", fr.Function, fr.Line))
		}
		if !more {
			break
		}
	}
	return out
}

// Command xdr-go-weaver implements a `go build -toolexec=xdr-go-weaver` compile-time
// AST weaver that skips compile-time constant SQL/file/exec calls with 0ns overhead
// and weaves dynamic sink guards into application packages.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: go build -toolexec=xdr-go-weaver ... | xdr-go-weaver --weave <file.go>")
		return 2
	}

	// Standalone debug / inspection mode: print woven source to stdout.
	if args[0] == "--weave" && len(args) == 2 {
		src, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "xdr-go-weaver: read %q: %v\n", args[1], err)
			return 1
		}
		out, stats, err := WeaveFile(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "xdr-go-weaver: weave %q: %v\n", args[1], err)
			return 1
		}
		if os.Getenv("XDR_WEAVER_VERBOSE") == "1" {
			fmt.Fprintf(os.Stderr, "xdr-go-weaver: %s total=%d skipped_const=%d woven=%d\n",
				args[1], stats.TotalSinks, stats.SkippedConstants, stats.WovenDynamic)
		}
		_, _ = os.Stdout.Write(out)
		return 0
	}

	toolPath := args[0]
	toolArgs := args[1:]

	var cleanupDir string
	if isGoCompileTool(toolPath) {
		rewritten, tmpDir, err := maybeWeaveCompileArgs(toolArgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "xdr-go-weaver: warning: %v (falling back to original sources)\n", err)
		} else {
			toolArgs = rewritten
			cleanupDir = tmpDir
		}
	}
	if cleanupDir != "" {
		defer func() { _ = os.RemoveAll(cleanupDir) }()
	}

	cmd := exec.Command(toolPath, toolArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "xdr-go-weaver: exec %q: %v\n", toolPath, err)
		return 1
	}
	return 0
}

func isGoCompileTool(toolPath string) bool {
	base := filepath.Base(toolPath)
	return base == "compile" || base == "compile.exe"
}

func maybeWeaveCompileArgs(args []string) ([]string, string, error) {
	var (
		pkgPath   string
		importCfg string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-V" || strings.HasPrefix(arg, "-V=") {
			return args, "", nil
		}
		if arg == "-p" && i+1 < len(args) {
			pkgPath = args[i+1]
			i++
			continue
		}
		if arg == "-importcfg" && i+1 < len(args) {
			importCfg = args[i+1]
			i++
			continue
		}
	}

	if shouldSkipPackage(pkgPath) {
		return args, "", nil
	}

	// Only inject SinksImportPath when the Go toolchain made it available in -importcfg.
	if importCfg != "" && !importCfgProvidesSinks(importCfg) {
		return args, "", nil
	}

	verbose := os.Getenv("XDR_WEAVER_VERBOSE") == "1"
	rewritten := make([]string, len(args))
	copy(rewritten, args)

	var tmpDir string
	for i, arg := range args {
		if strings.HasPrefix(arg, "-") || !strings.HasSuffix(arg, ".go") {
			continue
		}
		if strings.HasSuffix(arg, "_test.go") {
			continue
		}

		src, err := os.ReadFile(arg)
		if err != nil {
			continue
		}
		out, stats, err := WeaveFile(src)
		if err != nil {
			return nil, tmpDir, fmt.Errorf("weave %s: %w", arg, err)
		}
		if stats.WovenDynamic == 0 {
			continue
		}

		if tmpDir == "" {
			tmpDir, err = os.MkdirTemp("", "xdr-go-weaver-*")
			if err != nil {
				return nil, "", err
			}
		}

		dst := filepath.Join(tmpDir, fmt.Sprintf("%03d_%s", i, filepath.Base(arg)))
		if err := os.WriteFile(dst, out, 0o600); err != nil {
			return nil, tmpDir, err
		}
		rewritten[i] = dst
		if verbose {
			fmt.Fprintf(os.Stderr, "xdr-go-weaver: pkg=%s file=%s skipped_const=%d woven=%d\n",
				pkgPath, filepath.Base(arg), stats.SkippedConstants, stats.WovenDynamic)
		}
	}

	return rewritten, tmpDir, nil
}

func shouldSkipPackage(pkgPath string) bool {
	if pkgPath == "" || pkgPath == "runtime" || strings.HasPrefix(pkgPath, "runtime/") {
		return true
	}
	if strings.HasPrefix(pkgPath, "internal/") || pkgPath == "syscall" {
		return true
	}
	// Never instrument xdr/planes/app/rasp-go itself.
	if pkgPath == "xdr/planes/app/rasp-go" || strings.HasPrefix(pkgPath, "xdr/planes/app/rasp-go/") {
		return true
	}
	// Standard library packages do not contain a dot in their first path segment.
	if pkgPath != "main" {
		firstSeg, _, _ := strings.Cut(pkgPath, "/")
		if !strings.Contains(firstSeg, ".") && firstSeg != "xdr" {
			return true
		}
	}
	return false
}

func importCfgProvidesSinks(importCfgPath string) bool {
	raw, err := os.ReadFile(importCfgPath)
	if err != nil {
		return false
	}
	needle := "packagefile " + SinksImportPath + "="
	return strings.Contains(string(raw), needle)
}

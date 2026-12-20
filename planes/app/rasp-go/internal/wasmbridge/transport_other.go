//go:build !unix

package wasmbridge

import (
	"fmt"
	"os"
)

func openJSONLSinkFile(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to open symlink jsonl sink %q", path)
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
}

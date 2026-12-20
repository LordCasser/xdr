//go:build unix

package wasmbridge

import (
	"os"
	"syscall"
)

func openJSONLSinkFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
}

//go:build unix

package detectors

import (
	"errors"
	"syscall"
)

const archiveOpenNoFollowFlag = syscall.O_NOFOLLOW

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}

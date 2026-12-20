//go:build !unix

package detectors

const archiveOpenNoFollowFlag = 0

func isSymlinkLoopErr(error) bool {
	return false
}

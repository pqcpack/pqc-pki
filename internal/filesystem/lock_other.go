//go:build !unix

package filesystem

import (
	"errors"
	"os"
	"time"
)

const noFollowFlag = 0

// staleLockAge is how old an O_EXCL lock file may get before it is presumed
// abandoned by a crashed process and removed.
const staleLockAge = 10 * time.Minute

func isSymlinkLoopErr(error) bool { return false }

func tryLock(lockPath string) (func() error, bool, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, PrivateFilePerm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if info, statErr := os.Lstat(lockPath); statErr == nil && time.Since(info.ModTime()) > staleLockAge {
				_ = os.Remove(lockPath)
			}
			return nil, false, nil
		}
		return nil, false, err
	}
	_ = f.Close()
	return func() error { return os.Remove(lockPath) }, true, nil
}

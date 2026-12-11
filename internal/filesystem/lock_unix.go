//go:build unix

package filesystem

import (
	"errors"
	"syscall"
)

const noFollowFlag = syscall.O_NOFOLLOW

func isSymlinkLoopErr(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}

func tryLock(lockPath string) (func() error, bool, error) {
	f, err := openLockFile(lockPath)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() error {
		unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		closeErr := f.Close()
		return errors.Join(unlockErr, closeErr)
	}, true, nil
}

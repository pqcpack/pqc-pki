package filesystem

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	pkierrors "pqcpki/internal/errors"
)

// FileLock is an exclusive advisory lock held on a dedicated lock file. It
// serializes read-modify-write cycles across PROCESSES (every pqc-pki CLI
// invocation is a separate process), which an in-process sync.Mutex cannot do.
//
// On Unix it uses flock(2), so the kernel releases the lock automatically if
// the holder crashes. On other platforms it falls back to an O_EXCL lock file.
type FileLock struct {
	path    string
	release func() error
}

// DefaultLockTimeout bounds how long LockPath waits for a competing process.
const DefaultLockTimeout = 30 * time.Second

// LockPath acquires an exclusive lock on target+".lock", waiting up to timeout
// (DefaultLockTimeout when timeout <= 0). The lock file lives next to target,
// must not be a symlink, and is created with owner-only permissions.
func LockPath(ctx context.Context, target string, timeout time.Duration) (*FileLock, error) {
	if target == "" {
		return nil, pkierrors.Wrap("lock_path", pkierrors.ErrInvalidInput, "lock target must not be empty")
	}
	if timeout <= 0 {
		timeout = DefaultLockTimeout
	}
	lockPath := target + ".lock"
	if err := checkSingleNotSymlink(lockPath); err != nil {
		return nil, err
	}
	if err := checkSingleNotSymlink(filepath.Dir(lockPath)); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	backoff := 2 * time.Millisecond
	for {
		release, acquired, err := tryLock(lockPath)
		if err != nil {
			return nil, pkierrors.Wrap("lock_path", err, fmt.Sprintf("failed to lock %s", filepath.Base(target)))
		}
		if acquired {
			return &FileLock{path: lockPath, release: release}, nil
		}
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if time.Now().After(deadline) {
			return nil, pkierrors.Wrap("lock_path", errors.New("timed out waiting for lock"), fmt.Sprintf("another process holds %s", filepath.Base(lockPath)))
		}
		time.Sleep(backoff)
		if backoff < 50*time.Millisecond {
			backoff *= 2
		}
	}
}

// Unlock releases the lock. It is safe to call more than once.
func (l *FileLock) Unlock() error {
	if l == nil || l.release == nil {
		return nil
	}
	release := l.release
	l.release = nil
	return release()
}

// openLockFile opens (creating if needed) the lock file without following symlinks.
func openLockFile(lockPath string) (*os.File, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|noFollowFlag, PrivateFilePerm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, pkierrors.Wrap("lock_path", pkierrors.ErrPathTraversal, "lock path is not a regular file")
	}
	return f, nil
}

// OpenAppendPrivate opens path for appending with owner-only permissions,
// refusing to follow a symlink at the final path component (O_NOFOLLOW where
// the platform supports it) and verifying the opened descriptor.
func OpenAppendPrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|noFollowFlag, PrivateFilePerm)
	if err != nil {
		if isSymlinkLoopErr(err) {
			return nil, pkierrors.Wrap("open_append", pkierrors.ErrPathTraversal, "refusing to follow symlink")
		}
		return nil, err
	}
	if err := CheckPrivateOpenedFile(path, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

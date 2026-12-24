package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// A refresh token is single use, and an issuer that meets a spent one ends the whole session (REQ-SESS-001 and the
// requirements beside it). kubectl and the AWS tools start their credential helpers several times at once, so every
// read, refresh, exchange and write of a sign-in runs under an exclusive advisory lock of its issuer (flock(2)). The
// lock is on a file of its own beside the cache file, because the cache file is replaced by a rename. The lock file
// stays when the sign-in ends: removing a file that another process is waiting to lock would give two processes a lock
// each.

const (
	// defaultLockWait is how long a command waits for the lock of another one.
	defaultLockWait = 30 * time.Second
	lockPoll        = 20 * time.Millisecond
)

// lockPath is the lock file of a cache file.
func lockPath(cachePath string) string { return strings.TrimSuffix(cachePath, ".json") + ".lock" }

// lockSignIn takes the lock of the sign-in kept in cachePath and returns what releases it. It waits until the lock is
// free, the context ends or the wait is over.
func (a *app) lockSignIn(ctx context.Context, cachePath string) (func(), error) {
	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("token cache: %w", err)
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	f, err := openLock(lockPath(cachePath))
	if err != nil {
		return nil, err
	}
	wait := a.lockWait
	if wait == 0 {
		wait = defaultLockWait
	}
	over := time.NewTimer(wait)
	defer over.Stop()
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// Closing the descriptor releases the lock, and so does the end of the process.
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("token cache: cannot lock: %w", err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-over.C:
			_ = f.Close()
			return nil, fmt.Errorf("token cache: another sluis process holds the lock of this sign-in; gave up after %s", wait)
		case <-time.After(lockPoll):
		}
	}
}

// openLock opens the lock file, making it 0600. A link is not followed, and a file that is not a regular file or that
// others can open is refused: whoever can open it can hold the lock. O_NONBLOCK keeps a named pipe from blocking.
func openLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600) //nolint:gosec // the path is the cache directory and a hash
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, refused("cache.lock.type")
		}
		return nil, fmt.Errorf("token cache: %w", err)
	}
	st, err := f.Stat()
	switch {
	case err != nil:
		err = fmt.Errorf("token cache: %w", err)
	case !st.Mode().IsRegular():
		err = refused("cache.lock.type")
	case st.Mode().Perm()&0o077 != 0:
		err = refused("cache.lock.mode")
	default:
		return f, nil
	}
	_ = f.Close()
	return nil, err
}

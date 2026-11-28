//go:build unix

package scratch

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type unixLockHandle struct {
	mu       sync.Mutex
	file     *os.File
	unlocked bool
}

func (h *unixLockHandle) Unlock() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.unlocked || h.file == nil {
		return nil
	}
	h.unlocked = true
	unlockErr := unix.Flock(int(h.file.Fd()), unix.LOCK_UN)
	closeErr := h.file.Close()
	h.file = nil
	if unlockErr != nil && !errors.Is(unlockErr, unix.EBADF) {
		return unlockErr
	}
	return closeErr
}

func acquireLockInRoot(dirRoot *os.Root, name string, create bool) (LockHandle, error) {
	// Reject symlinks or non-regular files fail-closed before opening.
	if info, err := dirRoot.Lstat(name); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("scratch: failed to lstat lock sentinel %s: %w", name, err)
	}

	flags := os.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if create {
		flags |= os.O_CREATE
	}

	f, err := dirRoot.OpenFile(name, flags, 0600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, name)
		}
		return nil, err
	}

	// Double-check the opened descriptor refers to a regular file (TOCTOU defense).
	st, statErr := f.Stat()
	if statErr != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if statErr != nil {
			return nil, fmt.Errorf("scratch: failed to fstat lock sentinel %s: %w", name, statErr)
		}
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrSymlinkRefused, name)
	}

	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrLockHeld
		}
		return nil, fmt.Errorf("scratch: flock failed on %s: %w", name, err)
	}

	return &unixLockHandle{file: f}, nil
}

//go:build windows

package scratch

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

type windowsLockHandle struct {
	mu       sync.Mutex
	file     *os.File
	unlocked bool
}

func (h *windowsLockHandle) Unlock() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.unlocked || h.file == nil {
		return nil
	}
	h.unlocked = true
	var ov windows.Overlapped
	unlockErr := windows.UnlockFileEx(windows.Handle(h.file.Fd()), 0, 1, 0, &ov)
	closeErr := h.file.Close()
	h.file = nil
	if unlockErr != nil && !errors.Is(unlockErr, windows.ERROR_NOT_LOCKED) {
		return unlockErr
	}
	return closeErr
}

func acquireLockInRoot(dirRoot *os.Root, name string, create bool) (LockHandle, error) {
	if info, err := dirRoot.Lstat(name); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("scratch: failed to lstat lock sentinel %s: %w", name, err)
	}

	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}

	f, err := dirRoot.OpenFile(name, flags, 0600)
	if err != nil {
		return nil, err
	}

	st, statErr := f.Stat()
	if statErr != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if statErr != nil {
			return nil, fmt.Errorf("scratch: failed to fstat lock sentinel %s: %w", name, statErr)
		}
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrSymlinkRefused, name)
	}

	var ov windows.Overlapped
	lockFlags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	if err := windows.LockFileEx(windows.Handle(f.Fd()), lockFlags, 0, 1, 0, &ov); err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, ErrLockHeld
		}
		return nil, fmt.Errorf("scratch: LockFileEx failed on %s: %w", name, err)
	}

	return &windowsLockHandle{file: f}, nil
}

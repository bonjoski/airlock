package scratch

import (
	"errors"
	"fmt"
	"os"
	"time"
)

const (
	// LockFileName is the host-only advisory liveness sentinel placed directly inside scratch rootDir.
	// It resides outside the sandboxed child's writable home/, tmp/, and cache-staging/ subdirectories.
	LockFileName = ".lock"

	// CanaryManifestFileName is the host-only JSON manifest describing opt-in session honeytokens.
	CanaryManifestFileName = ".canaries.json"

	// ScavengeGracePeriod prevents racing freshly created scratch directories during the brief window
	// between os.Mkdir(rootDir) and advisory lock acquisition.
	ScavengeGracePeriod = 5 * time.Second
)

var (
	// ErrLockHeld indicates another live process currently holds the scratch directory advisory lock.
	ErrLockHeld = errors.New("scratch: advisory liveness lock is held by an active process")

	// ErrSymlinkRefused indicates a symlink or non-regular sentinel was encountered and refused fail-closed.
	ErrSymlinkRefused = errors.New("scratch: symlink refused fail-closed")
)

// LockHandle represents an open, O_CLOEXEC advisory exclusive lock held by a live scratch owner.
type LockHandle interface {
	Unlock() error
}

// AcquireLock opens rootDir/.lock with O_CREAT|O_RDWR|O_NOFOLLOW (0600) and acquires a
// non-blocking exclusive advisory lock (flock LOCK_EX|LOCK_NB on Unix; LockFileEx on Windows).
// Returns ErrLockHeld if another live process currently holds the lock, or ErrSymlinkRefused
// if rootDir or rootDir/.lock is a symlink.
func AcquireLock(rootDir string) (LockHandle, error) {
	fi, err := os.Lstat(rootDir)
	if err != nil {
		return nil, fmt.Errorf("scratch: failed to lstat lock root %s: %w", rootDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("%w: root %s", ErrSymlinkRefused, rootDir)
	}

	dirRoot, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("scratch: failed to open root %s: %w", rootDir, err)
	}
	defer func() { _ = dirRoot.Close() }()

	return acquireLockInRoot(dirRoot, LockFileName, true)
}

// tryAcquireExistingLockInRoot attempts a non-blocking exclusive lock on an existing sentinel
// file inside an already-opened os.Root without following symlinks or creating new files.
func tryAcquireExistingLockInRoot(dirRoot *os.Root, name string) (LockHandle, error) {
	return acquireLockInRoot(dirRoot, name, false)
}

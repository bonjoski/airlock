// Package scratch provides ephemeral workspace allocation with restricted permissions,
// cross-platform advisory liveness locks (flock/LockFileEx), opt-in profile-safe canary seeding,
// and race-free orphan scavenging to prevent disk exhaustion.
package scratch

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// IsPrivatePermissions verifies that directory permissions enforce private access.
// On POSIX systems, this requires strict 0700 permissions. On Windows NTFS (where directory
// POSIX bits are not modeled and os.Stat always reports 0777), any non-error mode is accepted.
func IsPrivatePermissions(mode os.FileMode) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	return mode.Perm() == 0700
}

// Options configures ephemeral scratch provisioning.
type Options struct {
	BaseDir           string
	EnableHoneytokens bool
	ActiveProfile     string // e.g. "npm", "pip", "cargo", "go", "untrusted-agent"
	SessionID         string
	ExtraDecoyTypes   []CanaryKind
}

// Manager defines the interface for ephemeral scratch space lifecycle management.
type Manager interface {
	Root() string
	TmpDir() string
	HomeDir() string
	CacheStagingDir() string
	Cleanup() error
}

// DefaultManager manages an ephemeral scratch directory tree guarded by an advisory lock.
type DefaultManager struct {
	mu                 sync.Mutex
	root               string
	tmpDir             string
	homeDir            string
	cacheStagingDir    string
	sessionID          string
	lock               LockHandle
	canaryManifestPath string
	canaries           []CanaryDescriptor
	cleaned            bool
}

// New creates an ephemeral scratch directory under baseDir with 0700 permissions
// and acquires an advisory liveness lock on rootDir/.lock.
func New(baseDir string) (*DefaultManager, error) {
	return NewWithOptions(Options{BaseDir: baseDir})
}

// NewWithOptions creates an ephemeral scratch directory with advisory liveness locking
// and optional profile-safe honeytoken decoy seeding.
func NewWithOptions(opts Options) (*DefaultManager, error) {
	baseDir := opts.BaseDir
	if baseDir == "" {
		baseDir = os.TempDir()
	}

	// Resolve symlinks (e.g. /tmp -> /private/tmp on macOS)
	if resolvedBase, err := filepath.EvalSymlinks(baseDir); err == nil {
		baseDir = resolvedBase
	}

	// Generate 16 cryptographically secure random bytes
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("scratch: failed to generate random token: %w", err)
	}

	randHex := hex.EncodeToString(tokenBytes)
	dirName := "airlock-" + randHex
	rootDir := filepath.Join(baseDir, dirName)

	sessionID := strings.TrimSpace(opts.SessionID)
	if sessionID == "" {
		sessionID = "sess-" + randHex[:16]
	}

	// Enforce private 0700 permissions: accessible only by current user
	if err := os.Mkdir(rootDir, 0700); err != nil {
		return nil, fmt.Errorf("scratch: failed to create root %s: %w", rootDir, err)
	}

	// Acquire advisory liveness lock immediately after Mkdir before creating subdirectories.
	lockHandle, err := AcquireLock(rootDir)
	if err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, fmt.Errorf("scratch: failed to acquire liveness lock in %s: %w", rootDir, err)
	}

	m := &DefaultManager{
		root:            rootDir,
		tmpDir:          filepath.Join(rootDir, "tmp"),
		homeDir:         filepath.Join(rootDir, "home"),
		cacheStagingDir: filepath.Join(rootDir, "cache-staging"),
		sessionID:       sessionID,
		lock:            lockHandle,
	}

	for _, sub := range []string{m.tmpDir, m.homeDir, m.cacheStagingDir} {
		if err := os.Mkdir(sub, 0700); err != nil {
			_ = lockHandle.Unlock()
			_ = os.RemoveAll(rootDir)
			return nil, fmt.Errorf("scratch: failed to create subdir %s: %w", sub, err)
		}
	}

	if opts.EnableHoneytokens {
		manifestPath, canaries, err := seedCanaries(m.root, m.homeDir, m.sessionID, opts.ActiveProfile, opts.ExtraDecoyTypes)
		if err != nil {
			_ = lockHandle.Unlock()
			_ = os.RemoveAll(rootDir)
			return nil, fmt.Errorf("scratch: failed to seed session honeytokens: %w", err)
		}
		m.canaryManifestPath = manifestPath
		m.canaries = canaries
	}

	return m, nil
}

// Root returns the root path of the scratch directory.
func (m *DefaultManager) Root() string {
	return m.root
}

// TmpDir returns the scratch temporary directory for compiler objects.
func (m *DefaultManager) TmpDir() string {
	return m.tmpDir
}

// HomeDir returns the virtual HOME directory.
func (m *DefaultManager) HomeDir() string {
	return m.homeDir
}

// CacheStagingDir returns the ephemeral package cache write staging directory.
func (m *DefaultManager) CacheStagingDir() string {
	return m.cacheStagingDir
}

// SessionID returns the unique session identifier bound to this scratch space.
func (m *DefaultManager) SessionID() string {
	return m.sessionID
}

// CanaryManifestPath returns the host-only path to rootDir/.canaries.json, or "" if disabled.
func (m *DefaultManager) CanaryManifestPath() string {
	return m.canaryManifestPath
}

// Canaries returns a copy of the planted canary descriptors for host-side choke points.
func (m *DefaultManager) Canaries() []CanaryDescriptor {
	if len(m.canaries) == 0 {
		return nil
	}
	out := make([]CanaryDescriptor, len(m.canaries))
	copy(out, m.canaries)
	return out
}

// ReleaseLockForTest releases the advisory liveness lock without removing the directory,
// simulating kernel FD teardown after SIGKILL/OOM in tests.
func (m *DefaultManager) ReleaseLockForTest() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		return nil
	}
	err := m.lock.Unlock()
	m.lock = nil
	return err
}

// Cleanup unlinks the scratch directory while holding the liveness lock (Unix) and releases the lock.
func (m *DefaultManager) Cleanup() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.cleaned || m.root == "" {
		m.mu.Unlock()
		return nil
	}
	m.cleaned = true
	lock := m.lock
	m.lock = nil
	root := m.root
	m.mu.Unlock()

	if runtime.GOOS == "windows" {
		if lock != nil {
			_ = lock.Unlock()
		}
		// On Windows, a concurrent ScavengeOrphans probe may briefly hold an open
		// directory or .lock handle after Unlock(), causing transient Access is denied
		// or already-removed races. Retry briefly and treat NotExist as clean.
		var rmErr error
		for attempt := 0; attempt < 20; attempt++ {
			rmErr = os.RemoveAll(root)
			if rmErr == nil || os.IsNotExist(rmErr) {
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return rmErr
	}

	// On Unix, keep the advisory lock held while unlinking root so concurrent scavengers
	// never race with Cleanup().
	rmErr := os.RemoveAll(root)
	if lock != nil {
		_ = lock.Unlock()
	}
	return rmErr
}

// ScavengeReport summarizes the outcome of a safe orphan scratch reclamation pass (`airlock gc`).
type ScavengeReport struct {
	BaseDir        string   `json:"base_dir"`
	DryRun         bool     `json:"dry_run"`
	Scanned        int      `json:"scanned"`
	Removed        int      `json:"removed"`
	ActiveSkipped  int      `json:"active_skipped"`
	GraceSkipped   int      `json:"grace_skipped"`
	UnsafeSkipped  int      `json:"unsafe_skipped"`
	ReclaimedBytes int64    `json:"reclaimed_bytes"`
	RemovedPaths   []string `json:"removed_paths,omitempty"`
}

// ScavengeOptions configures `ScavengeOrphansDetailed`.
type ScavengeOptions struct {
	BaseDir string
	MaxAge  time.Duration
	DryRun  bool
}

// ScavengeOrphans purges abandoned airlock-* directories while preserving any live session
// holding rootDir/.lock (regardless of ModTime or maxAge) and respecting a 5-second creation
// grace period. Refuses symlinks and foreign-UID directories fail-closed via os.OpenRoot + Lstat.
func ScavengeOrphans(baseDir string, maxAge time.Duration) (int, error) {
	rep, err := ScavengeOrphansDetailed(ScavengeOptions{
		BaseDir: baseDir,
		MaxAge:  maxAge,
		DryRun:  false,
	})
	if err != nil {
		return 0, err
	}
	return rep.Removed, nil
}

// ScavengeOrphansDetailed inspects and optionally reclaims abandoned airlock-* scratch
// directories under opts.BaseDir while enforcing os.Lstat symlink rejection, UID ownership
// verification, non-blocking LOCK_EX|LOCK_NB liveness probes, and the 5-second grace window.
func ScavengeOrphansDetailed(opts ScavengeOptions) (*ScavengeReport, error) {
	baseDir := opts.BaseDir
	if baseDir == "" {
		baseDir = os.TempDir()
	}
	if resolvedBase, err := filepath.EvalSymlinks(baseDir); err == nil {
		baseDir = resolvedBase
	}

	baseRoot, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, fmt.Errorf("scratch: failed to open base directory root %s: %w", baseDir, err)
	}
	defer func() { _ = baseRoot.Close() }()

	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil, fmt.Errorf("scratch: failed to read base directory %s: %w", baseDir, err)
	}

	report := &ScavengeReport{
		BaseDir: baseDir,
		DryRun:  opts.DryRun,
	}
	now := time.Now()

	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "airlock-") {
			continue
		}
		report.Scanned++
		outcome, reclaimed := scavengeCandidateDetailed(baseRoot, baseDir, name, now, opts.MaxAge, opts.DryRun)
		switch outcome {
		case scavengeRemoved:
			report.Removed++
			report.ReclaimedBytes += reclaimed
			report.RemovedPaths = append(report.RemovedPaths, filepath.Join(baseDir, name))
		case scavengeActive:
			report.ActiveSkipped++
		case scavengeGrace:
			report.GraceSkipped++
		case scavengeUnsafe:
			report.UnsafeSkipped++
		}
	}

	return report, nil
}

type scavengeOutcome int

const (
	scavengeNone scavengeOutcome = iota
	scavengeRemoved
	scavengeActive
	scavengeGrace
	scavengeUnsafe
)

func dirSizeBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() {
			if info, statErr := d.Info(); statErr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

func scavengeCandidateDetailed(baseRoot *os.Root, baseDir, name string, now time.Time, maxAge time.Duration, dryRun bool) (scavengeOutcome, int64) {
	info, err := baseRoot.Lstat(name)
	if err != nil {
		return scavengeUnsafe, 0
	}
	// Refuse symlinks, non-directory entries, and directories not owned by the current UID fail-closed.
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || !isOwnedByCurrentUser(info) {
		return scavengeUnsafe, 0
	}

	dirRoot, err := baseRoot.OpenRoot(name)
	if err != nil {
		return scavengeUnsafe, 0
	}
	defer func() { _ = dirRoot.Close() }()

	fullPath := filepath.Join(baseDir, name)
	age := now.Sub(info.ModTime())

	// Enforce 5-second creation grace period BEFORE probing flock so a concurrent scavenger
	// never races New() between OpenFile(".lock") and unix.Flock(LOCK_EX|LOCK_NB).
	if age < ScavengeGracePeriod {
		return scavengeGrace, 0
	}

	lockInfo, lockErr := dirRoot.Lstat(LockFileName)
	if lockErr == nil {
		// Sentinel exists: refuse tampered/symlinked/foreign-UID sentinel fail-closed.
		if lockInfo.Mode()&os.ModeSymlink != 0 || !lockInfo.Mode().IsRegular() || !isOwnedByCurrentUser(lockInfo) {
			return scavengeUnsafe, 0
		}

		// Non-blocking lock probe: ErrLockHeld => LIVE session, skip unconditionally.
		lh, err := tryAcquireExistingLockInRoot(dirRoot, LockFileName)
		if err != nil {
			if errors.Is(err, ErrLockHeld) {
				return scavengeActive, 0
			}
			return scavengeUnsafe, 0
		}

		size := dirSizeBytes(fullPath)
		if dryRun {
			_ = lh.Unlock()
			return scavengeRemoved, size
		}

		if runtime.GOOS == "windows" {
			_ = lh.Unlock()
			if os.RemoveAll(fullPath) == nil {
				return scavengeRemoved, size
			}
			return scavengeNone, 0
		}

		// Keep exclusive advisory lock held while unlinking abandoned directory.
		rmErr := os.RemoveAll(fullPath)
		_ = lh.Unlock()
		if rmErr == nil {
			return scavengeRemoved, size
		}
		return scavengeNone, 0
	}

	if errors.Is(lockErr, os.ErrNotExist) {
		// Legacy pre-v0.12.3 directory without .lock
		if age > maxAge {
			size := dirSizeBytes(fullPath)
			if dryRun {
				return scavengeRemoved, size
			}
			if os.RemoveAll(fullPath) == nil {
				return scavengeRemoved, size
			}
		}
	}

	return scavengeNone, 0
}

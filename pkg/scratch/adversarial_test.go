package scratch

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/airlock/pkg/env"
)

// TestAdversarial_ScavengeSkipsLiveFlockEvenPastMaxAge verifies that a live session holding
// rootDir/.lock survives ScavengeOrphans even when maxAge is 1ms and ModTime is artificially backdated.
// Once the advisory lock is released (simulating kernel FD teardown on SIGKILL/OOM), ScavengeOrphans
// immediately reclaims the abandoned directory.
func TestAdversarial_ScavengeSkipsLiveFlockEvenPastMaxAge(t *testing.T) {
	tempBase := t.TempDir()

	mgr, err := New(tempBase)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = mgr.Cleanup() }()

	// Backdate rootDir ModTime well past both maxAge (1ms) and ScavengeGracePeriod (5s).
	staleTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(mgr.Root(), staleTime, staleTime); err != nil {
		t.Fatalf("Chtimes failed: %v", err)
	}

	// While lock is held, ScavengeOrphans with maxAge=1ms MUST skip the live directory.
	cleaned, err := ScavengeOrphans(tempBase, time.Millisecond)
	if err != nil {
		t.Fatalf("ScavengeOrphans failed: %v", err)
	}
	if cleaned != 0 {
		t.Fatalf("SECURITY/LIVENESS FAILURE: ScavengeOrphans deleted %d live locked directories", cleaned)
	}
	if _, err := os.Stat(mgr.Root()); err != nil {
		t.Fatalf("Expected live locked scratch directory to survive scavenging: %v", err)
	}

	// Simulate kernel FD teardown after SIGKILL/OOM by unlocking without calling Cleanup().
	if err := mgr.ReleaseLockForTest(); err != nil {
		t.Fatalf("ReleaseLockForTest failed: %v", err)
	}

	// Re-backdate rootDir in case OS updated mtime, then verify immediate scavenge.
	_ = os.Chtimes(mgr.Root(), staleTime, staleTime)
	cleaned, err = ScavengeOrphans(tempBase, time.Millisecond)
	if err != nil {
		t.Fatalf("ScavengeOrphans after unlock failed: %v", err)
	}
	if cleaned != 1 {
		t.Fatalf("Expected 1 abandoned directory scavenged after unlock, got %d", cleaned)
	}
	if _, err := os.Stat(mgr.Root()); !os.IsNotExist(err) {
		t.Fatalf("Expected abandoned directory %s to be deleted", mgr.Root())
	}
}

// TestAdversarial_ScavengeParallelN8Contention stresses N=8 concurrent subagents creating,
// locking, backdating, scavenging, and cleaning up scratch directories under -race.
func TestAdversarial_ScavengeParallelN8Contention(t *testing.T) {
	tempBase := t.TempDir()

	// Seed 4 pre-existing abandoned orphans with unlocked .lock files past grace period.
	staleTime := time.Now().Add(-1 * time.Hour)
	for i := 0; i < 4; i++ {
		orphanDir := filepath.Join(tempBase, "airlock-dead00000000000"+string(rune('0'+i)))
		if err := os.Mkdir(orphanDir, 0700); err != nil {
			t.Fatalf("failed creating orphan dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(orphanDir, LockFileName), nil, 0600); err != nil {
			t.Fatalf("failed creating orphan lockfile: %v", err)
		}
		_ = os.Chtimes(orphanDir, staleTime, staleTime)
	}

	const agents = 8
	var wg sync.WaitGroup
	errCh := make(chan error, agents*3)

	for i := 0; i < agents; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 5; iter++ {
				mgr, err := New(tempBase)
				if err != nil {
					errCh <- err
					return
				}
				// Artificially age the live scratch directory while holding the lock.
				_ = os.Chtimes(mgr.Root(), staleTime, staleTime)

				// Concurrently invoke ScavengeOrphans from all 8 subagents.
				if _, err := ScavengeOrphans(tempBase, time.Millisecond); err != nil {
					errCh <- err
					_ = mgr.Cleanup()
					return
				}

				// Live directory MUST still exist and be writable inside home/.
				marker := filepath.Join(mgr.HomeDir(), "alive.txt")
				if err := os.WriteFile(marker, []byte("ok"), 0600); err != nil {
					errCh <- err
					_ = mgr.Cleanup()
					return
				}

				if err := mgr.Cleanup(); err != nil {
					errCh <- err
					return
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("N=8 concurrent scratch contention failure: %v", err)
	}

	// Verify all 4 abandoned orphans were safely reclaimed and zero live sessions leaked.
	entries, err := os.ReadDir(tempBase)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("Expected 0 remaining scratch entries after N=8 contention, got %d", len(entries))
	}
}

// TestAdversarial_LockSymlinkRefusal verifies fail-closed refusal when .lock, rootDir,
// an airlock-* candidate directory, or .canaries.json is replaced with a symlink.
func TestAdversarial_LockSymlinkRefusal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}

	tempBase := t.TempDir()
	victimDir := t.TempDir()
	victimFile := filepath.Join(victimDir, "host_precious.txt")
	if err := os.WriteFile(victimFile, []byte("DO_NOT_TOUCH"), 0600); err != nil {
		t.Fatalf("failed creating victim file: %v", err)
	}

	// 1. Pre-planted symlink at rootDir/.lock -> AcquireLock MUST fail closed with ErrSymlinkRefused.
	dirWithLockSymlink := filepath.Join(tempBase, "airlock-symlock0001")
	if err := os.Mkdir(dirWithLockSymlink, 0700); err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}
	if err := os.Symlink(victimFile, filepath.Join(dirWithLockSymlink, LockFileName)); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}
	if _, err := AcquireLock(dirWithLockSymlink); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("Expected ErrSymlinkRefused for symlinked .lock, got: %v", err)
	}

	// 2. Symlinked airlock-* directory pointing at host victimDir -> ScavengeOrphans MUST NOT delete victimDir.
	symlinkDir := filepath.Join(tempBase, "airlock-symdir0002")
	if err := os.Symlink(victimDir, symlinkDir); err != nil {
		t.Fatalf("Symlink dir failed: %v", err)
	}
	staleTime := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(dirWithLockSymlink, staleTime, staleTime)

	cleaned, err := ScavengeOrphans(tempBase, time.Millisecond)
	if err != nil {
		t.Fatalf("ScavengeOrphans failed: %v", err)
	}
	if cleaned != 0 {
		t.Fatalf("Expected 0 directories scavenged when entries are symlinked/tampered, got %d", cleaned)
	}
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("CRITICAL: victim file was deleted via symlink traversal: %v", err)
	}

	// 3. Symlinked .canaries.json -> LoadCanaryManifest MUST fail closed with ErrSymlinkRefused.
	manifestSymlink := filepath.Join(tempBase, "canary-link.json")
	if err := os.Symlink(victimFile, manifestSymlink); err != nil {
		t.Fatalf("Symlink manifest failed: %v", err)
	}
	if _, err := LoadCanaryManifest(manifestSymlink); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("Expected ErrSymlinkRefused for symlinked canary manifest, got: %v", err)
	}
}

// TestAdversarial_ChildDoesNotInheritLockFD proves O_CLOEXEC enforcement:
// spawning a real child process while the parent holds .lock does NOT keep the lock alive
// after the parent releases it.
func TestAdversarial_ChildDoesNotInheritLockFD(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX O_CLOEXEC child process test")
	}

	tempBase := t.TempDir()
	mgr, err := New(tempBase)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = mgr.Cleanup() }()

	// Spawn a live child process while parent holds rootDir/.lock.
	cmd := exec.Command("/bin/sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting child process: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	// While parent holds lock, re-acquiring MUST return ErrLockHeld.
	if _, err := AcquireLock(mgr.Root()); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("Expected ErrLockHeld while parent holds lock, got: %v", err)
	}

	// Parent releases lock while child is STILL running.
	if err := mgr.ReleaseLockForTest(); err != nil {
		t.Fatalf("ReleaseLockForTest failed: %v", err)
	}

	// If child leaked/inherited the lock FD, AcquireLock would still fail with ErrLockHeld.
	reacquired, err := AcquireLock(mgr.Root())
	if err != nil {
		t.Fatalf("FD INHERITANCE VULNERABILITY: could not reacquire lock while child alive (missing O_CLOEXEC?): %v", err)
	}
	_ = reacquired.Unlock()
}

// TestAdversarial_CanaryNotExposedToChildEnvAndProfileSafe verifies:
// 1. npm/pip/cargo profiles NEVER plant conflicting dotfiles (.npmrc, .pypirc, .env).
// 2. Host-only manifest is written at rootDir/.canaries.json (0600) outside homeDir.
// 3. AIRLOCK_CANARY_MANIFEST is unconditionally stripped by env.Sanitize even when requested in KeepEnv.
func TestAdversarial_CanaryNotExposedToChildEnvAndProfileSafe(t *testing.T) {
	tempBase := t.TempDir()

	mgr, err := NewWithOptions(Options{
		BaseDir:           tempBase,
		EnableHoneytokens: true,
		ActiveProfile:     "npm",
		SessionID:         "sess-adversarial-npm",
	})
	if err != nil {
		t.Fatalf("NewWithOptions failed: %v", err)
	}
	defer func() { _ = mgr.Cleanup() }()

	// 1. Package-manager dotfiles MUST NOT be planted.
	for _, forbidden := range []string{".npmrc", ".pypirc", ".netrc", ".env"} {
		p := filepath.Join(mgr.HomeDir(), forbidden)
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("FALSE-POSITIVE TRAP: forbidden dotfile %s was planted for npm profile", forbidden)
		}
	}

	// 2. Profile-safe decoys MUST exist inside virtual HOME, and manifest MUST live in rootDir (outside homeDir).
	for _, expected := range []string{
		filepath.Join(mgr.HomeDir(), ".aws", "credentials"),
		filepath.Join(mgr.HomeDir(), ".ssh", "id_ed25519_canary"),
		filepath.Join(mgr.HomeDir(), ".config", "gh", "hosts.yml"),
	} {
		if _, err := os.Stat(expected); err != nil {
			t.Fatalf("Expected decoy file %s missing: %v", expected, err)
		}
	}
	manifestPath := mgr.CanaryManifestPath()
	if filepath.Dir(manifestPath) != mgr.Root() {
		t.Fatalf("Manifest %s must reside directly inside rootDir %s (outside homeDir)", manifestPath, mgr.Root())
	}
	if strings.HasPrefix(manifestPath, mgr.HomeDir()+string(os.PathSeparator)) {
		t.Fatalf("SECURITY FAILURE: canary manifest placed inside child homeDir")
	}

	// Verify profile filtering suppresses AWS decoy when aws-cli profile is active.
	for _, k := range ProfileSafeCanaries("aws-cli") {
		if k == CanaryAWS {
			t.Fatalf("ProfileSafeCanaries(aws-cli) must exclude CanaryAWS")
		}
	}

	// 3. Verify AIRLOCK_CANARY_MANIFEST is stripped unconditionally even if in KeepEnv.
	sanitized := env.BuildCleanEnvironment(env.Config{
		VirtualHome: mgr.HomeDir(),
		ScratchDir:  mgr.TmpDir(),
		KeepEnv:     []string{"AIRLOCK_CANARY_MANIFEST", "SAFE_TEST_VAR"},
	}, []string{
		"PATH=/usr/bin:/bin",
		"AIRLOCK_CANARY_MANIFEST=" + manifestPath,
		"SAFE_TEST_VAR=kept",
	})
	for _, kv := range sanitized {
		if strings.HasPrefix(strings.ToUpper(kv), "AIRLOCK_CANARY_MANIFEST=") {
			t.Fatalf("INFORMATION DISCLOSURE: AIRLOCK_CANARY_MANIFEST leaked into child environment: %s", kv)
		}
	}
}

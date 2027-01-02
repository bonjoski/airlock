package sandbox

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// TestSignalHelperProcess is a cross-OS child process helper used by signal forwarding tests.
func TestSignalHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_SIGNAL_HELPER") != "1" {
		return
	}
	// Real OS subprocess lifetime for signal-forwarding test.
	time.Sleep(10 * time.Millisecond)
	os.Exit(0)
}

func startSignalHelper(t *testing.T) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestSignalHelperProcess$")
	cmd.Env = append(os.Environ(), "GO_WANT_SIGNAL_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start signal helper: %v", err)
	}
	return cmd
}

func waitGoroutinesAtMost(t *testing.T, maxCount int, timeout time.Duration) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= maxCount {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("goroutine leak detected: max=%d actual=%d", maxCount, runtime.NumGoroutine())
		case <-ticker.C:
		}
	}
}

func TestPrepareProcessSignalForwarder_NoGoroutineLeakAndConcurrentStop(t *testing.T) {
	// Guard cases: empty signals, nil proc, and stop without attach must not leak or panic.
	attachEmpty, stopEmpty := prepareProcessSignalForwarder()
	attachEmpty(nil)
	stopEmpty()

	attachUnattached, stopUnattached := prepareProcessSignalForwarder(getTestSignals()...)
	stopUnattached()
	attachUnattached(nil)

	// Warm up runtime signal goroutine once before snapshotting baseline.
	attach0, stop0 := prepareProcessSignalForwarder(getTestSignals()...)
	cmd0 := startSignalHelper(t)
	attach0(cmd0.Process)
	_ = cmd0.Wait()
	stop0()

	runtime.GC()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 10; i++ {
		attach, stop := prepareProcessSignalForwarder(getTestSignals()...)
		cmd := startSignalHelper(t)
		attach(cmd.Process)
		_ = cmd.Wait()

		// Concurrent idempotent stop() calls must be race-free and panic-free.
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				stop()
			}()
		}
		wg.Wait()
	}

	waitGoroutinesAtMost(t, baseline, 2*time.Second)
}

func TestMacOSEngine_ExecuteRepeatedNoGoroutineLeak(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin only")
	}
	workspace := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(workspace, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	var stdout, stderr bytes.Buffer
	engine, err := NewEngine(Options{
		WorkspaceRoot:  workspace,
		Airgap:         true,
		NonInteractive: true,
		Stdout:         &stdout,
		Stderr:         &stderr,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := engine.Execute(context.Background(), []string{"/bin/echo", "warmup"}); err != nil {
		t.Fatalf("warmup Execute: %v", err)
	}
	runtime.GC()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 5; i++ {
		stdout.Reset()
		stderr.Reset()
		code, err := engine.Execute(context.Background(), []string{"/bin/echo", "ok"})
		if err != nil || code != 0 {
			t.Fatalf("iter %d Execute: code=%d err=%v stderr=%s", i, code, err, stderr.String())
		}
	}

	waitGoroutinesAtMost(t, baseline, 2*time.Second)
}

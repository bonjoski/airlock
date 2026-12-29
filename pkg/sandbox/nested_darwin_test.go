//go:build darwin

package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsKernelSandboxed_FailClosedOnTimeoutAndNon71(t *testing.T) {
	dir := t.TempDir()

	// Missing binary -> false (fail closed).
	if isKernelSandboxedWithBin(filepath.Join(dir, "missing-sandbox-exec")) {
		t.Fatal("expected false on missing binary")
	}

	// Non-71 exit code -> false (fail closed).
	exit1 := filepath.Join(dir, "exit1.sh")
	if err := os.WriteFile(exit1, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if isKernelSandboxedWithBin(exit1) {
		t.Fatal("expected false on non-71 exit code")
	}

	// Timeout (exceeds 3s) -> false (fail closed).
	slow := filepath.Join(dir, "slow.sh")
	if err := os.WriteFile(slow, []byte("#!/bin/sh\nsleep 5\nexit 71\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if isKernelSandboxedWithBin(slow) {
		t.Fatal("expected false on timeout")
	}

	// Exit 71 (Seatbelt EPERM) -> true.
	exit71 := filepath.Join(dir, "exit71.sh")
	if err := os.WriteFile(exit71, []byte("#!/bin/sh\nexit 71\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !isKernelSandboxedWithBin(exit71) {
		t.Fatal("expected true on exit 71")
	}
}

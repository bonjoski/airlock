//go:build darwin

package sandbox

import (
	"context"
	"errors"
	"os/exec"
	"time"

	"github.com/bonjoski/kit/proc"
)

// isKernelSandboxed verifies whether the current process is genuinely confined
// inside an active macOS Seatbelt kernel sandbox (AIR-03).
// On XNU, calling sandbox_apply inside an already-sandboxed process fails with EPERM (exit 71),
// whereas a spoofed __AIRLOCK_ACTIVE=1 on an unconfined host allows sandbox-exec to succeed.
// Fails closed (returns false) on command construction error, timeout, missing binary, or non-71 exits.
func isKernelSandboxed() bool {
	return isKernelSandboxedWithBin("/usr/bin/sandbox-exec")
}

func isKernelSandboxedWithBin(bin string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd, err := proc.Command(ctx, bin, []string{"-p", "(version 1)(allow default)", "/usr/bin/true"}, proc.Options{
		EnvAllowlist: []string{},
		WaitDelay:    1 * time.Second,
	})
	if err != nil {
		return false
	}
	runErr := cmd.Run()
	if runErr == nil || ctx.Err() != nil {
		return false
	}
	var exitErr *exec.ExitError
	return errors.As(runErr, &exitErr) && exitErr.ExitCode() == 71
}

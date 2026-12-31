// Package doctor provides comprehensive workstation and runtime environment diagnostics for Airlock.
package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/shim"
)

// Status represents the health status of a diagnostic check.
type Status string

const (
	StatusPass     Status = "PASS"
	StatusConfined Status = "CONFINED"
	StatusSkipped  Status = "SKIPPED"
	StatusWarn     Status = "WARN"
	StatusFail     Status = "FAIL"
)

// PostureStatus values represent the tri-state workstation confinement verdict.
const (
	PostureVerified        = "verified"
	PostureConfinedPartial = "confined_partial"
	PostureDegraded        = "degraded"
)

// CheckResult represents the outcome of an individual diagnostic check.
type CheckResult struct {
	ID             string `json:"id"`
	Category       string `json:"category"`
	Status         Status `json:"status"`
	Title          string `json:"title"`
	Details        string `json:"details,omitempty"`
	WhyDetails     string `json:"why_details,omitempty"`
	Recommendation string `json:"recommendation,omitempty"`
	FixCommand     string `json:"fix_command,omitempty"`
}

// PostureSummary summarizes the active workstation confinement posture (Protected vs. Unprotected $HOME).
type PostureSummary struct {
	KernelBackend          string   `json:"kernel_backend"`
	NestedSandbox          bool     `json:"nested_sandbox"`
	HomeMode               string   `json:"home_mode"`
	StrictHomeActive       bool     `json:"strict_home_active"`
	ProtectedPaths         []string `json:"protected_paths"`
	UnprotectedNotice      string   `json:"unprotected_notice"`
	ActiveShims            []string `json:"active_shims"`
	ShimsInPath            bool     `json:"shims_in_path"`
	DiscoveredConfig       string   `json:"discovered_config,omitempty"`
	DeprecatedDefaultAlias bool     `json:"deprecated_default_alias,omitempty"`
	AuditLogBytes          int64    `json:"audit_log_bytes"`
	ReclaimableScratchDirs int      `json:"reclaimable_scratch_dirs"`
}

// Report aggregates all diagnostic checks performed across the system.
type Report struct {
	Timestamp      time.Time       `json:"timestamp"`
	Platform       string          `json:"platform"`
	WorkspaceRoot  string          `json:"workspace_root"`
	Healthy        bool            `json:"healthy"`
	PostureStatus  string          `json:"posture_status"`
	EphemeralHome  bool            `json:"ephemeral_home"`
	NestedSandbox  bool            `json:"nested_sandbox"`
	Passed         int             `json:"passed"`
	Confined       int             `json:"confined"`
	Skipped        int             `json:"skipped"`
	Warnings       int             `json:"warnings"`
	Failures       int             `json:"failures"`
	PostureSummary *PostureSummary `json:"posture_summary,omitempty"`
	SkippedIDs     []string        `json:"skipped_ids,omitempty"`
	Results        []CheckResult   `json:"results"`
	FixReport      *FixReport      `json:"fix_report,omitempty"`
}

// Options configures the doctor diagnostic engine.
type Options struct {
	WorkspaceRoot  string
	HomeDir        string
	ScratchBase    string
	PathEnv        string
	ShimDir        string
	GOOS           string
	GOARCH         string
	NestedOverride *bool // Optional test override for nested sandbox classification
}

// detectNestedSandbox determines whether doctor is executing inside an already-confined sandbox.
// NOTE: This classification ONLY informs doctor reporting (StatusConfined); it NEVER weakens
// or bypasses airlock run/exec kernel enforcement.
func detectNestedSandbox(ctx context.Context, opts Options) (bool, string) {
	if opts.NestedOverride != nil {
		if *opts.NestedOverride {
			return true, "nested sandbox mode detected"
		}
		return false, ""
	}
	if os.Getenv("AIRLOCK_ACTIVE") == "1" || os.Getenv("__AIRLOCK_ACTIVE") == "1" {
		return true, "AIRLOCK_ACTIVE environment signal detected"
	}
	if opts.GOOS == "darwin" && runtime.GOOS == "darwin" {
		if execPath, err := exec.LookPath("sandbox-exec"); err == nil {
			probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			cmd := exec.CommandContext(probeCtx, execPath, "-p", "(version 1)(allow default)", "/usr/bin/true")
			if err := cmd.Run(); err != nil {
				return true, "active macOS Seatbelt confinement detected (nested sandbox-exec blocked by kernel)"
			}
		}
	}
	if opts.GOOS == "linux" && runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/proc/self/status"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "Seccomp:") {
					val := strings.TrimSpace(strings.TrimPrefix(line, "Seccomp:"))
					if val != "" && val != "0" {
						return true, "active Linux Seccomp confinement detected"
					}
				}
			}
		}
	}
	return false, ""
}

// RunAllChecks executes all system diagnostic checks for the given workspace root.
func RunAllChecks(ctx context.Context, workspaceRoot string) (*Report, error) {
	return RunChecks(ctx, Options{
		WorkspaceRoot: workspaceRoot,
	})
}

// RunChecks executes all diagnostic checks with the provided options.
func RunChecks(ctx context.Context, opts Options) (*Report, error) {
	if opts.WorkspaceRoot == "" {
		if cwd, err := os.Getwd(); err == nil {
			opts.WorkspaceRoot = cwd
		}
	}
	if opts.HomeDir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			opts.HomeDir = home
		}
	}
	if opts.PathEnv == "" {
		opts.PathEnv = os.Getenv("PATH")
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.GOARCH == "" {
		opts.GOARCH = runtime.GOARCH
	}

	nested, _ := detectNestedSandbox(ctx, opts)
	opts.NestedOverride = &nested

	report := &Report{
		Timestamp:     time.Now().UTC(),
		Platform:      fmt.Sprintf("%s/%s", opts.GOOS, opts.GOARCH),
		WorkspaceRoot: opts.WorkspaceRoot,
		NestedSandbox: nested,
		Results:       make([]CheckResult, 0),
	}

	// 1. Platform Sandbox Primitives
	report.Results = append(report.Results, CheckPlatformSandbox(ctx, opts)...)

	// 2. Storage & Permissions
	report.Results = append(report.Results, CheckStoragePermissions(ctx, opts)...)

	// 3. Network & Proxy
	report.Results = append(report.Results, CheckNetworkProxy(ctx, opts)...)

	// 4. Toolchain Shims
	shimResults := CheckToolchainShims(ctx, opts)
	report.Results = append(report.Results, shimResults...)

	// 5. Declarative Configuration
	report.Results = append(report.Results, CheckDeclarativeConfig(ctx, opts)...)

	// 6. Build Protected vs. Unprotected $HOME Posture Summary
	report.PostureSummary = buildPostureSummary(opts, nested, shimResults)

	// Aggregate status counts
	for _, res := range report.Results {
		switch res.Status {
		case StatusPass:
			report.Passed++
		case StatusConfined:
			report.Confined++
		case StatusSkipped:
			report.Skipped++
		case StatusWarn:
			report.Warnings++
		case StatusFail:
			report.Failures++
		}
	}

	report.Healthy = (report.Failures == 0)
	report.EphemeralHome = isEphemeralHome(opts.HomeDir)
	switch {
	case !report.Healthy || report.Warnings > 0:
		report.PostureStatus = PostureDegraded
	case report.NestedSandbox || report.Confined > 0:
		report.PostureStatus = PostureConfinedPartial
	default:
		report.PostureStatus = PostureVerified
	}

	return report, nil
}

// isEphemeralHome reports whether homeDir sits under a temporary or airlock scratch directory
// (e.g. /tmp, /private/tmp, os.TempDir()), indicating a clean-slate or sandboxed HOME.
func isEphemeralHome(homeDir string) bool {
	if strings.TrimSpace(homeDir) == "" {
		return false
	}
	rawClean := filepath.Clean(homeDir)
	resolvedClean := rawClean
	if resolved, err := filepath.EvalSymlinks(rawClean); err == nil {
		resolvedClean = filepath.Clean(resolved)
	}
	matchesBase := func(candidate, base string) bool {
		if base == "" {
			return false
		}
		b := filepath.Clean(base)
		if candidate == b || strings.HasPrefix(candidate, b+string(filepath.Separator)) {
			return true
		}
		if rb, err := filepath.EvalSymlinks(b); err == nil {
			rb = filepath.Clean(rb)
			if candidate == rb || strings.HasPrefix(candidate, rb+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	for _, base := range []string{"/tmp", "/private/tmp", os.TempDir()} {
		if matchesBase(rawClean, base) || matchesBase(resolvedClean, base) {
			return true
		}
	}
	return false
}

func buildPostureSummary(opts Options, nested bool, shimResults []CheckResult) *PostureSummary {
	backend := "Unknown"
	switch opts.GOOS {
	case "darwin":
		backend = "macOS Seatbelt (sandbox-exec)"
	case "linux":
		backend = "Linux Bubblewrap + Landlock LSM + Seccomp-BPF"
	case "windows":
		backend = "Windows Job Objects"
	}

	strictHome := false
	discoveredConfig := ""
	deprecatedDefaultAlias := false
	if opts.WorkspaceRoot != "" {
		if cfgPath, cfg, err := config.DiscoverConfig(opts.WorkspaceRoot); err == nil && cfg != nil {
			discoveredConfig = cfgPath
			if cfg.Filesystem.StrictHome {
				strictHome = true
			}
			if strings.EqualFold(strings.TrimSpace(string(cfg.Mode)), config.ProfileDefault) {
				deprecatedDefaultAlias = true
			}
		}
	}

	var auditLogBytes int64
	if opts.HomeDir != "" {
		auditPath := filepath.Join(opts.HomeDir, ".airlock", "audit.log")
		if info, err := os.Lstat(auditPath); err == nil && info.Mode().IsRegular() {
			auditLogBytes = info.Size()
		}
	}

	reclaimableScratch := 0
	if rep, err := scratch.ScavengeOrphansDetailed(scratch.ScavengeOptions{
		BaseDir: opts.ScratchBase,
		MaxAge:  24 * time.Hour,
		DryRun:  true,
	}); err == nil && rep != nil {
		reclaimableScratch = rep.Removed
	}

	homeMode := "denylist (default; add --strict-home or --profile strict/untrusted-agent for allowlist)"
	unprotectedNotice := "Non-secret $HOME files remain readable unless --strict-home or --profile strict/untrusted-agent is used."
	if strictHome {
		homeMode = "strict-home allowlist (workspace config enables filesystem.strict_home: true)"
		unprotectedNotice = "$HOME is default-deny; only active workspace, scratch, and curated read-only toolchain caches are readable."
	}

	shimsInPath := false
	for _, r := range shimResults {
		if r.ID == "shims-path-configured" && r.Status == StatusPass {
			shimsInPath = true
		}
	}

	shimDir := opts.ShimDir
	if shimDir == "" && opts.HomeDir != "" {
		shimDir = filepath.Join(opts.HomeDir, ".airlock", "bin")
	}
	var activeShims []string
	if shims, err := shim.NewManager().ListWithPath(shimDir, opts.PathEnv); err == nil {
		for _, s := range shims {
			if s.Installed {
				activeShims = append(activeShims, s.Tool)
			}
		}
	}
	if activeShims == nil {
		activeShims = []string{}
	}

	return &PostureSummary{
		KernelBackend:    backend,
		NestedSandbox:    nested,
		HomeMode:         homeMode,
		StrictHomeActive: strictHome,
		ProtectedPaths: []string{
			"~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.locksmith",
			"~/.config/gh", "~/.config/gcloud", "Keychains & browser stores",
			"shell histories/rc", ".env*", ".git/hooks",
		},
		UnprotectedNotice:      unprotectedNotice,
		ActiveShims:            activeShims,
		ShimsInPath:            shimsInPath,
		DiscoveredConfig:       discoveredConfig,
		DeprecatedDefaultAlias: deprecatedDefaultAlias,
		AuditLogBytes:          auditLogBytes,
		ReclaimableScratchDirs: reclaimableScratch,
	}
}

// CheckPlatformSandbox evaluates platform-specific sandbox primitives.

func isExitCode(err error, code int) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == code
}

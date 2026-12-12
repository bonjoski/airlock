// Package doctor provides comprehensive workstation and runtime environment diagnostics for Airlock.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/proxy"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/seatbelt"
	"github.com/bonjoski/airlock/pkg/seccomp"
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
		KernelBackend:          backend,
		NestedSandbox:          nested,
		HomeMode:               homeMode,
		StrictHomeActive:       strictHome,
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
func CheckPlatformSandbox(ctx context.Context, opts Options) []CheckResult {
	var results []CheckResult
	nested, nestedReason := detectNestedSandbox(ctx, opts)

	switch opts.GOOS {
	case "darwin":
		// 1. Check sandbox-exec binary
		execPath, err := exec.LookPath("sandbox-exec")
		if err != nil {
			results = append(results, CheckResult{
				ID:             "sandbox-seatbelt-exec",
				Category:       "Platform Sandbox Primitives",
				Status:         StatusFail,
				Title:          "macOS Seatbelt executable (sandbox-exec)",
				Details:        "Required executable 'sandbox-exec' was not found on PATH",
				Recommendation: "Ensure macOS Seatbelt subsystem is available and /usr/bin is in PATH.",
			})
		} else {
			results = append(results, CheckResult{
				ID:       "sandbox-seatbelt-exec",
				Category: "Platform Sandbox Primitives",
				Status:   StatusPass,
				Title:    "macOS Seatbelt executable (sandbox-exec)",
				Details:  fmt.Sprintf("Found sandbox-exec binary at %s", execPath),
			})
		}

		// 2. Check Seatbelt Profile Compilation via pkg/seatbelt
		gen := seatbelt.NewGenerator()
		probeWS := opts.WorkspaceRoot
		if probeWS == "" {
			probeWS = os.TempDir()
		}
		sbParams := seatbelt.Params{
			UserHome:      opts.HomeDir,
			WorkspaceRoot: probeWS,
			ScratchDir:    "/tmp",
			Airgap:        true,
		}
		profileStr, err := gen.Generate(sbParams)
		if err != nil {
			results = append(results, CheckResult{
				ID:             "sandbox-seatbelt-profile",
				Category:       "Platform Sandbox Primitives",
				Status:         StatusFail,
				Title:          "macOS Seatbelt profile synthesis",
				Details:        fmt.Sprintf("Failed to synthesize Seatbelt SBPL profile: %v", err),
				Recommendation: "Check Seatbelt generator template and workspace path formatting.",
			})
		} else if !strings.Contains(profileStr, "(version 1)") || !strings.Contains(profileStr, "(deny default)") {
			results = append(results, CheckResult{
				ID:             "sandbox-seatbelt-profile",
				Category:       "Platform Sandbox Primitives",
				Status:         StatusFail,
				Title:          "macOS Seatbelt profile synthesis",
				Details:        "Generated profile is missing mandatory SBPL security headers",
				Recommendation: "Verify pkg/seatbelt profile generation template.",
			})
		} else {
			results = append(results, CheckResult{
				ID:       "sandbox-seatbelt-profile",
				Category: "Platform Sandbox Primitives",
				Status:   StatusPass,
				Title:    "macOS Seatbelt profile synthesis",
				Details:  "Hardened Seatbelt SBPL profile compiled successfully",
			})

			// 3. Check macOS Trust Settings & Certificate Verification Viability (F2 / F5)
			if execPath != "" {
				if nested {
					results = append(results, CheckResult{
						ID:         "sandbox-system-trust",
						Category:   "Platform Sandbox Primitives",
						Status:     StatusConfined,
						Title:      "macOS System Trust Settings Access",
						Details:    "Nested sandbox active; inner Seatbelt probe skipped (host confinement is already enforcing)",
						WhyDetails: fmt.Sprintf("Detected nested sandbox (%s). macOS XNU forbids nested sandbox_apply (exit 71); run `airlock doctor` from your unconfined host shell to exercise the com.apple.trustd.agent Mach probe.", nestedReason),
					})
				} else {
					probeArgs, argErr := seatbelt.SandboxExecArgs(probeWS, "/tmp", profileStr, []string{"security", "trust-settings-export", "/dev/null"})
					if argErr != nil {
						probeArgs = []string{"-p", profileStr, "security", "trust-settings-export", "/dev/null"}
					}
					trustCmd := exec.CommandContext(ctx, execPath, probeArgs...)
					if trustErr := trustCmd.Run(); trustErr != nil {
						if isExitCode(trustErr, 71) {
							results = append(results, CheckResult{
								ID:         "sandbox-system-trust",
								Category:   "Platform Sandbox Primitives",
								Status:     StatusConfined,
								Title:      "macOS System Trust Settings Access",
								Details:    "Nested sandbox active; inner Seatbelt probe skipped (host confinement is already enforcing)",
								WhyDetails: fmt.Sprintf("sandbox-exec returned exit status 71 (%v), indicating an outer macOS Seatbelt sandbox is already active. Built-in SBPL permits com.apple.trustd.agent on unconfined hosts.", trustErr),
							})
						} else {
							results = append(results, CheckResult{
								ID:             "sandbox-system-trust",
								Category:       "Platform Sandbox Primitives",
								Status:         StatusWarn,
								Title:          "macOS System Trust Settings Access",
								Details:        "macOS certificate trust probe did not complete inside sandbox (re-run with --why for Mach/SBPL details)",
								WhyDetails:     fmt.Sprintf("Probe error: %v. Built-in probe profile allows com.apple.trustd.agent and com.apple.trustd Mach lookups; Airlock also injects SSL_CERT_FILE=/etc/ssl/cert.pem and GODEBUG=x509usefallbackroots=1 for sandboxed TLS.", trustErr),
								Recommendation: "Run `airlock doctor --why` for details; TLS verification falls back safely to /etc/ssl/cert.pem.",
							})
						}
					} else {
						results = append(results, CheckResult{
							ID:       "sandbox-system-trust",
							Category: "Platform Sandbox Primitives",
							Status:   StatusPass,
							Title:    "macOS System Trust Settings Access",
							Details:  "System trust settings evaluation inside sandbox verified",
						})
					}
				}
			}
		}

	case "linux":
		// 1. Check bubblewrap binary
		bwrapPath, err := exec.LookPath("bwrap")
		if err != nil {
			results = append(results, CheckResult{
				ID:             "sandbox-bwrap",
				Category:       "Platform Sandbox Primitives",
				Status:         StatusFail,
				Title:          "Bubblewrap executable (bwrap)",
				Details:        "Required executable 'bwrap' was not found on PATH",
				Recommendation: "Install bubblewrap (e.g., sudo apt-get install bubblewrap or sudo dnf install bubblewrap).",
			})
		} else {
			results = append(results, CheckResult{
				ID:       "sandbox-bwrap",
				Category: "Platform Sandbox Primitives",
				Status:   StatusPass,
				Title:    "Bubblewrap executable (bwrap)",
				Details:  fmt.Sprintf("Found bubblewrap binary at %s", bwrapPath),
			})
		}

		// 2. Check unprivileged user namespaces (/proc/sys/kernel/unprivileged_userns_clone)
		cloneSetting := "/proc/sys/kernel/unprivileged_userns_clone"
		if data, err := os.ReadFile(cloneSetting); err == nil {
			val := strings.TrimSpace(string(data))
			if val == "0" {
				results = append(results, CheckResult{
					ID:             "sandbox-userns",
					Category:       "Platform Sandbox Primitives",
					Status:         StatusFail,
					Title:          "Linux unprivileged user namespaces",
					Details:        fmt.Sprintf("%s is set to 0 (disabled)", cloneSetting),
					Recommendation: "Enable unprivileged user namespaces via: sudo sysctl -w kernel.unprivileged_userns_clone=1",
				})
			} else {
				results = append(results, CheckResult{
					ID:       "sandbox-userns",
					Category: "Platform Sandbox Primitives",
					Status:   StatusPass,
					Title:    "Linux unprivileged user namespaces",
					Details:  fmt.Sprintf("%s is set to %s (enabled)", cloneSetting, val),
				})
			}
		} else {
			// If sysctl file doesn't exist, try testing bwrap capability if available
			if bwrapPath != "" {
				if nested {
					results = append(results, CheckResult{
						ID:         "sandbox-userns",
						Category:   "Platform Sandbox Primitives",
						Status:     StatusConfined,
						Title:      "Linux unprivileged user namespaces",
						Details:    "Nested sandbox active; inner bwrap user-namespace probe skipped",
						WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); run `airlock doctor` outside the sandbox to probe CLONE_NEWUSER.", nestedReason),
					})
				} else {
					cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
					cmd := exec.CommandContext(cmdCtx, bwrapPath, "--unshare-user", "--", "true")
					if err := cmd.Run(); err != nil {
						cancel()
						results = append(results, CheckResult{
							ID:             "sandbox-userns",
							Category:       "Platform Sandbox Primitives",
							Status:         StatusFail,
							Title:          "Linux unprivileged user namespaces",
							Details:        fmt.Sprintf("User namespace dry-run test failed: %v", err),
							Recommendation: "Ensure host kernel allows unprivileged user namespaces for non-root users.",
						})
					} else {
						cancel()
						results = append(results, CheckResult{
							ID:       "sandbox-userns",
							Category: "Platform Sandbox Primitives",
							Status:   StatusPass,
							Title:    "Linux unprivileged user namespaces",
							Details:  "Unprivileged user namespaces verified operational via bwrap dry-run",
						})
					}
				}
			} else {
				results = append(results, CheckResult{
					ID:       "sandbox-userns",
					Category: "Platform Sandbox Primitives",
					Status:   StatusPass,
					Title:    "Linux unprivileged user namespaces",
					Details:  "User namespace sysctl restriction file not present (standard kernel defaults)",
				})
			}
		}

		// 3. Pure-Go Seccomp BPF compilation
		filt := seccomp.NewFilter()
		_, err = filt.Compile(opts.GOARCH)
		if err != nil {
			results = append(results, CheckResult{
				ID:             "sandbox-seccomp",
				Category:       "Platform Sandbox Primitives",
				Status:         StatusFail,
				Title:          "Seccomp-BPF filter compilation",
				Details:        fmt.Sprintf("Pure-Go Seccomp-BPF compilation failed for architecture %s: %v", opts.GOARCH, err),
				Recommendation: "Check seccomp filter architecture configuration.",
			})
		} else {
			results = append(results, CheckResult{
				ID:       "sandbox-seccomp",
				Category: "Platform Sandbox Primitives",
				Status:   StatusPass,
				Title:    "Seccomp-BPF filter compilation",
				Details:  fmt.Sprintf("Pure-Go Seccomp-BPF filter compiled successfully for %s", opts.GOARCH),
			})
		}

	case "windows":
		results = append(results, CheckResult{
			ID:       "sandbox-windows-jobobject",
			Category: "Platform Sandbox Primitives",
			Status:   StatusPass,
			Title:    "Windows Job Object process confinement",
			Details:  fmt.Sprintf("Windows NT process isolation and Job Object lifecycle limits supported for %s", opts.GOARCH),
		})

	default:
		results = append(results, CheckResult{
			ID:             "sandbox-platform-support",
			Category:       "Platform Sandbox Primitives",
			Status:         StatusFail,
			Title:          "Operating system platform support",
			Details:        fmt.Sprintf("Unsupported operating system %q", opts.GOOS),
			Recommendation: "Airlock requires macOS (Seatbelt), Linux (Bubblewrap + Seccomp), or Windows (Job Objects).",
		})
	}

	return results
}

// CheckStoragePermissions validates state directory and cache accessibility.
func CheckStoragePermissions(ctx context.Context, opts Options) []CheckResult {
	var results []CheckResult
	homeDir := opts.HomeDir

	// 1. ~/.airlock directory write access
	if homeDir == "" {
		results = append(results, CheckResult{
			ID:             "storage-airlock-dir",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Airlock home state directory (~/.airlock)",
			Details:        "Unable to determine user home directory",
			Recommendation: "Ensure HOME environment variable is properly set.",
		})
	} else {
		airlockDir := filepath.Join(homeDir, ".airlock")
		if err := os.MkdirAll(airlockDir, 0755); err != nil {
			results = append(results, CheckResult{
				ID:             "storage-airlock-dir",
				Category:       "Storage & Permissions",
				Status:         StatusFail,
				Title:          "Airlock home state directory (~/.airlock)",
				Details:        fmt.Sprintf("Failed to create or access %s: %v", airlockDir, err),
				Recommendation: fmt.Sprintf("Ensure %s is writable by current user (chmod 755 %s).", airlockDir, airlockDir),
			})
		} else {
			// Test write capability
			testFile := filepath.Join(airlockDir, fmt.Sprintf(".doctor_test_%d", time.Now().UnixNano()))
			if err := os.WriteFile(testFile, []byte("ok"), 0600); err != nil {
				results = append(results, CheckResult{
					ID:             "storage-airlock-dir",
					Category:       "Storage & Permissions",
					Status:         StatusFail,
					Title:          "Airlock home state directory (~/.airlock)",
					Details:        fmt.Sprintf("Failed to write to %s: %v", airlockDir, err),
					Recommendation: fmt.Sprintf("Ensure %s permissions allow writing.", airlockDir),
				})
			} else {
				if rmErr := os.Remove(testFile); rmErr != nil && !os.IsNotExist(rmErr) {
					_ = rmErr
				}
				results = append(results, CheckResult{
					ID:       "storage-airlock-dir",
					Category: "Storage & Permissions",
					Status:   StatusPass,
					Title:    "Airlock home state directory (~/.airlock)",
					Details:  fmt.Sprintf("%s is writable and ready", airlockDir),
				})
			}
		}
	}

	// 2. Package caches (~/.npm, ~/.cache/pip, ~/.cargo/registry)
	checkCacheDir := func(id, title, relPath string) CheckResult {
		if homeDir == "" {
			return CheckResult{
				ID:       id,
				Category: "Storage & Permissions",
				Status:   StatusWarn,
				Title:    title,
				Details:  "User home directory not resolved",
			}
		}
		target := filepath.Join(homeDir, relPath)
		info, err := os.Stat(target)
		if err != nil {
			if os.IsNotExist(err) {
				return CheckResult{
					ID:       id,
					Category: "Storage & Permissions",
					Status:   StatusSkipped,
					Title:    title,
					Details:  fmt.Sprintf("%s not present (optional toolchain cache not installed)", target),
				}
			}
			return CheckResult{
				ID:             id,
				Category:       "Storage & Permissions",
				Status:         StatusWarn,
				Title:          title,
				Details:        fmt.Sprintf("Unable to stat %s: %v", target, err),
				Recommendation: fmt.Sprintf("Check permissions for %s.", target),
			}
		}

		if !info.IsDir() {
			return CheckResult{
				ID:             id,
				Category:       "Storage & Permissions",
				Status:         StatusWarn,
				Title:          title,
				Details:        fmt.Sprintf("%s exists but is not a directory", target),
				Recommendation: fmt.Sprintf("Remove or rename non-directory %s.", target),
			}
		}

		// Test read access
		if _, err := os.ReadDir(target); err != nil {
			return CheckResult{
				ID:             id,
				Category:       "Storage & Permissions",
				Status:         StatusWarn,
				Title:          title,
				Details:        fmt.Sprintf("%s is not readable: %v", target, err),
				Recommendation: fmt.Sprintf("Ensure read access on %s.", target),
			}
		}

		return CheckResult{
			ID:       id,
			Category: "Storage & Permissions",
			Status:   StatusPass,
			Title:    title,
			Details:  fmt.Sprintf("%s is accessible", target),
		}
	}

	results = append(results, checkCacheDir("storage-npm-cache", "Node / npm cache (~/.npm)", ".npm"))
	pnpmRelPath := filepath.Join(".local", "share", "pnpm")
	if opts.GOOS == "darwin" {
		pnpmRelPath = filepath.Join("Library", "pnpm")
	}
	results = append(results, checkCacheDir("storage-pnpm-store", "pnpm store directory", pnpmRelPath))
	results = append(results, checkCacheDir("storage-pip-cache", "Python / pip cache (~/.cache/pip)", filepath.Join(".cache", "pip")))
	results = append(results, checkCacheDir("storage-uv-cache", "Python / uv cache (~/.cache/uv)", filepath.Join(".cache", "uv")))
	results = append(results, checkCacheDir("storage-cargo-cache", "Rust / Cargo cache (~/.cargo/registry)", filepath.Join(".cargo", "registry")))
	results = append(results, checkCacheDir("storage-go-modcache", "Go module cache (~/go/pkg/mod)", filepath.Join("go", "pkg", "mod")))
	results = append(results, checkCacheDir("storage-maven-cache", "Java / Maven repository (~/.m2/repository)", filepath.Join(".m2", "repository")))
	results = append(results, checkCacheDir("storage-gradle-cache", "Java / Gradle cache (~/.gradle)", ".gradle"))
	results = append(results, checkCacheDir("storage-nuget-cache", ".NET / NuGet cache (~/.nuget/packages)", filepath.Join(".nuget", "packages")))
	results = append(results, checkCacheDir("storage-gem-cache", "Ruby / Gem cache (~/.gem)", ".gem"))
	swiftRelPath := filepath.Join(".cache", "org.swift.swiftpm")
	if opts.GOOS == "darwin" {
		swiftRelPath = filepath.Join("Library", "Caches", "org.swift.swiftpm")
		results = append(results, checkCacheDir("storage-cocoapods-cache", "CocoaPods cache (~/Library/Caches/CocoaPods)", filepath.Join("Library", "Caches", "CocoaPods")))
	}
	results = append(results, checkCacheDir("storage-swift-pm-cache", "SwiftPM repository cache", swiftRelPath))
	helmRelPath := filepath.Join(".cache", "helm")
	if opts.GOOS == "darwin" {
		helmRelPath = filepath.Join("Library", "Caches", "helm")
	}
	results = append(results, checkCacheDir("storage-helm-cache", "Kubernetes / Helm cache", helmRelPath))

	// 3. Ephemeral Scratch Space (0700 permissions)
	sc, err := scratch.New(opts.ScratchBase)
	if err != nil {
		results = append(results, CheckResult{
			ID:             "storage-scratch-dirs",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Ephemeral scratch directory creation (0700)",
			Details:        fmt.Sprintf("Failed to allocate ephemeral scratch space: %v", err),
			Recommendation: "Ensure /tmp or specified scratch base is writable and allows directory creation.",
		})
	} else {
		defer func() { _ = sc.Cleanup() }()

		// Verify root permission is 0700
		info, statErr := os.Stat(sc.Root())
		if statErr != nil {
			results = append(results, CheckResult{
				ID:             "storage-scratch-dirs",
				Category:       "Storage & Permissions",
				Status:         StatusFail,
				Title:          "Ephemeral scratch directory creation (0700)",
				Details:        fmt.Sprintf("Failed to stat scratch directory %s: %v", sc.Root(), statErr),
				Recommendation: "Ensure temp filesystem is functioning properly.",
			})
		} else if !scratch.IsPrivatePermissions(info.Mode()) {
			results = append(results, CheckResult{
				ID:             "storage-scratch-dirs",
				Category:       "Storage & Permissions",
				Status:         StatusFail,
				Title:          "Ephemeral scratch directory creation (0700)",
				Details:        fmt.Sprintf("Scratch root directory has insecure permissions %04o (expected 0700)", info.Mode().Perm()),
				Recommendation: "Ensure umask and scratch directory creation enforce strict 0700 permissions.",
			})
		} else {
			results = append(results, CheckResult{
				ID:       "storage-scratch-dirs",
				Category: "Storage & Permissions",
				Status:   StatusPass,
				Title:    "Ephemeral scratch directory creation (0700)",
				Details:  fmt.Sprintf("Successfully provisioned and verified private scratch space (mode 0700) at %s", sc.Root()),
			})
		}
	}

	return results
}

// CheckNetworkProxy evaluates local socket binding and DNS filtering viability.
func CheckNetworkProxy(ctx context.Context, opts Options) []CheckResult {
	var results []CheckResult
	nested, nestedReason := detectNestedSandbox(ctx, opts)

	// 1. Ephemeral Port Binding on 127.0.0.1 (TCP and UDP)
	tcpLn, tcpErr := net.Listen("tcp", "127.0.0.1:0")
	var udpConn *net.UDPConn
	var udpErr error
	if tcpErr == nil {
		defer func() { _ = tcpLn.Close() }()
		uAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
		if err != nil {
			udpErr = err
		} else {
			conn, err := net.ListenUDP("udp", uAddr)
			if err != nil {
				udpErr = err
			} else {
				udpConn = conn
				defer func() { _ = udpConn.Close() }()
			}
		}
	}

	if tcpErr != nil {
		if nested {
			results = append(results, CheckResult{
				ID:         "network-port-binding",
				Category:   "Network & Proxy",
				Status:     StatusConfined,
				Title:      "Loopback socket binding (127.0.0.1)",
				Details:    "Nested sandbox restricts loopback listener binding (outer confinement is active)",
				WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); TCP bind error: %v", nestedReason, tcpErr),
			})
		} else {
			results = append(results, CheckResult{
				ID:             "network-port-binding",
				Category:       "Network & Proxy",
				Status:         StatusFail,
				Title:          "Loopback socket binding (127.0.0.1)",
				Details:        fmt.Sprintf("Failed to bind TCP listener on 127.0.0.1: %v", tcpErr),
				Recommendation: "Ensure local loopback interface (127.0.0.1) is up and host firewall permits local socket binds.",
			})
		}
	} else if udpErr != nil {
		if nested {
			results = append(results, CheckResult{
				ID:         "network-port-binding",
				Category:   "Network & Proxy",
				Status:     StatusConfined,
				Title:      "Loopback socket binding (127.0.0.1)",
				Details:    "Nested sandbox restricts loopback UDP listener binding (outer confinement is active)",
				WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); UDP bind error: %v", nestedReason, udpErr),
			})
		} else {
			results = append(results, CheckResult{
				ID:             "network-port-binding",
				Category:       "Network & Proxy",
				Status:         StatusFail,
				Title:          "Loopback socket binding (127.0.0.1)",
				Details:        fmt.Sprintf("Failed to bind UDP listener on 127.0.0.1: %v", udpErr),
				Recommendation: "Ensure local UDP binding on loopback interface (127.0.0.1) is permitted.",
			})
		}
	} else {
		results = append(results, CheckResult{
			ID:       "network-port-binding",
			Category: "Network & Proxy",
			Status:   StatusPass,
			Title:    "Loopback socket binding (127.0.0.1)",
			Details:  "TCP and UDP ephemeral port binding on 127.0.0.1 verified",
		})
	}

	// 2. In-Process DNS Filtering Proxy
	dnsSrv, dnsErr := proxy.NewDNSServer(map[string]bool{"registry.npmjs.org": true}, &audit.NopLogger{})
	if dnsErr != nil {
		if nested {
			results = append(results, CheckResult{
				ID:         "network-dns-filter",
				Category:   "Network & Proxy",
				Status:     StatusConfined,
				Title:      "In-process DNS filtering proxy",
				Details:    "Nested sandbox restricts local DNS proxy binding (outer confinement is active)",
				WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); DNS proxy bind error: %v", nestedReason, dnsErr),
			})
		} else {
			results = append(results, CheckResult{
				ID:             "network-dns-filter",
				Category:       "Network & Proxy",
				Status:         StatusFail,
				Title:          "In-process DNS filtering proxy",
				Details:        fmt.Sprintf("Failed to instantiate in-process DNS filter: %v", dnsErr),
				Recommendation: "Check UDP socket availability on 127.0.0.1 for DNS proxy interceptor.",
			})
		}
	} else {
		port := dnsSrv.Port()
		_ = dnsSrv.Close()
		results = append(results, CheckResult{
			ID:       "network-dns-filter",
			Category: "Network & Proxy",
			Status:   StatusPass,
			Title:    "In-process DNS filtering proxy",
			Details:  fmt.Sprintf("In-process DNS filtering server started and verified on 127.0.0.1:%d", port),
		})
	}

	return results
}

func isExitCode(err error, code int) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == code
}

// CheckToolchainShims evaluates toolchain shim installation and PATH presence.
func CheckToolchainShims(ctx context.Context, opts Options) []CheckResult {
	var results []CheckResult

	shimDir := opts.ShimDir
	if shimDir == "" && opts.HomeDir != "" {
		shimDir = filepath.Join(opts.HomeDir, ".airlock", "bin")
	}

	// 1. Inspect Active Shim Inventory first so shims-path-configured avoids false
	// warnings on clean workstations and CI runners using direct `airlock run`.
	mgr := shim.NewManager()
	pathVar := opts.PathEnv
	if pathVar == "" {
		pathVar = os.Getenv("PATH")
	}

	if strings.TrimSpace(shimDir) == "" {
		results = append(results, CheckResult{
			ID:             "shims-path-configured",
			Category:       "Toolchain Shims",
			Status:         StatusWarn,
			Title:          "Toolchain shims in $PATH",
			Details:        "Unable to determine shim directory ($HOME is unset)",
			Recommendation: "Set HOME or pass --target to inspect toolchain shims.",
		})
		results = append(results, CheckResult{
			ID:             "shims-inventory",
			Category:       "Toolchain Shims",
			Status:         StatusWarn,
			Title:          "Active shim inventory",
			Details:        "Unable to inspect shims because $HOME is unset",
			Recommendation: "Set HOME and run 'airlock shim install' if you want transparent shims.",
		})
		return results
	}

	shims, err := mgr.ListWithPath(shimDir, pathVar)
	var activeTools []string
	var missingHostTools []string
	if err == nil {
		for _, s := range shims {
			if s.Installed {
				activeTools = append(activeTools, s.Tool)
				if s.TargetHostBinary == "" {
					missingHostTools = append(missingHostTools, s.Tool)
				}
			}
		}
	}

	// 2. Presence of shim directory in $PATH
	pathEntries := filepath.SplitList(pathVar)
	cleanShimDir := filepath.Clean(shimDir)

	foundInPath := false
	altShimDir := ""
	if opts.HomeDir != "" {
		altShimDir = filepath.Clean(filepath.Join(opts.HomeDir, ".airlock", "shims"))
	}

	for _, entry := range pathEntries {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		cleanEntry := filepath.Clean(entry)
		if cleanEntry == cleanShimDir || (altShimDir != "" && cleanEntry == altShimDir) {
			foundInPath = true
			break
		}
	}

	safeQuotedShim := "'" + strings.ReplaceAll(cleanShimDir, "'", `'\''`) + "'"
	if foundInPath {
		results = append(results, CheckResult{
			ID:       "shims-path-configured",
			Category: "Toolchain Shims",
			Status:   StatusPass,
			Title:    "Toolchain shims in $PATH",
			Details:  fmt.Sprintf("Shim directory (%s) is active in $PATH", shimDir),
		})
	} else if err == nil && len(activeTools) == 0 {
		results = append(results, CheckResult{
			ID:       "shims-path-configured",
			Category: "Toolchain Shims",
			Status:   StatusSkipped,
			Title:    "Toolchain shims in $PATH",
			Details:  "No toolchain shims installed; $PATH wiring is optional when using direct 'airlock run'",
		})
	} else if err != nil {
		results = append(results, CheckResult{
			ID:             "shims-path-configured",
			Category:       "Toolchain Shims",
			Status:         StatusWarn,
			Title:          "Toolchain shims in $PATH",
			Details:        fmt.Sprintf("Unable to verify shim inventory in %s (%v); directory is not in $PATH", shimDir, err),
			Recommendation: fmt.Sprintf("Inspect permissions on %s or run 'airlock shim status'.", shimDir),
		})
	} else {
		results = append(results, CheckResult{
			ID:             "shims-path-configured",
			Category:       "Toolchain Shims",
			Status:         StatusWarn,
			Title:          "Toolchain shims in $PATH",
			Details:        fmt.Sprintf("Shim directory (%s) is not in $PATH (%d active shim(s) shadowed)", shimDir, len(activeTools)),
			Recommendation: fmt.Sprintf("Add 'export PATH=%s:$PATH' to your shell profile (~/.zshrc or ~/.bashrc) for transparent CLI interception.", safeQuotedShim),
			FixCommand:     fmt.Sprintf("export PATH=%s:\"$PATH\"", safeQuotedShim),
		})
	}

	// 3. Emit Active Shim Inventory result
	if err != nil {
		results = append(results, CheckResult{
			ID:             "shims-inventory",
			Category:       "Toolchain Shims",
			Status:         StatusWarn,
			Title:          "Active shim inventory",
			Details:        fmt.Sprintf("Unable to inspect shims in %s: %v", shimDir, err),
			Recommendation: fmt.Sprintf("Run 'airlock shim install --target %s' to install transparent shims.", safeQuotedShim),
			FixCommand:     fmt.Sprintf("airlock shim install --target %s", safeQuotedShim),
		})
	} else {
		if len(activeTools) > 0 {
			if len(missingHostTools) > 0 {
				results = append(results, CheckResult{
					ID:             "shims-inventory",
					Category:       "Toolchain Shims",
					Status:         StatusWarn,
					Title:          "Active shim inventory",
					Details:        fmt.Sprintf("%d shims active (%s), but %d host binaries are missing: %s", len(activeTools), strings.Join(activeTools, ", "), len(missingHostTools), strings.Join(missingHostTools, ", ")),
					Recommendation: "Install the missing host tools or run 'airlock shim uninstall' if not needed.",
					FixCommand:     "airlock shim uninstall",
				})
			} else {
				results = append(results, CheckResult{
					ID:       "shims-inventory",
					Category: "Toolchain Shims",
					Status:   StatusPass,
					Title:    "Active shim inventory",
					Details:  fmt.Sprintf("%d transparent shims active: %s", len(activeTools), strings.Join(activeTools, ", ")),
				})
			}
		} else {
			results = append(results, CheckResult{
				ID:             "shims-inventory",
				Category:       "Toolchain Shims",
				Status:         StatusPass,
				Title:          "Active shim inventory",
				Details:        fmt.Sprintf("0 shims currently installed in %s", shimDir),
				Recommendation: "Run 'airlock shim install' if you wish to enable transparent interception for npm/pip/cargo.",
				FixCommand:     "airlock shim install",
			})
		}
	}

	// 3. Detect airlock binary inside shim directory (Workstation shadowing bug)
	airlockInShimDir := filepath.Join(shimDir, "airlock")
	if runtime.GOOS == "windows" {
		airlockInShimDir += ".exe"
	}
	if info, err := os.Stat(airlockInShimDir); err == nil && !info.IsDir() {
		results = append(results, CheckResult{
			ID:             "shims-shadowing-airlock",
			Category:       "Toolchain Shims",
			Status:         StatusWarn,
			Title:          "Airlock executable inside shim directory",
			Details:        fmt.Sprintf("Found '%s' inside the shim directory. When the shim directory is prepended to $PATH, this copy permanently shadows Homebrew or package manager upgrades.", airlockInShimDir),
			Recommendation: fmt.Sprintf("Remove '%s' so that Homebrew/package manager managed airlock is invoked.", airlockInShimDir),
		})
	}

	// 4. Detect multiple airlock binaries in $PATH causing upgrade shadowing
	pathVar = opts.PathEnv
	if pathVar == "" {
		pathVar = os.Getenv("PATH")
	}
	pathEntriesSplit := filepath.SplitList(pathVar)
	var foundBinaries []string
	seen := make(map[string]bool)
	for _, entry := range pathEntriesSplit {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		candidate := filepath.Join(entry, "airlock")
		if runtime.GOOS == "windows" {
			candidate += ".exe"
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			cleanPath := filepath.Clean(candidate)
			if !seen[cleanPath] {
				seen[cleanPath] = true
				foundBinaries = append(foundBinaries, cleanPath)
			}
		}
	}
	if len(foundBinaries) > 1 {
		active := foundBinaries[0]
		shadowed := strings.Join(foundBinaries[1:], ", ")
		results = append(results, CheckResult{
			ID:             "shims-path-shadowing",
			Category:       "Toolchain Shims",
			Status:         StatusWarn,
			Title:          "Airlock binary shadowing in $PATH",
			Details:        fmt.Sprintf("Multiple airlock binaries detected in $PATH. Active binary: %s (shadows: %s)", active, shadowed),
			Recommendation: fmt.Sprintf("Remove stale airlock binaries (%s) so package manager upgrades take effect.", shadowed),
		})
	}

	return results
}

// CheckDeclarativeConfig inspects airlock.yaml configuration and schema validity.
func CheckDeclarativeConfig(ctx context.Context, opts Options) []CheckResult {
	var results []CheckResult
	wsRoot := opts.WorkspaceRoot

	var discoveredPath string
	if wsRoot != "" {
		for _, name := range config.ConfigFileNames {
			p := filepath.Join(wsRoot, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				discoveredPath = p
				break
			}
		}
	}

	if discoveredPath == "" && opts.HomeDir != "" {
		p := filepath.Join(opts.HomeDir, ".airlock", "config.yaml")
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			discoveredPath = p
		}
	}

	if discoveredPath == "" {
		results = append(results, CheckResult{
			ID:             "config-airlock-yaml",
			Category:       "Declarative Configuration",
			Status:         StatusWarn,
			Title:          "Workspace declarative policy (airlock.yaml)",
			Details:        "No airlock.yaml or .airlockrc found in workspace root (using baseline hardened defaults)",
			Recommendation: "Run 'airlock init' to generate a project-tailored airlock.yaml declarative policy.",
		})
		return results
	}

	// Load and validate policy with issues
	cfg, issues, loadErr := config.LoadFromFileWithIssues(discoveredPath)
	if loadErr != nil {
		results = append(results, CheckResult{
			ID:             "config-airlock-yaml",
			Category:       "Declarative Configuration",
			Status:         StatusFail,
			Title:          fmt.Sprintf("Workspace policy (%s)", filepath.Base(discoveredPath)),
			Details:        fmt.Sprintf("Failed to parse configuration %s: %v", filepath.Base(discoveredPath), loadErr),
			Recommendation: "Fix YAML/JSON syntax or schema errors in your airlock configuration file.",
		})
		return results
	}

	if len(issues) > 0 {
		var msgs []string
		for _, issue := range issues {
			msgs = append(msgs, fmt.Sprintf("  [%s] %s: %s", issue.Severity, issue.Field, issue.Message))
		}
		results = append(results, CheckResult{
			ID:             "config-airlock-yaml",
			Category:       "Declarative Configuration",
			Status:         StatusWarn,
			Title:          fmt.Sprintf("Workspace policy (%s)", filepath.Base(discoveredPath)),
			Details:        fmt.Sprintf("%s loaded with %d security guardrail notices:\n%s", filepath.Base(discoveredPath), len(issues), strings.Join(msgs, "\n")),
			Recommendation: "Review and remove restricted path or environment overrides to satisfy security invariants.",
		})
	} else {
		results = append(results, CheckResult{
			ID:       "config-airlock-yaml",
			Category: "Declarative Configuration",
			Status:   StatusPass,
			Title:    fmt.Sprintf("Workspace policy (%s)", filepath.Base(discoveredPath)),
			Details: fmt.Sprintf("%s is valid (mode: %s, allow_domains: %d, allow_read: %d, allow_write: %d)",
				filepath.Base(discoveredPath), cfg.Mode, len(cfg.Network.AllowDomains), len(cfg.Filesystem.AllowRead), len(cfg.Filesystem.AllowWrite)),
		})
	}

	return results
}

// JSONOptions controls report JSON compactness and filtering.
type JSONOptions struct {
	Compact    bool // Collapse SKIPPED checks into skipped_ids and omit verbose why_details unless IncludeWhy is true
	IncludeWhy bool // Include why_details on each check
	OnlyIssues bool // Retain only WARN and FAIL checks in results
}

// ToJSON serializes the diagnostic report into formatted JSON.
func (r *Report) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// ToJSONWithOptions serializes the diagnostic report according to JSONOptions.
func (r *Report) ToJSONWithOptions(opts JSONOptions) ([]byte, error) {
	if !opts.Compact && opts.IncludeWhy && !opts.OnlyIssues {
		return r.ToJSON()
	}
	cp := *r
	cp.Results = make([]CheckResult, 0, len(r.Results))
	var skippedIDs []string
	for _, res := range r.Results {
		if opts.OnlyIssues && res.Status != StatusWarn && res.Status != StatusFail {
			if res.Status == StatusSkipped {
				skippedIDs = append(skippedIDs, res.ID)
			}
			continue
		}
		if opts.Compact && res.Status == StatusSkipped {
			skippedIDs = append(skippedIDs, res.ID)
			continue
		}
		item := res
		if !opts.IncludeWhy {
			item.WhyDetails = ""
		}
		if opts.Compact && item.Status == StatusPass {
			item.Recommendation = ""
		}
		cp.Results = append(cp.Results, item)
	}
	if len(skippedIDs) > 0 {
		cp.SkippedIDs = skippedIDs
	}
	if opts.Compact {
		return json.Marshal(&cp)
	}
	return json.MarshalIndent(&cp, "", "  ")
}

// FormatTerminal generates an ANSI styled text summary suitable for CLI terminal output.
func (r *Report) FormatTerminal(useColor bool) string {
	return r.FormatTerminalWithOptions(useColor, false)
}

// FormatTerminalWithOptions renders the diagnostic report with optional progressive disclosure (--why).
func (r *Report) FormatTerminalWithOptions(useColor bool, showWhy bool) string {
	var sb strings.Builder

	passSymbol := "✓ PASS"
	confinedSymbol := "◈ CONFINED"
	skippedSymbol := "○ SKIPPED"
	warnSymbol := "⚠ WARN"
	failSymbol := "✗ FAIL"

	if useColor {
		passSymbol = "\033[32m✓ PASS\033[0m"
		confinedSymbol = "\033[36m◈ CONFINED\033[0m"
		skippedSymbol = "\033[90m○ SKIPPED\033[0m"
		warnSymbol = "\033[33m⚠ WARN\033[0m"
		failSymbol = "\033[31m✗ FAIL\033[0m"
	}

	sb.WriteString("Airlock Doctor — System Diagnostics & Health Report\n")
	sb.WriteString("==================================================\n")
	sb.WriteString(fmt.Sprintf("Platform:       %s\n", r.Platform))
	sb.WriteString(fmt.Sprintf("Workspace Root: %s\n", r.WorkspaceRoot))
	if r.NestedSandbox {
		sb.WriteString("Environment:    Nested sandbox detected (CONFINED checks are informational)\n")
	}
	sb.WriteString(fmt.Sprintf("Timestamp:      %s\n\n", r.Timestamp.Format(time.RFC3339)))

	// Group by category
	categories := []string{
		"Platform Sandbox Primitives",
		"Storage & Permissions",
		"Network & Proxy",
		"Toolchain Shims",
		"Declarative Configuration",
	}

	for _, cat := range categories {
		var catResults []CheckResult
		for _, res := range r.Results {
			if res.Category == cat {
				catResults = append(catResults, res)
			}
		}

		if len(catResults) == 0 {
			continue
		}

		sb.WriteString(fmt.Sprintf("[%s]\n", cat))
		for _, res := range catResults {
			var symbol string
			switch res.Status {
			case StatusPass:
				symbol = passSymbol
			case StatusConfined:
				symbol = confinedSymbol
			case StatusSkipped:
				symbol = skippedSymbol
			case StatusWarn:
				symbol = warnSymbol
			case StatusFail:
				symbol = failSymbol
			}

			sb.WriteString(fmt.Sprintf("  %s %s: %s\n", symbol, res.ID, res.Title))
			if res.Details != "" {
				lines := strings.Split(res.Details, "\n")
				for _, line := range lines {
					sb.WriteString(fmt.Sprintf("         %s\n", line))
				}
			}
			if showWhy && res.WhyDetails != "" {
				sb.WriteString(fmt.Sprintf("         Why: %s\n", res.WhyDetails))
			}
			if res.Recommendation != "" && res.Status != StatusPass && res.Status != StatusConfined && res.Status != StatusSkipped {
				sb.WriteString(fmt.Sprintf("         -> Recommendation: %s\n", res.Recommendation))
			}
		}
		sb.WriteString("\n")
	}

	if r.PostureSummary != nil {
		ps := r.PostureSummary
		sb.WriteString("[Posture Summary]\n")
		sb.WriteString(fmt.Sprintf("  Kernel Backend:  %s\n", ps.KernelBackend))
		sb.WriteString(fmt.Sprintf("  $HOME Posture:   %s\n", ps.HomeMode))
		sb.WriteString(fmt.Sprintf("  Protected:       %s\n", strings.Join(ps.ProtectedPaths, ", ")))
		sb.WriteString(fmt.Sprintf("  Unprotected:     %s\n", ps.UnprotectedNotice))
		shimDesc := "none installed"
		if len(ps.ActiveShims) > 0 {
			pathNote := "not in $PATH"
			if ps.ShimsInPath {
				pathNote = "active in $PATH"
			}
			shimDesc = fmt.Sprintf("%d installed (%s) — %s", len(ps.ActiveShims), strings.Join(ps.ActiveShims, ", "), pathNote)
		}
		sb.WriteString(fmt.Sprintf("  Toolchain Shims: %s\n\n", shimDesc))
	}

	healthStatus := "HEALTHY"
	if !r.Healthy {
		healthStatus = "UNHEALTHY"
	}

	if useColor {
		if r.Healthy {
			healthStatus = "\033[32mHEALTHY\033[0m"
		} else {
			healthStatus = "\033[31mUNHEALTHY\033[0m"
		}
	}

	sb.WriteString("--------------------------------------------------\n")
	sb.WriteString(fmt.Sprintf("Summary: %d passed, %d confined, %d skipped, %d warnings, %d failures (System %s)\n",
		r.Passed, r.Confined, r.Skipped, r.Warnings, r.Failures, healthStatus))

	return sb.String()
}

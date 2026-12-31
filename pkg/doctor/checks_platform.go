package doctor

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/proxy"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/seatbelt"
	"github.com/bonjoski/airlock/pkg/seccomp"
)

// CheckPlatformSandbox evaluates platform-specific sandbox primitives.
func CheckPlatformSandbox(ctx context.Context, opts Options) []CheckResult {
	nested, nestedReason := detectNestedSandbox(ctx, opts)

	switch opts.GOOS {
	case "darwin":
		return checkDarwinSandbox(ctx, opts, nested, nestedReason)
	case "linux":
		return checkLinuxSandbox(ctx, opts, nested, nestedReason)
	case "windows":
		return []CheckResult{{
			ID:       "sandbox-windows-jobobject",
			Category: "Platform Sandbox Primitives",
			Status:   StatusPass,
			Title:    "Windows Job Object process confinement",
			Details:  fmt.Sprintf("Windows NT process isolation and Job Object lifecycle limits supported for %s", opts.GOARCH),
		}}
	default:
		return []CheckResult{{
			ID:             "sandbox-platform-support",
			Category:       "Platform Sandbox Primitives",
			Status:         StatusFail,
			Title:          "Operating system platform support",
			Details:        fmt.Sprintf("Unsupported operating system %q", opts.GOOS),
			Recommendation: "Airlock requires macOS (Seatbelt), Linux (Bubblewrap + Seccomp), or Windows (Job Objects).",
		}}
	}
}

func checkDarwinSandbox(ctx context.Context, opts Options, nested bool, nestedReason string) []CheckResult {
	var results []CheckResult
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

	probeWS := opts.WorkspaceRoot
	if probeWS == "" {
		probeWS = os.TempDir()
	}
	profileStr, err := seatbelt.NewGenerator().Generate(seatbelt.Params{
		UserHome:      opts.HomeDir,
		WorkspaceRoot: probeWS,
		ScratchDir:    "/tmp",
		Airgap:        true,
	})
	if err != nil {
		results = append(results, CheckResult{
			ID:             "sandbox-seatbelt-profile",
			Category:       "Platform Sandbox Primitives",
			Status:         StatusFail,
			Title:          "macOS Seatbelt profile synthesis",
			Details:        fmt.Sprintf("Failed to synthesize Seatbelt SBPL profile: %v", err),
			Recommendation: "Check Seatbelt generator template and workspace path formatting.",
		})
		return results
	}
	if !strings.Contains(profileStr, "(version 1)") || !strings.Contains(profileStr, "(deny default)") {
		results = append(results, CheckResult{
			ID:             "sandbox-seatbelt-profile",
			Category:       "Platform Sandbox Primitives",
			Status:         StatusFail,
			Title:          "macOS Seatbelt profile synthesis",
			Details:        "Generated profile is missing mandatory SBPL security headers",
			Recommendation: "Verify pkg/seatbelt profile generation template.",
		})
		return results
	}
	results = append(results, CheckResult{
		ID:       "sandbox-seatbelt-profile",
		Category: "Platform Sandbox Primitives",
		Status:   StatusPass,
		Title:    "macOS Seatbelt profile synthesis",
		Details:  "Hardened Seatbelt SBPL profile compiled successfully",
	})

	if execPath != "" {
		results = append(results, checkDarwinTrustProbe(ctx, execPath, probeWS, profileStr, nested, nestedReason))
	}
	return results
}

func checkDarwinTrustProbe(ctx context.Context, execPath, probeWS, profileStr string, nested bool, nestedReason string) CheckResult {
	if nested {
		return CheckResult{
			ID:         "sandbox-system-trust",
			Category:   "Platform Sandbox Primitives",
			Status:     StatusConfined,
			Title:      "macOS System Trust Settings Access",
			Details:    "Nested sandbox active; inner Seatbelt probe skipped (host confinement is already enforcing)",
			WhyDetails: fmt.Sprintf("Detected nested sandbox (%s). macOS XNU forbids nested sandbox_apply (exit 71); run `airlock doctor` from your unconfined host shell to exercise the com.apple.trustd.agent Mach probe.", nestedReason),
		}
	}
	probeArgs, argErr := seatbelt.SandboxExecArgs(probeWS, "/tmp", profileStr, []string{"security", "trust-settings-export", "/dev/null"})
	if argErr != nil {
		probeArgs = []string{"-p", profileStr, "security", "trust-settings-export", "/dev/null"}
	}
	trustCmd := exec.CommandContext(ctx, execPath, probeArgs...) //nolint:gosec // sandbox-exec probe command with fixed arguments
	if trustErr := trustCmd.Run(); trustErr != nil {
		if isExitCode(trustErr, 71) {
			return CheckResult{
				ID:         "sandbox-system-trust",
				Category:   "Platform Sandbox Primitives",
				Status:     StatusConfined,
				Title:      "macOS System Trust Settings Access",
				Details:    "Nested sandbox active; inner Seatbelt probe skipped (host confinement is already enforcing)",
				WhyDetails: fmt.Sprintf("sandbox-exec returned exit status 71 (%v), indicating an outer macOS Seatbelt sandbox is already active. Built-in SBPL permits com.apple.trustd.agent on unconfined hosts.", trustErr),
			}
		}
		return CheckResult{
			ID:             "sandbox-system-trust",
			Category:       "Platform Sandbox Primitives",
			Status:         StatusWarn,
			Title:          "macOS System Trust Settings Access",
			Details:        "macOS certificate trust probe did not complete inside sandbox (re-run with --why for Mach/SBPL details)",
			WhyDetails:     fmt.Sprintf("Probe error: %v. Built-in probe profile allows com.apple.trustd.agent and com.apple.trustd Mach lookups; Airlock also injects SSL_CERT_FILE=/etc/ssl/cert.pem and GODEBUG=x509usefallbackroots=1 for sandboxed TLS.", trustErr),
			Recommendation: "Run `airlock doctor --why` for details; TLS verification falls back safely to /etc/ssl/cert.pem.",
		}
	}
	return CheckResult{
		ID:       "sandbox-system-trust",
		Category: "Platform Sandbox Primitives",
		Status:   StatusPass,
		Title:    "macOS System Trust Settings Access",
		Details:  "System trust settings evaluation inside sandbox verified",
	}
}

func checkLinuxSandbox(ctx context.Context, opts Options, nested bool, nestedReason string) []CheckResult {
	var results []CheckResult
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

	results = append(results, checkLinuxUserNS(ctx, bwrapPath, nested, nestedReason))

	filt := seccomp.NewFilter()
	if _, err := filt.Compile(opts.GOARCH); err != nil {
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
	return results
}

func checkLinuxUserNS(ctx context.Context, bwrapPath string, nested bool, nestedReason string) CheckResult {
	cloneSetting := "/proc/sys/kernel/unprivileged_userns_clone"
	if data, err := os.ReadFile(cloneSetting); err == nil {
		val := strings.TrimSpace(string(data))
		if val == "0" {
			return CheckResult{
				ID:             "sandbox-userns",
				Category:       "Platform Sandbox Primitives",
				Status:         StatusFail,
				Title:          "Linux unprivileged user namespaces",
				Details:        fmt.Sprintf("%s is set to 0 (disabled)", cloneSetting),
				Recommendation: "Enable unprivileged user namespaces via: sudo sysctl -w kernel.unprivileged_userns_clone=1",
			}
		}
		return CheckResult{
			ID:       "sandbox-userns",
			Category: "Platform Sandbox Primitives",
			Status:   StatusPass,
			Title:    "Linux unprivileged user namespaces",
			Details:  fmt.Sprintf("%s is set to %s (enabled)", cloneSetting, val),
		}
	}
	if bwrapPath == "" {
		return CheckResult{
			ID:       "sandbox-userns",
			Category: "Platform Sandbox Primitives",
			Status:   StatusPass,
			Title:    "Linux unprivileged user namespaces",
			Details:  "User namespace sysctl restriction file not present (standard kernel defaults)",
		}
	}
	if nested {
		return CheckResult{
			ID:         "sandbox-userns",
			Category:   "Platform Sandbox Primitives",
			Status:     StatusConfined,
			Title:      "Linux unprivileged user namespaces",
			Details:    "Nested sandbox active; inner bwrap user-namespace probe skipped",
			WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); run `airlock doctor` outside the sandbox to probe CLONE_NEWUSER.", nestedReason),
		}
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := exec.CommandContext(cmdCtx, bwrapPath, "--unshare-user", "--", "true").Run(); err != nil {
		return CheckResult{
			ID:             "sandbox-userns",
			Category:       "Platform Sandbox Primitives",
			Status:         StatusFail,
			Title:          "Linux unprivileged user namespaces",
			Details:        fmt.Sprintf("User namespace dry-run test failed: %v", err),
			Recommendation: "Ensure host kernel allows unprivileged user namespaces for non-root users.",
		}
	}
	return CheckResult{
		ID:       "sandbox-userns",
		Category: "Platform Sandbox Primitives",
		Status:   StatusPass,
		Title:    "Linux unprivileged user namespaces",
		Details:  "Unprivileged user namespaces verified operational via bwrap dry-run",
	}
}

// CheckStoragePermissions validates state directory and cache accessibility.
func CheckStoragePermissions(_ context.Context, opts Options) []CheckResult {
	var results []CheckResult
	results = append(results, checkAirlockStateDir(opts.HomeDir))
	results = append(results, checkToolchainCacheDirs(opts.HomeDir, opts.GOOS)...)
	results = append(results, checkScratchDirCreation(opts.ScratchBase))
	return results
}

func checkAirlockStateDir(homeDir string) CheckResult {
	if homeDir == "" {
		return CheckResult{
			ID:             "storage-airlock-dir",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Airlock home state directory (~/.airlock)",
			Details:        "Unable to determine user home directory",
			Recommendation: "Ensure HOME environment variable is properly set.",
		}
	}
	airlockDir := filepath.Join(homeDir, ".airlock")
	if err := os.MkdirAll(airlockDir, 0755); err != nil { //nolint:gosec // ~/.airlock state directory uses 0755
		return CheckResult{
			ID:             "storage-airlock-dir",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Airlock home state directory (~/.airlock)",
			Details:        fmt.Sprintf("Failed to create or access %s: %v", airlockDir, err),
			Recommendation: fmt.Sprintf("Ensure %s is writable by current user (chmod 755 %s).", airlockDir, airlockDir),
		}
	}
	testFile := filepath.Join(airlockDir, fmt.Sprintf(".doctor_test_%d", time.Now().UnixNano()))
	if err := os.WriteFile(testFile, []byte("ok"), 0600); err != nil {
		return CheckResult{
			ID:             "storage-airlock-dir",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Airlock home state directory (~/.airlock)",
			Details:        fmt.Sprintf("Failed to write to %s: %v", airlockDir, err),
			Recommendation: fmt.Sprintf("Ensure %s permissions allow writing.", airlockDir),
		}
	}
	if rmErr := os.Remove(testFile); rmErr != nil && !os.IsNotExist(rmErr) {
		return CheckResult{
			ID:             "storage-airlock-dir",
			Category:       "Storage & Permissions",
			Status:         StatusWarn,
			Title:          "Airlock home state directory (~/.airlock)",
			Details:        fmt.Sprintf("%s is writable, but probe cleanup failed: %v", airlockDir, rmErr),
			Recommendation: fmt.Sprintf("Remove stale doctor probe file %s.", testFile),
		}
	}
	return CheckResult{
		ID:       "storage-airlock-dir",
		Category: "Storage & Permissions",
		Status:   StatusPass,
		Title:    "Airlock home state directory (~/.airlock)",
		Details:  fmt.Sprintf("%s is writable and ready", airlockDir),
	}
}

func checkToolchainCacheDirs(homeDir, goos string) []CheckResult {
	checkCacheDir := func(id, title, relPath string) CheckResult {
		if homeDir == "" {
			return CheckResult{ID: id, Category: "Storage & Permissions", Status: StatusWarn, Title: title, Details: "User home directory not resolved"}
		}
		target := filepath.Join(homeDir, relPath)
		info, err := os.Stat(target)
		if err != nil {
			if os.IsNotExist(err) {
				return CheckResult{ID: id, Category: "Storage & Permissions", Status: StatusSkipped, Title: title, Details: fmt.Sprintf("%s not present (optional toolchain cache not installed)", target)}
			}
			return CheckResult{ID: id, Category: "Storage & Permissions", Status: StatusWarn, Title: title, Details: fmt.Sprintf("Unable to stat %s: %v", target, err), Recommendation: fmt.Sprintf("Check permissions for %s.", target)}
		}
		if !info.IsDir() {
			return CheckResult{ID: id, Category: "Storage & Permissions", Status: StatusWarn, Title: title, Details: fmt.Sprintf("%s exists but is not a directory", target), Recommendation: fmt.Sprintf("Remove or rename non-directory %s.", target)}
		}
		if _, err := os.ReadDir(target); err != nil {
			return CheckResult{ID: id, Category: "Storage & Permissions", Status: StatusWarn, Title: title, Details: fmt.Sprintf("%s is not readable: %v", target, err), Recommendation: fmt.Sprintf("Ensure read access on %s.", target)}
		}
		return CheckResult{ID: id, Category: "Storage & Permissions", Status: StatusPass, Title: title, Details: fmt.Sprintf("%s is accessible", target)}
	}

	pnpmRelPath := filepath.Join(".local", "share", "pnpm")
	swiftRelPath := filepath.Join(".cache", "org.swift.swiftpm")
	helmRelPath := filepath.Join(".cache", "helm")
	if goos == "darwin" {
		pnpmRelPath = filepath.Join("Library", "pnpm")
		swiftRelPath = filepath.Join("Library", "Caches", "org.swift.swiftpm")
		helmRelPath = filepath.Join("Library", "Caches", "helm")
	}

	results := []CheckResult{
		checkCacheDir("storage-npm-cache", "Node / npm cache (~/.npm)", ".npm"),
		checkCacheDir("storage-pnpm-store", "pnpm store directory", pnpmRelPath),
		checkCacheDir("storage-pip-cache", "Python / pip cache (~/.cache/pip)", filepath.Join(".cache", "pip")),
		checkCacheDir("storage-uv-cache", "Python / uv cache (~/.cache/uv)", filepath.Join(".cache", "uv")),
		checkCacheDir("storage-cargo-cache", "Rust / Cargo cache (~/.cargo/registry)", filepath.Join(".cargo", "registry")),
		checkCacheDir("storage-go-modcache", "Go module cache (~/go/pkg/mod)", filepath.Join("go", "pkg", "mod")),
		checkCacheDir("storage-maven-cache", "Java / Maven repository (~/.m2/repository)", filepath.Join(".m2", "repository")),
		checkCacheDir("storage-gradle-cache", "Java / Gradle cache (~/.gradle)", ".gradle"),
		checkCacheDir("storage-nuget-cache", ".NET / NuGet cache (~/.nuget/packages)", filepath.Join(".nuget", "packages")),
		checkCacheDir("storage-gem-cache", "Ruby / Gem cache (~/.gem)", ".gem"),
	}
	if goos == "darwin" {
		results = append(results, checkCacheDir("storage-cocoapods-cache", "CocoaPods cache (~/Library/Caches/CocoaPods)", filepath.Join("Library", "Caches", "CocoaPods")))
	}
	results = append(results,
		checkCacheDir("storage-swift-pm-cache", "SwiftPM repository cache", swiftRelPath),
		checkCacheDir("storage-helm-cache", "Kubernetes / Helm cache", helmRelPath),
	)
	return results
}

func checkScratchDirCreation(scratchBase string) CheckResult {
	sc, err := scratch.New(scratchBase)
	if err != nil {
		return CheckResult{
			ID:             "storage-scratch-dirs",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Ephemeral scratch directory creation (0700)",
			Details:        fmt.Sprintf("Failed to allocate ephemeral scratch space: %v", err),
			Recommendation: "Ensure /tmp or specified scratch base is writable and allows directory creation.",
		}
	}
	defer func() { _ = sc.Cleanup() }()

	info, statErr := os.Stat(sc.Root())
	if statErr != nil {
		return CheckResult{
			ID:             "storage-scratch-dirs",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Ephemeral scratch directory creation (0700)",
			Details:        fmt.Sprintf("Failed to stat scratch directory %s: %v", sc.Root(), statErr),
			Recommendation: "Ensure temp filesystem is functioning properly.",
		}
	}
	if !scratch.IsPrivatePermissions(info.Mode()) {
		return CheckResult{
			ID:             "storage-scratch-dirs",
			Category:       "Storage & Permissions",
			Status:         StatusFail,
			Title:          "Ephemeral scratch directory creation (0700)",
			Details:        fmt.Sprintf("Scratch root directory has insecure permissions %04o (expected 0700)", info.Mode().Perm()),
			Recommendation: "Ensure umask and scratch directory creation enforce strict 0700 permissions.",
		}
	}
	return CheckResult{
		ID:       "storage-scratch-dirs",
		Category: "Storage & Permissions",
		Status:   StatusPass,
		Title:    "Ephemeral scratch directory creation (0700)",
		Details:  fmt.Sprintf("Successfully provisioned and verified private scratch space (mode 0700) at %s", sc.Root()),
	}
}

// CheckNetworkProxy evaluates local socket binding and DNS filtering viability.
func CheckNetworkProxy(ctx context.Context, opts Options) []CheckResult {
	nested, nestedReason := detectNestedSandbox(ctx, opts)
	return []CheckResult{
		checkLoopbackBinding(ctx, nested, nestedReason),
		checkDNSFilterProxy(nested, nestedReason), //nolint:contextcheck // NewDNSServer API does not accept context
	}
}

func checkLoopbackBinding(ctx context.Context, nested bool, nestedReason string) CheckResult {
	tcpLn, tcpErr := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	var udpErr error
	if tcpErr == nil {
		defer func() { _ = tcpLn.Close() }()
		if uAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0"); err != nil {
			udpErr = err
		} else if conn, err := net.ListenUDP("udp", uAddr); err != nil {
			udpErr = err
		} else {
			_ = conn.Close()
		}
	}

	if tcpErr != nil {
		if nested {
			return CheckResult{
				ID: "network-port-binding", Category: "Network & Proxy", Status: StatusConfined,
				Title: "Loopback socket binding (127.0.0.1)", Details: "Nested sandbox restricts loopback listener binding (outer confinement is active)",
				WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); TCP bind error: %v", nestedReason, tcpErr),
			}
		}
		return CheckResult{
			ID: "network-port-binding", Category: "Network & Proxy", Status: StatusFail,
			Title: "Loopback socket binding (127.0.0.1)", Details: fmt.Sprintf("Failed to bind TCP listener on 127.0.0.1: %v", tcpErr),
			Recommendation: "Ensure local loopback interface (127.0.0.1) is up and host firewall permits local socket binds.",
		}
	}
	if udpErr != nil {
		if nested {
			return CheckResult{
				ID: "network-port-binding", Category: "Network & Proxy", Status: StatusConfined,
				Title: "Loopback socket binding (127.0.0.1)", Details: "Nested sandbox restricts loopback UDP listener binding (outer confinement is active)",
				WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); UDP bind error: %v", nestedReason, udpErr),
			}
		}
		return CheckResult{
			ID: "network-port-binding", Category: "Network & Proxy", Status: StatusFail,
			Title: "Loopback socket binding (127.0.0.1)", Details: fmt.Sprintf("Failed to bind UDP listener on 127.0.0.1: %v", udpErr),
			Recommendation: "Ensure local UDP binding on loopback interface (127.0.0.1) is permitted.",
		}
	}
	return CheckResult{
		ID: "network-port-binding", Category: "Network & Proxy", Status: StatusPass,
		Title: "Loopback socket binding (127.0.0.1)", Details: "TCP and UDP ephemeral port binding on 127.0.0.1 verified",
	}
}

func checkDNSFilterProxy(nested bool, nestedReason string) CheckResult {
	dnsSrv, dnsErr := proxy.NewDNSServer(map[string]bool{"registry.npmjs.org": true}, &audit.NopLogger{}) //nolint:contextcheck // NewDNSServer API does not accept context
	if dnsErr != nil {
		if nested {
			return CheckResult{
				ID: "network-dns-filter", Category: "Network & Proxy", Status: StatusConfined,
				Title: "In-process DNS filtering proxy", Details: "Nested sandbox restricts local DNS proxy binding (outer confinement is active)",
				WhyDetails: fmt.Sprintf("Detected nested sandbox (%s); DNS proxy bind error: %v", nestedReason, dnsErr),
			}
		}
		return CheckResult{
			ID: "network-dns-filter", Category: "Network & Proxy", Status: StatusFail,
			Title: "In-process DNS filtering proxy", Details: fmt.Sprintf("Failed to instantiate in-process DNS filter: %v", dnsErr),
			Recommendation: "Check UDP socket availability on 127.0.0.1 for DNS proxy interceptor.",
		}
	}
	port := dnsSrv.Port()
	_ = dnsSrv.Close()
	return CheckResult{
		ID: "network-dns-filter", Category: "Network & Proxy", Status: StatusPass,
		Title: "In-process DNS filtering proxy", Details: fmt.Sprintf("In-process DNS filtering server started and verified on 127.0.0.1:%d", port),
	}
}

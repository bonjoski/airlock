package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/airlock/pkg/cache"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/env"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/proxy"
	"github.com/bonjoski/airlock/pkg/pty"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/seccomp"
	"github.com/bonjoski/airlock/pkg/secrets"
	"github.com/bonjoski/airlock/pkg/vet"
)

var (
	// ErrUsernsDisabled indicates unprivileged user namespaces are restricted on the host (V-07).
	ErrUsernsDisabled = errors.New("unprivileged user namespaces are disabled on host")
	// ErrBwrapNotFound indicates bubblewrap executable was not located.
	ErrBwrapNotFound = errors.New("bubblewrap (bwrap) executable not found on PATH")
)

// LinuxEngine executes commands inside a hardened Bubblewrap container
// backed by unprivileged user namespaces and Seccomp-BPF syscall filters.
type LinuxEngine struct {
	opts                  Options
	cacheMgr              cache.Manager
	seccomp               seccomp.Filter
	detector              pty.Detector
	bwrapPath             string
	nestedVerifiedForTest bool
}

// NewLinuxEngine creates a new Linux sandbox engine using Bubblewrap and user namespaces.
func NewLinuxEngine(opts Options) (*LinuxEngine, error) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w: %w", ErrBwrapNotFound, err)
	}

	eng := &LinuxEngine{
		opts:      opts,
		cacheMgr:  cache.NewManager(),
		seccomp:   seccomp.NewFilter(),
		detector:  pty.NewDetector(),
		bwrapPath: bwrapPath,
	}

	// Verify fail-closed user namespace availability on Linux hosts (V-07)
	if runtime.GOOS == "linux" {
		if err := eng.CheckUserNamespaces(); err != nil {
			return nil, fmt.Errorf("sandbox: fail-closed security abort: %w", err)
		}
	}

	return eng, nil
}

// SetOptionsForTest sets the engine options for unit testing purposes.
func (l *LinuxEngine) SetOptionsForTest(opts Options) {
	l.opts = opts
}

// CheckUserNamespaces inspects host configuration to ensure unprivileged user namespaces
// and process isolation primitives are functional (V-07: prevents unconfined fallback).
func (l *LinuxEngine) CheckUserNamespaces() error {
	// 1. Inspect sysctl parameter if present
	cloneSetting := "/proc/sys/kernel/unprivileged_userns_clone"
	if data, err := os.ReadFile(cloneSetting); err == nil {
		val := strings.TrimSpace(string(data))
		if val == "0" {
			return fmt.Errorf("%w: %s is 0", ErrUsernsDisabled, cloneSetting)
		}
	}

	// 2. Perform a dry-run invocation of bwrap to verify capability
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	dryRunArgs := []string{
		"--unshare-user",
		"--unshare-pid",
		"--ro-bind-try", "/usr", "/usr",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/etc", "/etc",
		"--proc", "/proc",
		"--dev", "/dev",
		"--",
		"true",
	}

	cmd := exec.CommandContext(ctx, l.bwrapPath, dryRunArgs...)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: dry-run user namespace test failed: %w", ErrUsernsDisabled, err)
	}

	return nil
}

// FindWorkspaceSecrets discovers sensitive credential files across the workspace
// and its subdirectories that must be masked from untrusted read/write operations (V-04 / AIR-05).
func FindWorkspaceSecrets(workspaceRoot string) ([]string, error) {
	if _, err := os.Stat(workspaceRoot); err != nil {
		return nil, fmt.Errorf("sandbox: failed to inspect workspace: %w", err)
	}

	var found []string
	err := filepath.WalkDir(workspaceRoot, func(current string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if current == workspaceRoot {
				return walkErr
			}
			return nil
		}
		if current == workspaceRoot {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		// Only bind-mask regular files; symlinks are not followed
		if !d.Type().IsRegular() {
			return nil
		}

		isSecret := strings.HasPrefix(name, ".env") ||
			strings.HasSuffix(name, ".pem") ||
			strings.HasSuffix(name, ".key") ||
			strings.HasPrefix(name, "id_rsa") ||
			strings.HasPrefix(name, "id_ed25519") ||
			strings.HasPrefix(name, "id_ecdsa") ||
			strings.HasPrefix(name, "id_dsa") ||
			name == "secrets.json" ||
			name == "service-account.json"

		if isSecret {
			found = append(found, current)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("sandbox: failed to inspect workspace: %w", err)
	}

	return found, nil
}

// Execute runs the target command within the Linux Bubblewrap sandbox.
func (l *LinuxEngine) Execute(ctx context.Context, cmdArgs []string) (int, error) {
	if len(cmdArgs) == 0 {
		return 1, errors.New("sandbox: no command specified for execution")
	}
	if err := ValidateArchiveCommandConfinement(l.opts.WorkspaceRoot, l.opts.WorkingDir, cmdArgs); err != nil {
		return 1, err
	}
	if err := l.runLinuxPreExecVet(ctx, cmdArgs); err != nil {
		return 1, err
	}
	if code, handled, err := l.tryLinuxNestedExecute(ctx, cmdArgs); handled {
		return code, err
	}

	_, _ = scratch.ScavengeOrphans(l.opts.ScratchBase, 24*time.Hour)
	sc, err := scratch.NewWithOptions(scratch.Options{
		BaseDir:           l.opts.ScratchBase,
		EnableHoneytokens: l.opts.EnableHoneytokens,
		ActiveProfile:     l.opts.Profile,
		SessionID:         l.opts.SessionID,
	})
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to provision ephemeral scratch directory: %w", err)
	}
	defer func() { _ = sc.Cleanup() }()

	isSkillInstall := config.IsSkillInstallProfile(l.opts.Profile)
	if isSkillInstall && (len(l.opts.AllowEgressHosts) > 0 || strings.TrimSpace(l.opts.KeylessProxyAddr) != "" || len(l.opts.AllowedDomains) > 0 || l.opts.AllowDirectNet) {
		return 1, errors.New("skill-install: network egress, proxies, and allowed domains are forbidden (egress-blocked profile)")
	}

	var canaryMatcher proxy.CanaryMatcher
	if l.opts.EnableHoneytokens && len(sc.Canaries()) > 0 {
		canaryMatcher = proxy.NewSessionCanaryMatcher(sc.Canaries())
	}

	proxyURL, dnsAddr, closeProxy, err := l.startLinuxEgressProxy(canaryMatcher, isSkillInstall) //nolint:contextcheck // proxy manages its own lifecycle context
	if err != nil {
		return 1, err
	}
	defer closeProxy()

	seccompFile, cleanupSeccomp, err := l.prepareLinuxSeccompFile(cmdArgs[0])
	if err != nil {
		return 1, err
	}
	defer cleanupSeccomp()

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to resolve user home directory: %w", err)
	}

	bwrapArgs, err := l.BuildBwrapArgs(sc, seccompFile, homeDir)
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to synthesize bubblewrap args: %w", err)
	}

	sanitizedEnv, cleanLeases, err := l.buildLinuxExecEnv(ctx, sc, proxyURL, dnsAddr, isSkillInstall)
	defer cleanLeases()
	if err != nil {
		return 1, err
	}

	exitCode, err := l.runBwrapProcess(ctx, append(bwrapArgs, cmdArgs...), sanitizedEnv, seccompFile)
	if err != nil {
		return exitCode, err
	}
	if exitCode == 0 {
		if syncErr := l.cacheMgr.SyncBack(sc.CacheStagingDir(), homeDir); syncErr != nil {
			_, _ = fmt.Fprintf(l.resolveStderr(), "airlock: warning: failed to sync staging cache: %v\n", syncErr)
		}
	}
	return exitCode, nil
}

func (l *LinuxEngine) runLinuxPreExecVet(ctx context.Context, cmdArgs []string) error {
	inspector := l.opts.Inspector
	if inspector == nil && l.opts.VetEnabled {
		inspector = vet.NewEngine(vet.Config{
			StrictMode:   l.opts.VetStrict,
			ExternalTool: l.opts.VetTool,
			IgnoredRules: l.opts.IgnoredVetRules,
			Logger:       l.opts.AuditLogger,
		})
	}
	if inspector == nil {
		return nil
	}
	report, err := inspector.Inspect(ctx, cmdArgs, l.opts.WorkspaceRoot)
	if err == nil && report != nil {
		for _, f := range report.Findings {
			_, _ = fmt.Fprintf(l.resolveStderr(), "airlock [argus]: [%s] %s: %s\n", f.Severity, f.RuleID, f.Description)
		}
		if report.BlockExecution {
			return fmt.Errorf("sandbox: execution blocked by Argus static analysis policy (risk: %s)", report.MaxRisk)
		}
	}
	return nil
}

func (l *LinuxEngine) tryLinuxNestedExecute(ctx context.Context, cmdArgs []string) (int, bool, error) {
	if os.Getenv("__AIRLOCK_ACTIVE") != "1" {
		return 0, false, nil
	}
	if !isKernelSandboxed() && !l.nestedVerifiedForTest { //nolint:contextcheck // isKernelSandboxed probes process-level confinement
		_, _ = fmt.Fprintf(l.resolveStderr(), "airlock: warning: ignoring unverified __AIRLOCK_ACTIVE=1 in unconfined process\n")
		return 0, false, nil
	}
	if l.opts.Airgap || strings.EqualFold(l.opts.Profile, "airgap") {
		return 1, true, errors.New("sandbox: cannot enforce --airgap inside an already-active nested sandbox session")
	}
	nestedEnv := env.BuildCleanEnvironment(env.Config{
		VirtualHome:        os.Getenv("HOME"),
		ScratchDir:         os.Getenv("TMPDIR"),
		ProxyURL:           os.Getenv("HTTP_PROXY"),
		DNSResolverAddress: os.Getenv("AIRLOCK_DNS"),
		KeepEnv:            l.opts.KeepEnv,
		DenyEnv:            l.opts.DenyEnv,
	}, os.Environ())

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...) //nolint:gosec // executes confined command via bwrap
	if l.opts.WorkingDir != "" {
		cmd.Dir = l.opts.WorkingDir
	} else {
		cmd.Dir = l.opts.WorkspaceRoot
	}
	cmd.Env = nestedEnv
	cmd.Stdin = l.resolveStdin()
	cmd.Stdout = l.resolveStdout()
	cmd.Stderr = l.resolveStderr()
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), true, nil
		}
		return 1, true, fmt.Errorf("sandbox: nested execution failed: %w", err)
	}
	return 0, true, nil
}

func (l *LinuxEngine) startLinuxEgressProxy(canaryMatcher proxy.CanaryMatcher, isSkillInstall bool) (proxyURL, dnsAddr string, cleanup func(), err error) {
	if isSkillInstall || l.opts.Airgap || l.opts.AllowDirectNet {
		return "", "", func() {}, nil
	}
	prx, err := proxy.NewWithOptions(proxy.Options{ //nolint:contextcheck // proxy.NewWithOptions manages its own lifecycle context
		AllowedDomains: l.opts.AllowedDomains,
		Logger:         l.opts.AuditLogger,
		PromptHandler:  l.opts.PromptHandler,
		ConfigPath:     l.opts.ConfigPath,
		CanaryMatcher:  canaryMatcher,
	})
	if err != nil {
		return "", "", func() {}, fmt.Errorf("sandbox: failed to start egress proxy: %w", err)
	}
	if dp := prx.DNSPort(); dp > 0 {
		dnsAddr = fmt.Sprintf("127.0.0.1:%d", dp)
	}
	return prx.URL(), dnsAddr, func() { _ = prx.Close() }, nil
}

func (l *LinuxEngine) prepareLinuxSeccompFile(bin string) (*os.File, func(), error) {
	targetBin := bin
	if resolvedPath, err := exec.LookPath(targetBin); err == nil {
		targetBin = resolvedPath
	}
	if elfRes, err := seccomp.AnalyzeELF(targetBin, runtime.GOARCH); err == nil && elfRes != nil && elfRes.Prunable {
		l.seccomp.PruneSyscalls(elfRes.PrunedSyscallNrs)
		if os.Getenv("AIRLOCK_DEBUG") == "1" || l.opts.Debug {
			_, _ = fmt.Fprintf(l.resolveStderr(), "airlock: [ELF-Analyze] No network symbols found. Pruned %d socket syscalls from BPF filter.\n", len(elfRes.PrunedSyscallNrs))
		}
	}
	seccompFile, err := l.seccomp.CreateFilterFile(runtime.GOARCH)
	if err != nil {
		return nil, func() {}, fmt.Errorf("sandbox: failed to generate seccomp filter: %w", err)
	}
	cleanup := func() {
		_ = seccompFile.Close()
		if rmErr := os.Remove(seccompFile.Name()); rmErr != nil && !os.IsNotExist(rmErr) {
			// Non-fatal cleanup warning
		}
	}
	return seccompFile, cleanup, nil
}

func (l *LinuxEngine) buildLinuxExecEnv(ctx context.Context, sc scratch.Manager, proxyURL, dnsAddr string, isSkillInstall bool) ([]string, func(), error) {
	var cleanups []func()
	cleanupAll := func() {
		for _, fn := range cleanups {
			fn()
		}
	}
	sanitizedEnv := env.NewSanitizer(env.Config{
		VirtualHome:        sc.HomeDir(),
		ScratchDir:         sc.TmpDir(),
		StagingCache:       sc.CacheStagingDir(),
		ProxyURL:           proxyURL,
		DNSResolverAddress: dnsAddr,
		KeepEnv:            l.opts.KeepEnv,
		DenyEnv:            l.opts.DenyEnv,
	}).Sanitize(os.Environ())

	if config.IsUntrustedOrSkillInstallProfile(l.opts.Profile) {
		uaCfg := profile.UntrustedAgentConfig{
			WorkDir:          l.opts.WorkspaceRoot,
			AllowEgressHosts: l.opts.AllowEgressHosts,
			KeylessProxyAddr: l.opts.KeylessProxyAddr,
		}
		if isSkillInstall {
			uaCfg = profile.UntrustedAgentConfig{WorkDir: l.opts.WorkspaceRoot}
		}
		var err error
		sanitizedEnv, err = profile.BuildUntrustedAgentEnv(sanitizedEnv, uaCfg)
		if err != nil {
			return nil, cleanupAll, fmt.Errorf("sandbox: failed to build %s environment: %w", l.opts.Profile, err)
		}
	}

	if len(l.opts.LeasedSecrets) > 0 {
		lsClient := secrets.NewLocksmithClient(l.opts.LocksmithSocket)
		for _, secretName := range l.opts.LeasedSecrets {
			if env.IsDenied(secretName, l.opts.DenyEnv) {
				return nil, cleanupAll, fmt.Errorf("sandbox: refusing to lease denied environment variable %q", secretName)
			}
			resp, cleanup, leaseErr := lsClient.RequestLease(ctx, secretName, 5*time.Minute, l.opts.SessionTicket)
			if leaseErr != nil {
				return nil, cleanupAll, fmt.Errorf("sandbox: failed to lease secret %q from Locksmith: %w", secretName, leaseErr)
			}
			cleanups = append(cleanups, cleanup)
			sanitizedEnv = append(sanitizedEnv, fmt.Sprintf("%s=%s", secretName, string(resp.SecretValue)))
		}
	}

	for _, envVar := range l.opts.ExtraEnv {
		if idx := strings.Index(envVar, "="); idx != -1 {
			k := envVar[:idx]
			if env.IsDenied(k, l.opts.DenyEnv) {
				continue
			}
			prefix := k + "="
			replaced := false
			for i, existing := range sanitizedEnv {
				if strings.HasPrefix(existing, prefix) {
					sanitizedEnv[i] = envVar
					replaced = true
					break
				}
			}
			if !replaced {
				sanitizedEnv = append(sanitizedEnv, envVar)
			}
		} else {
			sanitizedEnv = append(sanitizedEnv, envVar)
		}
	}
	return sanitizedEnv, cleanupAll, nil
}

func (l *LinuxEngine) runBwrapProcess(ctx context.Context, fullArgs, sanitizedEnv []string, seccompFile *os.File) (int, error) {
	cmd := exec.CommandContext(ctx, l.bwrapPath, fullArgs...)
	if l.opts.WorkingDir != "" {
		cmd.Dir = l.opts.WorkingDir
	} else {
		cmd.Dir = l.opts.WorkspaceRoot
	}
	cmd.Env = sanitizedEnv
	cmd.Stdout = l.resolveStdout()
	cmd.Stderr = l.resolveStderr()
	cmd.ExtraFiles = []*os.File{seccompFile}

	detector := l.detector
	if detector == nil {
		detector = pty.NewDetector()
	}
	if detector.IsTerminal(os.Stdin) && !l.opts.NonInteractive {
		cmd.Stdin = l.resolveStdin()
	} else {
		cmd.Stdin = nil
	}

	attachSignals, stopSignals := prepareProcessSignalForwarder(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stopSignals()

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("sandbox: failed to start sandboxed process: %w", err)
	}
	attachSignals(cmd.Process)

	if err := cmd.Wait(); err != nil {
		stopSignals()
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, fmt.Errorf("sandbox: process wait failed: %w", err)
	}
	stopSignals()
	return 0, nil
}

func (l *LinuxEngine) resolveStdout() io.Writer {
	if l.opts.Stdout != nil {
		return l.opts.Stdout
	}
	return os.Stdout
}

func (l *LinuxEngine) resolveStderr() io.Writer {
	if l.opts.Stderr != nil {
		return l.opts.Stderr
	}
	return os.Stderr
}

func (l *LinuxEngine) resolveStdin() io.Reader {
	if l.opts.Stdin != nil {
		return l.opts.Stdin
	}
	return os.Stdin
}

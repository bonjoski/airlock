package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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
	"github.com/bonjoski/airlock/pkg/seatbelt"
	"github.com/bonjoski/airlock/pkg/secrets"
	"github.com/bonjoski/airlock/pkg/vet"
)

// MacOSEngine executes commands under macOS Seatbelt process confinement.
type MacOSEngine struct {
	opts      Options
	cacheMgr  cache.Manager
	generator seatbelt.Generator
	detector  pty.Detector
}

// NewMacOSEngine creates a new macOS Seatbelt sandboxing engine.
func NewMacOSEngine(opts Options) (*MacOSEngine, error) {
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		return nil, fmt.Errorf("sandbox: required utility 'sandbox-exec' not found on PATH: %w", err)
	}
	return &MacOSEngine{
		opts:      opts,
		cacheMgr:  cache.NewManager(),
		generator: seatbelt.NewGenerator(),
		detector:  pty.NewDetector(),
	}, nil
}

// Execute runs the target command within the hardened sandbox boundary.
func (m *MacOSEngine) Execute(ctx context.Context, cmdArgs []string) (int, error) {
	if len(cmdArgs) == 0 {
		return 1, errors.New("sandbox: no command specified for execution")
	}
	if err := ValidateArchiveCommandConfinement(m.opts.WorkspaceRoot, m.opts.WorkingDir, cmdArgs); err != nil {
		return 1, err
	}
	if err := m.runMacOSPreExecVet(ctx, cmdArgs); err != nil {
		return 1, err
	}
	if code, handled, err := m.tryMacOSNestedExecute(ctx, cmdArgs); handled {
		return code, err
	}

	_, _ = scratch.ScavengeOrphans(m.opts.ScratchBase, 24*time.Hour)
	sc, err := scratch.NewWithOptions(scratch.Options{
		BaseDir:           m.opts.ScratchBase,
		EnableHoneytokens: m.opts.EnableHoneytokens,
		ActiveProfile:     m.opts.Profile,
		SessionID:         m.opts.SessionID,
	})
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to provision ephemeral scratch directory: %w", err)
	}
	defer func() { _ = sc.Cleanup() }()

	var canaryMatcher proxy.CanaryMatcher
	if m.opts.EnableHoneytokens && len(sc.Canaries()) > 0 {
		canaryMatcher = proxy.NewSessionCanaryMatcher(sc.Canaries())
	}

	uaCfg, effectiveAirgap, effectiveAllowDirectNet, proxyPort, proxyURL, dnsAddr, closeProxy, err := m.configureMacOSNetwork(canaryMatcher) //nolint:contextcheck // proxy manages its own lifecycle context
	defer closeProxy()
	if err != nil {
		return 1, err
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to resolve user home directory: %w", err)
	}

	profileStr, isUntrustedOrSkill, err := m.buildMacOSSeatbeltProfile(sc, homeDir, uaCfg, effectiveAirgap, effectiveAllowDirectNet, proxyPort)
	if err != nil {
		return 1, err
	}

	sanitizedEnv, cleanLeases, err := m.buildMacOSExecEnv(ctx, sc, proxyURL, dnsAddr, uaCfg, isUntrustedOrSkill)
	defer cleanLeases()
	if err != nil {
		return 1, err
	}

	exitCode, err := m.runMacOSSandboxExec(ctx, homeDir, sc.Root(), profileStr, cmdArgs, sanitizedEnv)
	if err != nil {
		return exitCode, err
	}
	if exitCode == 0 {
		if syncErr := m.cacheMgr.SyncBack(sc.CacheStagingDir(), homeDir); syncErr != nil {
			_, _ = fmt.Fprintf(m.resolveStderr(), "airlock: warning: failed to sync staging cache: %v\n", syncErr)
		}
	}
	return exitCode, nil
}

func (m *MacOSEngine) runMacOSPreExecVet(ctx context.Context, cmdArgs []string) error {
	inspector := m.opts.Inspector
	if inspector == nil && m.opts.VetEnabled {
		inspector = vet.NewEngine(vet.Config{
			StrictMode:   m.opts.VetStrict,
			ExternalTool: m.opts.VetTool,
			IgnoredRules: m.opts.IgnoredVetRules,
			Logger:       m.opts.AuditLogger,
		})
	}
	if inspector == nil {
		return nil
	}
	report, err := inspector.Inspect(ctx, cmdArgs, m.opts.WorkspaceRoot)
	if err == nil && report != nil {
		for _, f := range report.Findings {
			_, _ = fmt.Fprintf(m.resolveStderr(), "airlock [argus]: [%s] %s: %s\n", f.Severity, f.RuleID, f.Description)
		}
		if report.BlockExecution {
			return fmt.Errorf("sandbox: execution blocked by Argus static analysis policy (risk: %s)", report.MaxRisk)
		}
	}
	return nil
}

func (m *MacOSEngine) tryMacOSNestedExecute(ctx context.Context, cmdArgs []string) (int, bool, error) {
	if os.Getenv("__AIRLOCK_ACTIVE") != "1" {
		return 0, false, nil
	}
	if !isKernelSandboxed() { //nolint:contextcheck // isKernelSandboxed probes process-level confinement
		_, _ = fmt.Fprintf(m.resolveStderr(), "airlock: warning: ignoring unverified __AIRLOCK_ACTIVE=1 in unconfined process\n")
		return 0, false, nil
	}
	if m.opts.Airgap || strings.EqualFold(m.opts.Profile, "airgap") {
		return 1, true, errors.New("sandbox: cannot enforce --airgap inside an already-active nested sandbox session")
	}
	nestedEnv := env.BuildCleanEnvironment(env.Config{
		VirtualHome:        os.Getenv("HOME"),
		ScratchDir:         os.Getenv("TMPDIR"),
		ProxyURL:           os.Getenv("HTTP_PROXY"),
		DNSResolverAddress: os.Getenv("AIRLOCK_DNS"),
		KeepEnv:            m.opts.KeepEnv,
		DenyEnv:            m.opts.DenyEnv,
	}, os.Environ())

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...) //nolint:gosec // executes confined command via sandbox-exec
	if m.opts.WorkingDir != "" {
		cmd.Dir = m.opts.WorkingDir
	} else {
		cmd.Dir = m.opts.WorkspaceRoot
	}
	cmd.Env = nestedEnv
	cmd.Stdin = m.resolveStdin()
	cmd.Stdout = m.resolveStdout()
	cmd.Stderr = m.resolveStderr()
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), true, nil
		}
		return 1, true, err
	}
	return 0, true, nil
}

func (m *MacOSEngine) configureMacOSNetwork(canaryMatcher proxy.CanaryMatcher) (uaCfg profile.UntrustedAgentConfig, effectiveAirgap, effectiveAllowDirectNet bool, proxyPort int, proxyURL, dnsAddr string, cleanup func(), err error) {
	cleanup = func() {}
	isMCP := strings.EqualFold(m.opts.Profile, "mcp") || strings.EqualFold(m.opts.Profile, "mcp-wrap") || strings.EqualFold(m.opts.Profile, "mcp_wrap")
	isUntrustedAgent := config.IsUntrustedAgentProfile(m.opts.Profile)
	isSkillInstall := config.IsSkillInstallProfile(m.opts.Profile)

	effectiveAirgap = m.opts.Airgap
	effectiveAllowDirectNet = m.opts.AllowDirectNet
	effectiveAllowedDomains := m.opts.AllowedDomains

	if isSkillInstall {
		if len(m.opts.AllowEgressHosts) > 0 || strings.TrimSpace(m.opts.KeylessProxyAddr) != "" || len(m.opts.AllowedDomains) > 0 || m.opts.AllowDirectNet {
			return uaCfg, false, false, 0, "", "", cleanup, errors.New("skill-install: network egress, proxies, and allowed domains are forbidden (egress-blocked profile)")
		}
		uaCfg = profile.UntrustedAgentConfig{WorkDir: m.opts.WorkspaceRoot}
		effectiveAirgap = true
		effectiveAllowDirectNet = false
		effectiveAllowedDomains = nil
	} else if isUntrustedAgent {
		uaCfg = profile.UntrustedAgentConfig{
			WorkDir:          m.opts.WorkspaceRoot,
			AllowEgressHosts: m.opts.AllowEgressHosts,
			KeylessProxyAddr: m.opts.KeylessProxyAddr,
		}
		if len(uaCfg.AllowEgressHosts) > 0 {
			if err := profile.ValidateEgressAllowlist(uaCfg.AllowEgressHosts); err != nil {
				return uaCfg, false, false, 0, "", "", cleanup, err
			}
			effectiveAllowedDomains = uaCfg.AllowEgressHosts
		}
		if uaCfg.KeylessProxyAddr != "" {
			if _, err := profile.ValidateKeylessProxyAddr(uaCfg.KeylessProxyAddr); err != nil {
				return uaCfg, false, false, 0, "", "", cleanup, err
			}
		}
		effectiveAllowDirectNet = false
		effectiveAirgap = len(uaCfg.AllowEgressHosts) == 0 && uaCfg.KeylessProxyAddr == ""
	}

	needBuiltInProxy := !effectiveAirgap && !effectiveAllowDirectNet && !isMCP && !isSkillInstall
	if isUntrustedAgent && uaCfg.KeylessProxyAddr != "" && len(uaCfg.AllowEgressHosts) == 0 {
		needBuiltInProxy = false
	}
	if !needBuiltInProxy {
		return uaCfg, effectiveAirgap, effectiveAllowDirectNet, 0, "", "", cleanup, nil
	}

	prx, err := proxy.NewWithOptions(proxy.Options{ //nolint:contextcheck // proxy.NewWithOptions manages its own lifecycle context
		AllowedDomains: effectiveAllowedDomains,
		Logger:         m.opts.AuditLogger,
		PromptHandler:  m.opts.PromptHandler,
		ConfigPath:     m.opts.ConfigPath,
		CanaryMatcher:  canaryMatcher,
	})
	if err != nil {
		return uaCfg, false, false, 0, "", "", cleanup, fmt.Errorf("sandbox: failed to start egress proxy: %w", err)
	}
	if dp := prx.DNSPort(); dp > 0 {
		dnsAddr = fmt.Sprintf("127.0.0.1:%d", dp)
	}
	return uaCfg, effectiveAirgap, effectiveAllowDirectNet, prx.Port(), prx.URL(), dnsAddr, func() { _ = prx.Close() }, nil
}

func (m *MacOSEngine) buildMacOSSeatbeltProfile(sc scratch.Manager, homeDir string, uaCfg profile.UntrustedAgentConfig, effectiveAirgap, effectiveAllowDirectNet bool, proxyPort int) (string, bool, error) {
	isUntrustedOrSkill := config.IsUntrustedOrSkillInstallProfile(m.opts.Profile)
	antiLoopback := m.opts.AntiLoopback
	if m.opts.Profile == "anti-loopback" || m.opts.Profile == "anti_loopback" ||
		m.opts.Profile == "dev-agent" || m.opts.Profile == "dev_agent" ||
		isUntrustedOrSkill ||
		m.opts.Profile == "mcp-gateway" || m.opts.Profile == "mcp_gateway" ||
		m.opts.Profile == "agent" || m.opts.Profile == "strict-agent" {
		antiLoopback = true
	}

	extraAllowRead, err := config.ResolveWorkspaceRelativePaths(m.opts.WorkspaceRoot, m.opts.ExtraAllowRead)
	if err != nil {
		return "", false, fmt.Errorf("sandbox: failed to resolve extra read paths: %w", err)
	}
	if m.opts.CacheDir != "" {
		extraAllowRead = append(extraAllowRead, m.opts.CacheDir)
	}
	extraAllowWrite, err := config.ResolveWorkspaceRelativePaths(m.opts.WorkspaceRoot, m.opts.ExtraAllowWrite)
	if err != nil {
		return "", false, fmt.Errorf("sandbox: failed to resolve extra write paths: %w", err)
	}

	seatbeltParams := seatbelt.Params{
		Profile:              m.opts.Profile,
		UserHome:             homeDir,
		WorkspaceRoot:        m.opts.WorkspaceRoot,
		ScratchDir:           sc.Root(),
		Airgap:               effectiveAirgap,
		ProxyPort:            proxyPort,
		AllowDirectNet:       effectiveAllowDirectNet,
		StrictHome:           m.opts.StrictHome,
		AntiLoopback:         antiLoopback,
		AllowedUnixSockets:   m.opts.AllowedUnixSockets,
		AllowedLoopbackPorts: m.opts.AllowedLoopbackPorts,
		ExtraAllowRead:       extraAllowRead,
		ExtraAllowWrite:      extraAllowWrite,
		ExtraDenyRead:        m.opts.ExtraDenyRead,
		ExtraDenyWrite:       m.opts.ExtraDenyWrite,
		AllowNetwork:         m.opts.AllowNetwork,
	}

	var profileStr string
	switch strings.ToLower(m.opts.Profile) {
	case "mcp", "mcp-wrap", "mcp_wrap":
		profileStr, err = profile.GenerateMCPSeatbelt(seatbeltParams)
	case "mcp-gateway", "mcp_gateway":
		profileStr, err = profile.GenerateMCPGatewaySeatbelt(seatbeltParams)
	case "web-worker", "web_worker":
		profileStr, err = profile.GenerateWebWorkerSeatbelt(seatbeltParams)
	case "dev-agent", "dev_agent":
		profileStr, err = profile.GenerateDevAgentSeatbelt(seatbeltParams)
	case "untrusted-agent", "untrusted_agent":
		profileStr, err = profile.GenerateUntrustedAgentSeatbelt(seatbeltParams, uaCfg)
	case "skill-install", "skill_install":
		profileStr, err = profile.GenerateSkillInstallSeatbelt(seatbeltParams, uaCfg)
	default:
		profileStr, err = m.generator.Generate(seatbeltParams)
	}
	if err != nil {
		return "", false, fmt.Errorf("sandbox: failed to synthesize Seatbelt profile: %w", err)
	}
	return profileStr, isUntrustedOrSkill, nil
}

func (m *MacOSEngine) buildMacOSExecEnv(ctx context.Context, sc scratch.Manager, proxyURL, dnsAddr string, uaCfg profile.UntrustedAgentConfig, isUntrustedOrSkill bool) ([]string, func(), error) {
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
		KeepEnv:            m.opts.KeepEnv,
		DenyEnv:            m.opts.DenyEnv,
	}).Sanitize(os.Environ())

	if isUntrustedOrSkill {
		var err error
		sanitizedEnv, err = profile.BuildUntrustedAgentEnv(sanitizedEnv, uaCfg)
		if err != nil {
			return nil, cleanupAll, fmt.Errorf("sandbox: failed to build %s environment: %w", m.opts.Profile, err)
		}
	}

	if len(m.opts.LeasedSecrets) > 0 {
		lsClient := secrets.NewLocksmithClient(m.opts.LocksmithSocket)
		for _, secretName := range m.opts.LeasedSecrets {
			if env.IsDenied(secretName, m.opts.DenyEnv) {
				return nil, cleanupAll, fmt.Errorf("sandbox: refusing to lease denied environment variable %q", secretName)
			}
			resp, cleanup, leaseErr := lsClient.RequestLease(ctx, secretName, 5*time.Minute, m.opts.SessionTicket)
			if leaseErr != nil {
				return nil, cleanupAll, fmt.Errorf("sandbox: failed to lease secret %q from Locksmith: %w", secretName, leaseErr)
			}
			cleanups = append(cleanups, cleanup)
			sanitizedEnv = append(sanitizedEnv, fmt.Sprintf("%s=%s", secretName, string(resp.SecretValue)))
		}
	}

	for _, envVar := range m.opts.ExtraEnv {
		if idx := strings.Index(envVar, "="); idx != -1 {
			k := envVar[:idx]
			if env.IsDenied(k, m.opts.DenyEnv) {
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

func (m *MacOSEngine) runMacOSSandboxExec(ctx context.Context, homeDir, scratchRoot, profileStr string, cmdArgs, sanitizedEnv []string) (int, error) {
	execArgs, err := seatbelt.SandboxExecArgsWithHome(homeDir, m.opts.WorkspaceRoot, scratchRoot, profileStr, cmdArgs)
	if err != nil {
		return 1, fmt.Errorf("sandbox: invalid sandbox-exec parameters: %w", err)
	}
	cmd := exec.CommandContext(ctx, "sandbox-exec", execArgs...)
	if m.opts.WorkingDir != "" {
		cmd.Dir = m.opts.WorkingDir
	} else {
		cmd.Dir = m.opts.WorkspaceRoot
	}
	cmd.Env = sanitizedEnv
	cmd.Stdout = m.resolveStdout()
	cmd.Stderr = m.resolveStderr()

	detector := m.detector
	if detector == nil {
		detector = pty.NewDetector()
	}
	if detector.IsTerminal(os.Stdin) && !m.opts.NonInteractive {
		cmd.Stdin = m.resolveStdin()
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
		return 1, err
	}
	stopSignals()
	return 0, nil
}

func (m *MacOSEngine) resolveStdout() io.Writer {
	if m.opts.Stdout != nil {
		return m.opts.Stdout
	}
	return os.Stdout
}

func (m *MacOSEngine) resolveStderr() io.Writer {
	if m.opts.Stderr != nil {
		return m.opts.Stderr
	}
	return os.Stderr
}

func (m *MacOSEngine) resolveStdin() io.Reader {
	if m.opts.Stdin != nil {
		return m.opts.Stdin
	}
	return os.Stdin
}

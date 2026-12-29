package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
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

	// 0. Archive Extraction & Zip-Slip Confinement Gate (GHSA-qh76-45cr-8xrc)
	if err := ValidateArchiveCommandConfinement(m.opts.WorkspaceRoot, m.opts.WorkingDir, cmdArgs); err != nil {
		return 1, err
	}

	// 1. Pre-Execution Static Analysis (Argus / vetpkg) — ALWAYS enforced, even when nested (AIR-03)
	inspector := m.opts.Inspector
	if inspector == nil && m.opts.VetEnabled {
		inspector = vet.NewEngine(vet.Config{
			StrictMode:   m.opts.VetStrict,
			ExternalTool: m.opts.VetTool,
			IgnoredRules: m.opts.IgnoredVetRules,
			Logger:       m.opts.AuditLogger,
		})
	}
	if inspector != nil {
		report, err := inspector.Inspect(ctx, cmdArgs, m.opts.WorkspaceRoot)
		if err == nil && report != nil {
			for _, f := range report.Findings {
				fmt.Fprintf(m.resolveStderr(), "airlock [argus]: [%s] %s: %s\n", f.Severity, f.RuleID, f.Description)
			}
			if report.BlockExecution {
				return 1, fmt.Errorf("sandbox: execution blocked by Argus static analysis policy (risk: %s)", report.MaxRisk)
			}
		}
	}

	// 2. Kernel-Verified Recursive Sandbox Detection (V-14 / AIR-03)
	// Never trust caller-supplied __AIRLOCK_ACTIVE=1 unless active kernel Seatbelt confinement is verified.
	if os.Getenv("__AIRLOCK_ACTIVE") == "1" {
		if isKernelSandboxed() {
			if m.opts.Airgap || strings.EqualFold(m.opts.Profile, "airgap") {
				return 1, errors.New("sandbox: cannot enforce --airgap inside an already-active nested sandbox session")
			}
			nestedEnv := env.BuildCleanEnvironment(env.Config{
				VirtualHome:        os.Getenv("HOME"),
				ScratchDir:         os.Getenv("TMPDIR"),
				ProxyURL:           os.Getenv("HTTP_PROXY"),
				DNSResolverAddress: os.Getenv("AIRLOCK_DNS"),
				KeepEnv:            m.opts.KeepEnv,
				DenyEnv:            m.opts.DenyEnv,
			}, os.Environ())

			cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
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
					return exitErr.ExitCode(), nil
				}
				return 1, err
			}
			return 0, nil
		}
		fmt.Fprintf(m.resolveStderr(), "airlock: warning: ignoring unverified __AIRLOCK_ACTIVE=1 in unconfined process\n")
	}

	// 3. Orphan Scavenger (V-11: Prevents disk space leaks from crashes or SIGKILL)
	_, _ = scratch.ScavengeOrphans(m.opts.ScratchBase, 24*time.Hour)

	// 4. Ephemeral Scratch Space Allocation (V-11: Cryptographic mkdtemp, 0700 perm, advisory flock, optional canaries)
	sc, err := scratch.NewWithOptions(scratch.Options{
		BaseDir:           m.opts.ScratchBase,
		EnableHoneytokens: m.opts.EnableHoneytokens,
		ActiveProfile:     m.opts.Profile,
		SessionID:         m.opts.SessionID,
	})
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to provision ephemeral scratch directory: %w", err)
	}
	defer func() {
		_ = sc.Cleanup()
	}()

	var canaryMatcher proxy.CanaryMatcher
	if m.opts.EnableHoneytokens && len(sc.Canaries()) > 0 {
		canaryMatcher = proxy.NewSessionCanaryMatcher(sc.Canaries())
	}

	// 4. Start Egress Proxy (unless in airgap mode, direct network mode, mcp wrapper, skill-install, or untrusted-agent keyless/airgap mode)
	var prx proxy.Proxy
	isMCP := strings.EqualFold(m.opts.Profile, "mcp") || strings.EqualFold(m.opts.Profile, "mcp-wrap") || strings.EqualFold(m.opts.Profile, "mcp_wrap")
	isUntrustedAgent := config.IsUntrustedAgentProfile(m.opts.Profile)
	isSkillInstall := config.IsSkillInstallProfile(m.opts.Profile)
	isUntrustedOrSkill := isUntrustedAgent || isSkillInstall

	var uaCfg profile.UntrustedAgentConfig
	effectiveAirgap := m.opts.Airgap
	effectiveAllowDirectNet := m.opts.AllowDirectNet
	effectiveAllowedDomains := m.opts.AllowedDomains
	if isSkillInstall {
		if len(m.opts.AllowEgressHosts) > 0 || strings.TrimSpace(m.opts.KeylessProxyAddr) != "" || len(m.opts.AllowedDomains) > 0 || m.opts.AllowDirectNet {
			return 1, errors.New("skill-install: network egress, proxies, and allowed domains are forbidden (egress-blocked profile)")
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
				return 1, err
			}
			effectiveAllowedDomains = uaCfg.AllowEgressHosts
		}
		if uaCfg.KeylessProxyAddr != "" {
			if _, err := profile.ValidateKeylessProxyAddr(uaCfg.KeylessProxyAddr); err != nil {
				return 1, err
			}
		}
		effectiveAllowDirectNet = false
		if len(uaCfg.AllowEgressHosts) == 0 && uaCfg.KeylessProxyAddr == "" {
			effectiveAirgap = true
		} else {
			effectiveAirgap = false
		}
	}

	needBuiltInProxy := !effectiveAirgap && !effectiveAllowDirectNet && !isMCP && !isSkillInstall
	if isUntrustedAgent && uaCfg.KeylessProxyAddr != "" && len(uaCfg.AllowEgressHosts) == 0 {
		needBuiltInProxy = false
	}

	if needBuiltInProxy {
		p, err := proxy.NewWithOptions(proxy.Options{
			AllowedDomains: effectiveAllowedDomains,
			Logger:         m.opts.AuditLogger,
			PromptHandler:  m.opts.PromptHandler,
			ConfigPath:     m.opts.ConfigPath,
			CanaryMatcher:  canaryMatcher,
		})
		if err != nil {
			return 1, fmt.Errorf("sandbox: failed to start egress proxy: %w", err)
		}
		prx = p
		defer func() {
			_ = prx.Close()
		}()
	}

	proxyPort := 0
	proxyURL := ""
	dnsAddr := ""
	if prx != nil {
		proxyPort = prx.Port()
		proxyURL = prx.URL()
		if dp := prx.DNSPort(); dp > 0 {
			dnsAddr = fmt.Sprintf("127.0.0.1:%d", dp)
		}
	}

	// 5. Generate Hardened Seatbelt Scheme Profile
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to resolve user home directory: %w", err)
	}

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
		return 1, fmt.Errorf("sandbox: failed to resolve extra read paths: %w", err)
	}
	if m.opts.CacheDir != "" {
		extraAllowRead = append(extraAllowRead, m.opts.CacheDir)
	}
	extraAllowWrite, err := config.ResolveWorkspaceRelativePaths(m.opts.WorkspaceRoot, m.opts.ExtraAllowWrite)
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to resolve extra write paths: %w", err)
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
		return 1, fmt.Errorf("sandbox: failed to synthesize Seatbelt profile: %w", err)
	}

	// 6. Sanitize Environment (V-07: Strict POSIX allowlist, clean PATH, virtual paths)
	envConfig := env.Config{
		VirtualHome:        sc.HomeDir(),
		ScratchDir:         sc.TmpDir(),
		StagingCache:       sc.CacheStagingDir(),
		ProxyURL:           proxyURL,
		DNSResolverAddress: dnsAddr,
		KeepEnv:            m.opts.KeepEnv,
		DenyEnv:            m.opts.DenyEnv,
	}

	sanitizer := env.NewSanitizer(envConfig)
	sanitizedEnv := sanitizer.Sanitize(os.Environ())
	if isUntrustedOrSkill {
		sanitizedEnv, err = profile.BuildUntrustedAgentEnv(sanitizedEnv, uaCfg)
		if err != nil {
			return 1, fmt.Errorf("sandbox: failed to build %s environment: %w", m.opts.Profile, err)
		}
	}

	// 6b. Ephemeral Secret Leasing (ETX / Locksmith Integration)
	if len(m.opts.LeasedSecrets) > 0 {
		lsClient := secrets.NewLocksmithClient(m.opts.LocksmithSocket)
		for _, secretName := range m.opts.LeasedSecrets {
			if env.IsDenied(secretName, m.opts.DenyEnv) {
				return 1, fmt.Errorf("sandbox: refusing to lease denied environment variable %q", secretName)
			}
			resp, cleanup, leaseErr := lsClient.RequestLease(ctx, secretName, 5*time.Minute, m.opts.SessionTicket)
			if leaseErr != nil {
				return 1, fmt.Errorf("sandbox: failed to lease secret %q from Locksmith: %w", secretName, leaseErr)
			}
			defer cleanup()
			sanitizedEnv = append(sanitizedEnv, fmt.Sprintf("%s=%s", secretName, string(resp.SecretValue)))
		}
	}

	// 6c. Injected Extra Environment Variables (e.g. MCP offline configuration)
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

	// 7. Assemble Parameterized Command Execution via sandbox-exec (-D HOME=... -D WORKSPACE_ROOT=... -D SCRATCH_DIR=...) (AIR-01 / RFC-2026-11-27-67)
	execArgs, err := seatbelt.SandboxExecArgsWithHome(homeDir, m.opts.WorkspaceRoot, sc.Root(), profileStr, cmdArgs)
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

	// 8. Non-Interactive Pipe Handling (V-14 / Phase 1: Prevent Agent Loops Hanging on Stdin)
	detector := m.detector
	if detector == nil {
		detector = pty.NewDetector()
	}
	isInteractive := detector.IsTerminal(os.Stdin) && !m.opts.NonInteractive
	if isInteractive {
		cmd.Stdin = m.resolveStdin()
	} else {
		// Provide nil/EOF if not interactive to prevent agent loops hanging
		cmd.Stdin = nil
	}

	// 9. Signal Forwarding
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigChan)

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("sandbox: failed to start sandboxed process: %w", err)
	}

	go func() {
		for sig := range sigChan {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	// 10. Wait for Termination and Forward Exit Code
	err = cmd.Wait()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return 1, err
		}
	}

	// 11. Post-Execution Cache Synchronization (V-12: Zero Cold-Start Performance)
	if exitCode == 0 {
		if syncErr := m.cacheMgr.SyncBack(sc.CacheStagingDir(), homeDir); syncErr != nil {
			fmt.Fprintf(m.resolveStderr(), "airlock: warning: failed to sync staging cache: %v\n", syncErr)
		}
	}

	return exitCode, nil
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

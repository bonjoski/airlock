package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/ux"
)

type runState struct {
	fopts                 *runFlagOptions
	effectiveJSON         bool
	currentWorkingDir     string
	resolvedWorkspace     string
	loadedCfg             *config.Config
	discoveredConfigPath  string
	dryRunWarnings        []string
	airgap                bool
	allowDirectNet        bool
	antiLoopback          bool
	strictHome            bool
	vetEnabled            bool
	vetStrict             bool
	leaseSecrets          string
	extraDomains          []string
	egressHosts           []string
	validatedKeylessProxy string
	keptEnvVars           []string
	deniedEnvVars         []string
	extraAllowRead        []string
	extraAllowWrite       []string
	extraDenyRead         []string
	extraDenyWrite        []string
	ignoredVetRules       []string
	allowedUnixSockets    []string
	allowedLoopbackPorts  []int
	secretsToLease        []string
	promptTimeout         int
}

func runExec(args []string, stdout, stderr io.Writer) int {
	activePolicy, policyActive, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		return renderInvalidPolicyError(args, stderr, pErr)
	}
	return runExecWithPolicy(args, stdout, stderr, activePolicy, policyActive)
}

func runExecWithPolicy(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	return runExecWithContext(context.Background(), args, os.Stdin, stdout, stderr, activePolicy, policyActive)
}

func runExecWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs, fopts := newRunFlagSet()
	flagArgs, cmdArgs := splitFlagAndCmdArgs(args, fs)

	usageHeader := "Usage: airlock run [flags] -- <command> [args...]\n\nExecute a command inside sub-15ms OS kernel confinement (use --dry-run to preview compiled rules)."
	if handled, code := parseFlagSet(fs, flagArgs, stdout, stderr, usageHeader, "airlock run --help"); handled {
		return code
	}

	state := &runState{
		fopts:          fopts,
		effectiveJSON:  isJSONOutput(fopts.asJSON),
		airgap:         fopts.airgap,
		allowDirectNet: fopts.allowDirectNet,
		strictHome:     fopts.strictHome,
		vetEnabled:     fopts.vetEnabled,
		vetStrict:      fopts.vetStrict,
		leaseSecrets:   fopts.leaseSecrets,
		promptTimeout:  15,
	}

	if len(cmdArgs) == 0 && !fopts.dryRun {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_MISSING_COMMAND",
			Summary:        "No command specified for sandboxed execution",
			RemediationCmd: "airlock run -- npm test",
			WhyOneLiner:    "Pass the command to confine after `--` or directly after `airlock`.",
			DeepWhy:        "Airlock wraps any package manager, test runner, or coding agent inside sub-15ms kernel confinement without requiring YAML configuration.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
		return ux.ExitUsage
	}

	state.currentWorkingDir, _ = os.Getwd()
	state.resolvedWorkspace = fopts.workspace
	if state.resolvedWorkspace == "" && state.currentWorkingDir != "" {
		state.resolvedWorkspace = sandbox.FindWorkspaceRoot(state.currentWorkingDir)
	}

	if code := resolveRunConfigAndProfile(state, stderr); code != 0 {
		return code
	}
	applyConfigToRunState(state)
	if code := resolveEgressAndProxy(state, stderr); code != 0 {
		return code
	}
	if policyActive {
		if code := applyPolicyToRunState(activePolicy, args, state, stderr); code != 0 {
			return code
		}
	}

	if fopts.dryRun {
		return executeDryRun(state, cmdArgs, stdout, stderr)
	}
	return executeSandboxed(ctx, state, cmdArgs, stdin, stdout, stderr)
}

func resolveRunConfigAndProfile(state *runState, stderr io.Writer) int {
	fopts := state.fopts
	if fopts.allowDomains != "" {
		state.dryRunWarnings = append(state.dryRunWarnings, "--allow-domain is a deprecated alias for --allow-egress; prefer --allow-egress.")
	}

	if fopts.profileName != "" {
		if strings.EqualFold(strings.TrimSpace(fopts.profileName), config.ProfileDefault) {
			state.dryRunWarnings = append(state.dryRunWarnings, "profile 'default' is a deprecated alias for 'standard'; prefer --profile standard.")
		}
		prof, err := config.GetBuiltinProfile(fopts.profileName)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_UNKNOWN_PROFILE",
				Summary:        err.Error(),
				RemediationCmd: "airlock profile list",
				WhyOneLiner:    fmt.Sprintf("Available profiles: %s.", ux.ProfileNamesCSV()),
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		state.loadedCfg = prof
		if strings.EqualFold(fopts.profileName, config.ProfileAgent) && state.leaseSecrets == "" {
			state.leaseSecrets = strings.Join(config.AgentDefaultSecrets(), ",")
		}
	} else if fopts.configPath == "" {
		if prof, err := config.GetBuiltinProfile(config.ProfileStandard); err == nil {
			state.loadedCfg = prof
		}
	}

	if fopts.configPath != "" {
		cfg, err := config.LoadFromFile(fopts.configPath)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_CONFIG_INVALID",
				Summary:        fmt.Sprintf("Error loading config %q: %v", fopts.configPath, err),
				RemediationCmd: fmt.Sprintf("airlock config validate --config %s", fopts.configPath),
				WhyOneLiner:    "Verify YAML/JSON syntax in the specified policy file.",
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		if config.IsUntrustedWorkspaceConfigPath(fopts.configPath, state.resolvedWorkspace) {
			state.loadedCfg, _ = config.AttenuateWorkspaceConfig(state.loadedCfg, cfg, state.resolvedWorkspace)
		} else if state.loadedCfg != nil {
			state.loadedCfg = config.MergeProfiles(state.loadedCfg, cfg)
		} else {
			state.loadedCfg = cfg
		}
		state.discoveredConfigPath = fopts.configPath
		return 0
	}

	if p, cfg, _, err := config.DiscoverAndMergeConfig(state.loadedCfg, state.resolvedWorkspace); err == nil && cfg != nil {
		state.loadedCfg = cfg
		if p != "" {
			state.discoveredConfigPath = p
		}
	}
	return 0
}

func applyConfigToRunState(state *runState) {
	cfg := state.loadedCfg
	if cfg == nil {
		return
	}
	config.SanitizeAndEnforceGuardrails(cfg)

	if cfg.Network.Airgap && !state.allowDirectNet {
		state.airgap = true
	}
	if cfg.Network.AntiLoopback {
		state.antiLoopback = true
	}
	state.allowedUnixSockets = append(state.allowedUnixSockets, cfg.Network.AllowedUnixSockets...)
	state.allowedLoopbackPorts = append(state.allowedLoopbackPorts, cfg.Network.AllowedLoopbackPorts...)
	state.extraDomains = append(state.extraDomains, cfg.Network.AllowDomains...)
	state.keptEnvVars = append(state.keptEnvVars, cfg.Env.Allow...)
	state.deniedEnvVars = append(state.deniedEnvVars, cfg.Env.Deny...)
	state.extraAllowRead = append(state.extraAllowRead, cfg.Filesystem.AllowRead...)
	state.extraAllowWrite = append(state.extraAllowWrite, cfg.Filesystem.AllowWrite...)
	state.extraDenyRead = append(state.extraDenyRead, cfg.Filesystem.DenyRead...)
	state.extraDenyWrite = append(state.extraDenyWrite, cfg.Filesystem.DenyWrite...)
	if cfg.Filesystem.StrictHome {
		state.strictHome = true
	}
	if cfg.Vetting.Enable {
		state.vetEnabled = true
	}
	if cfg.Vetting.Strict {
		state.vetStrict = true
	}
	state.ignoredVetRules = append(state.ignoredVetRules, cfg.Vetting.IgnoredRules...)
	if cfg.Interactive.PromptTimeoutSec > 0 {
		state.promptTimeout = cfg.Interactive.PromptTimeoutSec
	}
}

func resolveEgressAndProxy(state *runState, stderr io.Writer) int {
	fopts := state.fopts
	isUntrustedAgent := config.IsUntrustedAgentProfile(fopts.profileName)
	isSkillInstall := config.IsSkillInstallProfile(fopts.profileName)
	isUntrustedOrSkill := isUntrustedAgent || isSkillInstall
	isStrictProfile := strings.EqualFold(fopts.profileName, config.ProfileStrict)
	isMCPProfile := strings.EqualFold(fopts.profileName, config.ProfileMCP) || strings.EqualFold(fopts.profileName, "mcp-wrap") || strings.EqualFold(fopts.profileName, "mcp_wrap")

	if fopts.noVet {
		if isUntrustedOrSkill || isStrictProfile || fopts.vetEnabled || fopts.vetStrict {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_NO_VET_FORBIDDEN",
				Summary:        "--no-vet cannot be combined with mandatory-vet profiles (`untrusted-agent`, `skill-install`, `strict`) or `--vet`/`--vet-strict`",
				RemediationCmd: "airlock run --profile strict --dry-run -- <cmd>",
				WhyOneLiner:    "Mandatory confinement profiles enforce pre-execution command vetting fail-closed.",
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		state.vetEnabled = false
		state.vetStrict = false
	}

	if code := parseEgressAndPresets(state, isUntrustedAgent, isMCPProfile, stderr); code != 0 {
		return code
	}

	if fopts.keylessProxy != "" {
		ap, err := profile.ValidateKeylessProxyAddr(fopts.keylessProxy)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_INVALID_KEYLESS_PROXY",
				Summary:        err.Error(),
				RemediationCmd: "airlock run --profile untrusted-agent --keyless-proxy 127.0.0.1:8443 -- <cmd>",
				WhyOneLiner:    "Keyless proxies must bind strictly to a canonical loopback IP and port (127.0.0.1:<port> or [::1]:<port>).",
				DeepWhy:        "Airlock validates --keyless-proxy via netip.ParseAddrPort and rejects hostnames, remote IPs, and non-loopback addresses to prevent credential redirection or DNS rebinding.",
				References:     []string{"RFC-2026-11-27-70", "CWE-918"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		state.validatedKeylessProxy = ap.String()
		state.allowedLoopbackPorts = append(state.allowedLoopbackPorts, int(ap.Port()))
	}

	if code := applyProfileNetworkMode(state, isSkillInstall, isUntrustedOrSkill, stderr); code != 0 {
		return code
	}

	appendCommaTokens(fopts.allowDomains, &state.extraDomains)
	appendCommaTokens(fopts.keepEnv, &state.keptEnvVars)
	appendCommaTokens(state.leaseSecrets, &state.secretsToLease)
	return 0
}

func parseEgressAndPresets(state *runState, isUntrustedAgent, isMCPProfile bool, stderr io.Writer) int {
	fopts := state.fopts
	if fopts.allowEgress != "" {
		for _, h := range strings.Split(fopts.allowEgress, ",") {
			state.egressHosts = append(state.egressHosts, strings.TrimSpace(h))
		}
		if err := profile.ValidateEgressAllowlist(state.egressHosts); err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_INVALID_EGRESS_ALLOWLIST",
				Summary:        err.Error(),
				RemediationCmd: "airlock run --profile untrusted-agent --allow-egress api.anthropic.com -- <cmd>",
				WhyOneLiner:    "Egress allowlists only accept declared public FQDNs; wildcards, RFC1918, and IMDS addresses are blocked fail-closed.",
				DeepWhy:        "To prevent data exfiltration and SSRF to local services or cloud metadata (169.254.169.254), --allow-egress strictly rejects wildcards (*), shell metacharacters, private IPv4/IPv6 ranges, and local hostnames.",
				References:     []string{"RFC-2026-11-27-70", "CWE-918", "OWASP-LLM06"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
	}

	if fopts.egressPreset != "" {
		if fopts.airgap || (state.airgap && !isUntrustedAgent) || isMCPProfile {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_CONFLICTING_FLAGS",
				Summary:        "--egress-preset cannot be combined with --airgap, offline profile, or offline `mcp` profile",
				RemediationCmd: "airlock run --egress-preset node --dry-run -- npm test",
				WhyOneLiner:    "Offline and MCP profiles disable WAN egress while --egress-preset enables curated registry CDNs.",
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		presetHosts, pErr := config.ResolveEgressPresets(fopts.egressPreset)
		if pErr != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_INVALID_EGRESS_PRESET",
				Summary:        pErr.Error(),
				RemediationCmd: "airlock run --egress-preset node,go --dry-run -- true",
				WhyOneLiner:    fmt.Sprintf("Valid presets: %s.", strings.Join(config.EgressPresetNames(), ", ")),
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		state.egressHosts = append(state.egressHosts, presetHosts...)
	}
	return 0
}

func applyProfileNetworkMode(state *runState, isSkillInstall, isUntrustedOrSkill bool, stderr io.Writer) int {
	fopts := state.fopts
	if isSkillInstall {
		state.strictHome = true
		state.antiLoopback = true
		if state.allowDirectNet || fopts.allowEgress != "" || fopts.allowDomains != "" || fopts.keylessProxy != "" {
			ffe := &ux.FixForwardError{ //nolint:gosec // static diagnostic error code identifier
				Tool:           "airlock",
				Code:           "AIRLOCK_SKILL_INSTALL_EGRESS_FORBIDDEN",
				Summary:        "Network egress flags (--net, --allow-egress, --allow-domain, --keyless-proxy) are forbidden under --profile skill-install",
				RemediationCmd: "airlock run --profile skill-install -- <cmd>",
				WhyOneLiner:    "The skill-install profile is strictly egress-blocked (WAN=DENY) to prevent stolen credentials or payloads from leaving the workstation.",
				DeepWhy:        "Run skill-install offline after staging files (`airlock run --profile skill-install -- <cmd>`). If a trusted agent runtime requires declared public LLM API access, use `--profile untrusted-agent --allow-egress <fqdn>` instead.",
				References:     []string{"RFC-2026-12-23-104", "OWASP-LLM06"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		state.airgap = true
		state.allowDirectNet = false
		state.extraDomains = nil
		state.egressHosts = nil
		state.validatedKeylessProxy = ""
		return 0
	}

	if isUntrustedOrSkill {
		state.strictHome = true
		if state.allowDirectNet {
			ffe := &ux.FixForwardError{ //nolint:gosec // static diagnostic error code identifier
				Tool:           "airlock",
				Code:           "AIRLOCK_UNTRUSTED_DIRECT_NET_FORBIDDEN",
				Summary:        fmt.Sprintf("Direct unrestricted networking (--net) is forbidden under --profile %s", fopts.profileName),
				RemediationCmd: fmt.Sprintf("airlock run --profile %s --allow-egress api.anthropic.com -- <cmd>", fopts.profileName),
				WhyOneLiner:    "Untrusted agent frameworks must declare explicit API egress hosts or a loopback keyless proxy.",
				DeepWhy:        "The untrusted-agent profile enforces WAN=DENY by default and prohibits raw unrestricted outbound sockets so third-party frameworks cannot exfiltrate workspace code or credentials.",
				References:     []string{"RFC-2026-11-27-70", "OWASP-LLM06"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, state.effectiveJSON, fopts.showWhy)
			return ux.ExitUsage
		}
		if len(state.egressHosts) == 0 && state.validatedKeylessProxy == "" {
			state.airgap = true
			state.extraDomains = nil
		} else {
			state.airgap = false
			state.extraDomains = state.egressHosts
		}
		return 0
	}

	if len(state.egressHosts) > 0 {
		state.extraDomains = append(state.extraDomains, state.egressHosts...)
	}
	return 0
}

func appendCommaTokens(raw string, dst *[]string) {
	if raw == "" {
		return
	}
	for _, item := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			*dst = append(*dst, trimmed)
		}
	}
}

func applyPolicyToRunState(activePolicy epvp.Policy, args []string, state *runState, stderr io.Writer) int {
	fopts := state.fopts
	cfgMode := ""
	if state.loadedCfg != nil {
		cfgMode = string(state.loadedCfg.Mode)
	}
	if pErr := activePolicy.CheckRun(epvp.RunCheckRequest{
		ProfileName:       fopts.profileName,
		ConfigMode:        cfgMode,
		AllowDirectNet:    state.allowDirectNet,
		HasAllowEgress:    fopts.allowEgress != "" || fopts.allowDomains != "",
		HasEgressPreset:   fopts.egressPreset != "",
		HasKeylessProxy:   state.validatedKeylessProxy != "",
		HasLoopbackAllows: state.validatedKeylessProxy != "" || len(state.allowedLoopbackPorts) > 0 || len(state.allowedUnixSockets) > 0,
		NoVet:             fopts.noVet,
		KeepEnv:           state.keptEnvVars,
		LeasedSecrets:     state.secretsToLease,
		WorkspaceRoot:     state.resolvedWorkspace,
		ExplicitWorkspace: fopts.workspace != "",
	}); pErr != nil {
		field := "$"
		var pe *epvp.PolicyError
		if errors.As(pErr, &pe) && pe.Field != "" {
			field = pe.Field
		}
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_POLICY_BLOCK",
			EnvVar:         epvp.PolicyEnvVar,
			Field:          field,
			Summary:        ux.SanitizeSingleLine(pErr.Error()),
			RemediationCmd: "airlock run --profile strict --dry-run --json -- true",
			WhyOneLiner:    "BONJOSKI_POLICY_AIRLOCK enforces fail-closed sandbox profile, egress, and environment boundaries.",
			ExitCode:       ux.ExitPolicyBlocked,
		}
		_ = ffe.Render(stderr, state.effectiveJSON || wantsStartupJSON(args, stderr), fopts.showWhy)
		return ux.ExitPolicyBlocked
	}
	if activePolicy.BlockLoopbackNet {
		state.antiLoopback = true
		state.validatedKeylessProxy = ""
		state.allowedLoopbackPorts = nil
		state.allowedUnixSockets = nil
	}
	if activePolicy.DenyNetworkEgress {
		state.airgap = true
		state.allowDirectNet = false
		state.extraDomains = nil
		state.egressHosts = nil
		state.validatedKeylessProxy = ""
		state.allowedLoopbackPorts = nil
		state.allowedUnixSockets = nil
	}
	if activePolicy.StrictHome {
		state.strictHome = true
	}
	if len(activePolicy.RestrictedPaths) > 0 {
		state.extraDenyRead = append(state.extraDenyRead, activePolicy.RestrictedPaths...)
		state.extraDenyWrite = append(state.extraDenyWrite, activePolicy.RestrictedPaths...)
	}
	if len(activePolicy.StripEnvVars) > 0 {
		state.deniedEnvVars = append(state.deniedEnvVars, activePolicy.StripEnvVars...)
	}
	if activePolicy.ProfileMode == "read-only" && state.resolvedWorkspace != "" {
		canonWS := state.resolvedWorkspace
		if resWS, rErr := filepath.EvalSymlinks(state.resolvedWorkspace); rErr == nil && resWS != "" {
			canonWS = resWS
		}
		state.extraDenyWrite = append(state.extraDenyWrite, canonWS)
		state.extraAllowWrite = nil
	}
	return 0
}

func (s *runState) toSandboxOptions() sandbox.Options {
	return sandbox.Options{
		WorkspaceRoot:        s.resolvedWorkspace,
		WorkingDir:           s.currentWorkingDir,
		Profile:              s.fopts.profileName,
		ConfigPath:           s.discoveredConfigPath,
		Airgap:               s.airgap,
		AllowDirectNet:       s.allowDirectNet,
		AntiLoopback:         s.antiLoopback,
		AllowedUnixSockets:   s.allowedUnixSockets,
		AllowedLoopbackPorts: s.allowedLoopbackPorts,
		AllowedDomains:       s.extraDomains,
		AllowEgressHosts:     s.egressHosts,
		KeylessProxyAddr:     s.validatedKeylessProxy,
		KeepEnv:              s.keptEnvVars,
		DenyEnv:              s.deniedEnvVars,
		ExtraAllowRead:       s.extraAllowRead,
		ExtraAllowWrite:      s.extraAllowWrite,
		ExtraDenyRead:        s.extraDenyRead,
		ExtraDenyWrite:       s.extraDenyWrite,
		StrictHome:           s.strictHome,
		VetEnabled:           s.vetEnabled,
		VetStrict:            s.vetStrict,
		LeasedSecrets:        s.secretsToLease,
	}
}

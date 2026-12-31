package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/bonjoski/airlock/pkg/cache"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/env"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/seatbelt"
)

// DryRunMount describes a single filesystem rule in `airlock run --dry-run`.
type DryRunMount struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`   // "rw", "ro", "deny"
	Source string `json:"source"` // "workspace", "scratch", "toolchain", "cache", "config", "credential-mask"
}

// DryRunEnvDiff lists environment variable KEY NAMES ONLY (never values) to prevent secret disclosure.
type DryRunEnvDiff struct {
	KeptKeys     []string `json:"kept_keys"`
	ScrubbedKeys []string `json:"scrubbed_keys"`
	InjectedKeys []string `json:"injected_keys"`
}

// DryRunPendingLease lists requested Locksmith secrets that are intentionally NOT redeemed during dry-run.
type DryRunPendingLease struct {
	Key    string `json:"key"`
	Status string `json:"status"`
}

// DryRunReport is the structured preview emitted by `airlock run --dry-run [--json]`.
type DryRunReport struct {
	DryRun               bool                 `json:"dry_run"`
	Platform             string               `json:"platform"`
	Profile              string               `json:"profile"`
	Command              []string             `json:"command"`
	WorkspaceRoot        string               `json:"workspace_root"`
	ConfigPath           string               `json:"config_path,omitempty"`
	StrictHome           bool                 `json:"strict_home"`
	Airgap               bool                 `json:"airgap"`
	AllowDirectNet       bool                 `json:"allow_direct_net"`
	AntiLoopback         bool                 `json:"anti_loopback"`
	AllowedDomains       []string             `json:"allowed_domains"`
	KeylessProxy         string               `json:"keyless_proxy,omitempty"`
	VetEnabled           bool                 `json:"vet_enabled"`
	VetStrict            bool                 `json:"vet_strict"`
	Mounts               []DryRunMount        `json:"mounts"`
	EnvDiff              DryRunEnvDiff        `json:"env_diff"`
	PendingLeases        []DryRunPendingLease `json:"pending_leases,omitempty"`
	CompiledPolicyFormat string               `json:"compiled_policy_format"`
	CompiledPolicy       string               `json:"compiled_policy"`
	Warnings             []string             `json:"warnings,omitempty"`
}

// buildDryRunReport compiles the effective sandbox policy, mount table, and scrubbed env key diff
// with ZERO process executions, ZERO filesystem writes, and ZERO Locksmith secret lease redemptions.
func buildDryRunReport(opts sandbox.Options, cmdArgs []string, hostEnv []string, warnings []string) (*DryRunReport, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil || homeDir == "" {
		homeDir = "/Users/developer"
	}

	wsRoot := resolveDryRunWorkspace(opts.WorkspaceRoot)
	syntheticScratch := filepath.Join(os.TempDir(), "airlock-<ephemeral>")
	syntheticHome := filepath.Join(syntheticScratch, "home")
	syntheticTmp := filepath.Join(syntheticScratch, "tmp")
	syntheticCache := filepath.Join(syntheticScratch, "cache-staging")

	profName, normProf, isUntrusted, strictHome, antiLoopback, proxyPort, proxyURL, err := resolveDryRunProfileSettings(opts)
	if err != nil {
		return nil, err
	}
	if config.IsSkillInstallProfile(normProf) {
		opts.Airgap = true
		opts.AllowDirectNet = false
		opts.AllowedDomains = nil
	}

	resolvedAllowRead, err := config.ResolveWorkspaceRelativePaths(wsRoot, opts.ExtraAllowRead)
	if err != nil {
		return nil, fmt.Errorf("dry-run: invalid extra read paths: %w", err)
	}
	resolvedAllowWrite, err := config.ResolveWorkspaceRelativePaths(wsRoot, opts.ExtraAllowWrite)
	if err != nil {
		return nil, fmt.Errorf("dry-run: invalid extra write paths: %w", err)
	}

	sbParams := seatbelt.Params{
		Profile: opts.Profile, UserHome: homeDir, WorkspaceRoot: wsRoot, ScratchDir: syntheticScratch,
		Airgap: opts.Airgap, ProxyPort: proxyPort, AllowDirectNet: opts.AllowDirectNet, StrictHome: strictHome,
		AntiLoopback: antiLoopback, AllowedUnixSockets: opts.AllowedUnixSockets, AllowedLoopbackPorts: opts.AllowedLoopbackPorts,
		ExtraAllowRead: resolvedAllowRead, ExtraAllowWrite: resolvedAllowWrite,
		ExtraDenyRead: opts.ExtraDenyRead, ExtraDenyWrite: opts.ExtraDenyWrite, AllowNetwork: opts.AllowNetwork,
	}

	uaCfg := profile.UntrustedAgentConfig{
		WorkDir:          wsRoot,
		AllowEgressHosts: opts.AllowEgressHosts,
		KeylessProxyAddr: opts.KeylessProxyAddr,
	}

	compiledFormat, compiledPolicy, err := compileDryRunPolicy(normProf, wsRoot, syntheticScratch, homeDir, opts, sbParams, uaCfg, isUntrusted)
	if err != nil {
		return nil, err
	}

	mounts := buildDryRunMounts(wsRoot, syntheticScratch, homeDir, strictHome, isUntrusted, resolvedAllowRead, resolvedAllowWrite, opts.ExtraDenyRead)

	// Compute environment KEY-ONLY diff (NEVER emit values!)
	envDiff := computeEnvKeyDiff(hostEnv, env.Config{
		VirtualHome:  syntheticHome,
		ScratchDir:   syntheticTmp,
		StagingCache: syntheticCache,
		ProxyURL:     proxyURL,
		KeepEnv:      opts.KeepEnv,
		DenyEnv:      opts.DenyEnv,
	}, isUntrusted, uaCfg)

	var pendingLeases []DryRunPendingLease
	for _, key := range opts.LeasedSecrets {
		pendingLeases = append(pendingLeases, DryRunPendingLease{
			Key:    key,
			Status: "not redeemed in --dry-run",
		})
	}

	allowedDomains := append([]string(nil), opts.AllowedDomains...)
	if allowedDomains == nil {
		allowedDomains = []string{}
	}

	return &DryRunReport{
		DryRun:               true,
		Platform:             fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		Profile:              profName,
		Command:              cmdArgs,
		WorkspaceRoot:        wsRoot,
		ConfigPath:           opts.ConfigPath,
		StrictHome:           strictHome,
		Airgap:               opts.Airgap,
		AllowDirectNet:       opts.AllowDirectNet,
		AntiLoopback:         antiLoopback,
		AllowedDomains:       allowedDomains,
		KeylessProxy:         opts.KeylessProxyAddr,
		VetEnabled:           opts.VetEnabled,
		VetStrict:            opts.VetStrict,
		Mounts:               mounts,
		EnvDiff:              envDiff,
		PendingLeases:        pendingLeases,
		CompiledPolicyFormat: compiledFormat,
		CompiledPolicy:       compiledPolicy,
		Warnings:             warnings,
	}, nil
}

func computeEnvKeyDiff(hostEnv []string, cfg env.Config, isUntrusted bool, uaCfg profile.UntrustedAgentConfig) DryRunEnvDiff {
	hostKeys := make(map[string]bool, len(hostEnv))
	for _, kv := range hostEnv {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			hostKeys[kv[:idx]] = true
		}
	}

	sanitized := env.BuildCleanEnvironment(cfg, hostEnv)
	if isUntrusted {
		if uaEnv, err := profile.BuildUntrustedAgentEnv(sanitized, uaCfg); err == nil {
			sanitized = uaEnv
		}
	}

	sanitizedKeys := make(map[string]bool, len(sanitized))
	for _, kv := range sanitized {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			sanitizedKeys[kv[:idx]] = true
		}
	}

	var kept, scrubbed, injected []string
	for k := range hostKeys {
		if sanitizedKeys[k] {
			kept = append(kept, k)
		} else {
			scrubbed = append(scrubbed, k)
		}
	}
	for k := range sanitizedKeys {
		if !hostKeys[k] {
			injected = append(injected, k)
		}
	}

	sort.Strings(kept)
	sort.Strings(scrubbed)
	sort.Strings(injected)

	if kept == nil {
		kept = []string{}
	}
	if scrubbed == nil {
		scrubbed = []string{}
	}
	if injected == nil {
		injected = []string{}
	}

	return DryRunEnvDiff{
		KeptKeys:     kept,
		ScrubbedKeys: scrubbed,
		InjectedKeys: injected,
	}
}

func renderLandlockDryRunSummary(wsRoot, scratchDir, homeDir string, opts sandbox.Options, uaCfg profile.UntrustedAgentConfig, isUntrusted bool) string {
	llCfg := landlock.Config{
		WorkspaceRoot:   wsRoot,
		ScratchDir:      scratchDir,
		UserHome:        homeDir,
		ExtraAllowRead:  opts.ExtraAllowRead,
		ExtraAllowWrite: opts.ExtraAllowWrite,
		ExtraDenyRead:   opts.ExtraDenyRead,
	}
	var rs *landlock.Ruleset
	if isUntrusted {
		rs = profile.BuildUntrustedAgentLandlock(llCfg, uaCfg)
	} else {
		rs = landlock.BuildDevAgentRuleset(llCfg)
	}
	var sb strings.Builder
	sb.WriteString(";; Airlock Linux Landlock + Bubblewrap Dry-Run Policy\n")
	fmt.Fprintf(&sb, "workspace_root: %s\n", wsRoot)
	fmt.Fprintf(&sb, "scratch_dir: %s\n", scratchDir)
	fmt.Fprintf(&sb, "unshare_net: %v\n", opts.Airgap || !opts.AllowDirectNet)
	for _, rule := range rs.Rules {
		fmt.Fprintf(&sb, "allow path=%s access=0x%x\n", rule.Path, uint64(rule.Access))
	}
	for _, deny := range rs.DenyPaths {
		fmt.Fprintf(&sb, "deny path=%s\n", deny)
	}
	for _, denyW := range opts.ExtraDenyWrite {
		fmt.Fprintf(&sb, "deny_write path=%s\n", denyW)
	}
	return sb.String()
}

func renderDryRunText(w io.Writer, rep *DryRunReport) {
	_, _ = fmt.Fprintln(w, "Airlock Dry-Run — Compiled Sandbox Policy Preview (0 commands executed, 0 leases redeemed)")
	_, _ = fmt.Fprintln(w, "=========================================================================================")
	_, _ = fmt.Fprintf(w, "Profile:        %s\n", rep.Profile)
	_, _ = fmt.Fprintf(w, "Platform:       %s\n", rep.Platform)
	_, _ = fmt.Fprintf(w, "Workspace Root: %s\n", rep.WorkspaceRoot)
	_, _ = fmt.Fprintf(w, "Command:        %s\n", strings.Join(rep.Command, " "))
	_, _ = fmt.Fprintf(w, "$HOME Posture:  strict_home=%v\n", rep.StrictHome)
	_, _ = fmt.Fprintf(w, "Network:        airgap=%v  anti_loopback=%v  direct_net=%v  allowed_domains=%d\n",
		rep.Airgap, rep.AntiLoopback, rep.AllowDirectNet, len(rep.AllowedDomains))
	if rep.KeylessProxy != "" {
		_, _ = fmt.Fprintf(w, "Keyless Proxy:  %s\n", rep.KeylessProxy)
	}
	_, _ = fmt.Fprintf(w, "Vetting:        enable=%v  strict=%v\n", rep.VetEnabled, rep.VetStrict)

	if len(rep.Warnings) > 0 {
		_, _ = fmt.Fprintln(w, "\nWarnings:")
		for _, warn := range rep.Warnings {
			_, _ = fmt.Fprintf(w, "  - %s\n", warn)
		}
	}

	_, _ = fmt.Fprintln(w, "\nMount & Path Table:")
	for _, m := range rep.Mounts {
		_, _ = fmt.Fprintf(w, "  %-6s %-16s %s\n", strings.ToUpper(m.Mode), "["+m.Source+"]", m.Path)
	}

	_, _ = fmt.Fprintln(w, "\nEnvironment Diff (keys only — values never disclosed):")
	_, _ = fmt.Fprintf(w, "  Kept (%d):     %s\n", len(rep.EnvDiff.KeptKeys), strings.Join(rep.EnvDiff.KeptKeys, ", "))
	_, _ = fmt.Fprintf(w, "  Scrubbed (%d): %s\n", len(rep.EnvDiff.ScrubbedKeys), strings.Join(rep.EnvDiff.ScrubbedKeys, ", "))
	_, _ = fmt.Fprintf(w, "  Injected (%d): %s\n", len(rep.EnvDiff.InjectedKeys), strings.Join(rep.EnvDiff.InjectedKeys, ", "))

	if len(rep.PendingLeases) > 0 {
		_, _ = fmt.Fprintln(w, "\nPending Secret Leases (not redeemed in --dry-run):")
		for _, l := range rep.PendingLeases {
			_, _ = fmt.Fprintf(w, "  - %s (%s)\n", l.Key, l.Status)
		}
	}

	_, _ = fmt.Fprintf(w, "\nCompiled Policy (%s):\n", rep.CompiledPolicyFormat)
	_, _ = fmt.Fprintln(w, rep.CompiledPolicy)
}

func compileDryRunPolicy(normProf, wsRoot, syntheticScratch, homeDir string, opts sandbox.Options, sbParams seatbelt.Params, uaCfg profile.UntrustedAgentConfig, isUntrusted bool) (string, string, error) {
	if runtime.GOOS == "linux" {
		return "landlock+bwrap", renderLandlockDryRunSummary(wsRoot, syntheticScratch, homeDir, opts, uaCfg, isUntrusted), nil
	}
	var compiledPolicy string
	var genErr error
	switch normProf {
	case "mcp", "mcp-wrap", "mcp_wrap":
		compiledPolicy, genErr = profile.GenerateMCPSeatbelt(sbParams)
	case "mcp-gateway", "mcp_gateway":
		compiledPolicy, genErr = profile.GenerateMCPGatewaySeatbelt(sbParams)
	case "web-worker", "web_worker":
		compiledPolicy, genErr = profile.GenerateWebWorkerSeatbelt(sbParams)
	case "dev-agent", "dev_agent":
		compiledPolicy, genErr = profile.GenerateDevAgentSeatbelt(sbParams)
	case "untrusted-agent", "untrusted_agent":
		compiledPolicy, genErr = profile.GenerateUntrustedAgentSeatbelt(sbParams, uaCfg)
	case "skill-install", "skill_install":
		compiledPolicy, genErr = profile.GenerateSkillInstallSeatbelt(sbParams, uaCfg)
	default:
		compiledPolicy, genErr = seatbelt.NewGenerator().Generate(sbParams)
	}
	if genErr != nil {
		return "", "", fmt.Errorf("dry-run policy synthesis failed: %w", genErr)
	}
	return "sbpl", compiledPolicy, nil
}

func buildDryRunMounts(wsRoot, syntheticScratch, homeDir string, strictHome, isUntrusted bool, resolvedAllowRead, resolvedAllowWrite, extraDenyRead []string) []DryRunMount {
	mounts := []DryRunMount{
		{Path: wsRoot, Mode: "rw", Source: "workspace"},
		{Path: syntheticScratch, Mode: "rw", Source: "scratch"},
		{Path: filepath.Join(wsRoot, ".git"), Mode: "ro", Source: "workspace-guard"},
		{Path: filepath.Join(wsRoot, ".env*"), Mode: "deny", Source: "credential-mask"},
	}

	if strictHome {
		mounts = append(mounts, DryRunMount{Path: homeDir, Mode: "deny", Source: "strict-home"})
		for _, tc := range seatbelt.DefaultStrictHomeToolchains {
			if isUntrusted && tc == "~/.local/bin" {
				continue
			}
			mounts = append(mounts, DryRunMount{Path: tc, Mode: "ro", Source: "toolchain"})
		}
	} else {
		for _, m := range cache.NewManager().GetHostCacheMounts(homeDir) {
			mounts = append(mounts, DryRunMount{Path: m.HostPath, Mode: "ro", Source: "cache"})
		}
	}

	for _, p := range resolvedAllowRead {
		mounts = append(mounts, DryRunMount{Path: p, Mode: "ro", Source: "config"})
	}
	for _, p := range resolvedAllowWrite {
		mounts = append(mounts, DryRunMount{Path: p, Mode: "rw", Source: "config"})
	}
	for _, p := range []string{"~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.locksmith", "~/.config/gh", "~/Library/Keychains", "/var/run/docker.sock"} {
		mounts = append(mounts, DryRunMount{Path: p, Mode: "deny", Source: "credential-mask"})
	}
	for _, p := range extraDenyRead {
		mounts = append(mounts, DryRunMount{Path: p, Mode: "deny", Source: "config"})
	}
	return mounts
}

func resolveDryRunProfileSettings(opts sandbox.Options) (profName, normProf string, isUntrusted, strictHome, antiLoopback bool, proxyPort int, proxyURL string, err error) {
	profName = opts.Profile
	if profName == "" {
		profName = config.ProfileStandard
	}
	normProf = strings.ToLower(strings.TrimSpace(profName))
	isUntrusted = config.IsUntrustedOrSkillInstallProfile(normProf)
	isSkillInstall := config.IsSkillInstallProfile(normProf)

	if isSkillInstall && (len(opts.AllowEgressHosts) > 0 || strings.TrimSpace(opts.KeylessProxyAddr) != "" || len(opts.AllowedDomains) > 0 || opts.AllowDirectNet) {
		return "", "", false, false, false, 0, "", fmt.Errorf("skill-install: network egress, proxies, and allowed domains are forbidden (egress-blocked profile)")
	}

	strictHome = opts.StrictHome
	if isUntrusted || normProf == "strict" {
		strictHome = true
	}

	antiLoopback = opts.AntiLoopback
	switch normProf {
	case "anti-loopback", "anti_loopback", "dev-agent", "dev_agent", "untrusted-agent", "untrusted_agent", "skill-install", "skill_install", "mcp-gateway", "mcp_gateway", "agent", "strict-agent":
		antiLoopback = true
	}

	if !opts.Airgap && !opts.AllowDirectNet && !isSkillInstall && normProf != "mcp" && normProf != "mcp-wrap" && normProf != "mcp_wrap" {
		if !isUntrusted || opts.KeylessProxyAddr == "" || len(opts.AllowEgressHosts) > 0 {
			proxyPort = 18443
			proxyURL = "http://127.0.0.1:18443"
		}
	}
	return profName, normProf, isUntrusted, strictHome, antiLoopback, proxyPort, proxyURL, nil
}

func resolveDryRunWorkspace(wsRoot string) string {
	if wsRoot == "" {
		if cwd, cwdErr := os.Getwd(); cwdErr == nil {
			wsRoot = sandbox.FindWorkspaceRoot(cwd)
		}
	}
	if resolved, evalErr := filepath.EvalSymlinks(wsRoot); evalErr == nil && resolved != "" {
		return resolved
	}
	return wsRoot
}

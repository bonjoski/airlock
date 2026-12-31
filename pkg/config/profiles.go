package config

import (
	"fmt"
	"slices"
	"strings"
)

// Standard Profile Names
const (
	ProfileStandard       = "standard"
	ProfileAgent          = "agent"
	ProfileDevAgent       = "dev-agent"
	ProfileUntrustedAgent = "untrusted-agent"
	ProfileSkillInstall   = "skill-install"
	ProfileMCPGateway     = "mcp-gateway"
	ProfileMCP            = "mcp"
	ProfileWebWorker      = "web-worker"
	ProfileDefault        = "default"
	ProfileStrict         = "strict"
	ProfileAirgap         = "airgap"
	ProfileAntiLoopback   = "anti-loopback"
)

var standardDefaultAllowDomains = []string{
	// Go
	"proxy.golang.org",
	"sum.golang.org",
	"pkg.go.dev",
	// Rust
	"crates.io",
	"static.crates.io",
	"index.crates.io",
	// Node
	"registry.npmjs.org",
	"registry.yarnpkg.com",
	// Python
	"pypi.org",
	"files.pythonhosted.org",
	"pypi.python.org",
	// Java / Maven / Gradle
	"repo.maven.apache.org",
	"repo1.maven.org",
	"plugins.gradle.org",
	// .NET / NuGet
	"api.nuget.org",
	"nuget.org",
	"azuresearch-usnc.nuget.org",
	// Ruby
	"rubygems.org",
	"index.rubygems.org",
	// Swift / CocoaPods
	"cdn.cocoapods.org",
	// Container / OCI Registries & Helm
	"docker.io",
	"registry-1.docker.io",
	"ghcr.io",
	"quay.io",
	"gcr.io",
	"charts.helm.sh",
	"artifacthub.io",
	// VCS / GitHub
	"github.com",
	"api.github.com",
	"raw.githubusercontent.com",
	"objects.githubusercontent.com",
	"codeload.github.com",
}

// StandardDefaultAllowDomains returns a cloned slice of essential registries and
// code repositories required for modern language runtimes (Go, Rust, Node, Python).
func StandardDefaultAllowDomains() []string {
	return slices.Clone(standardDefaultAllowDomains)
}

var agentDefaultAllowDomains = []string{
	"api.anthropic.com",
	"api.openai.com",
	"generativelanguage.googleapis.com",
	"registry.npmjs.org",
	"registry.yarnpkg.com",
	"pypi.org",
	"files.pythonhosted.org",
	"proxy.golang.org",
	"crates.io",
	"static.crates.io",
	"repo.maven.apache.org",
	"api.nuget.org",
	"rubygems.org",
	"ghcr.io",
	"docker.io",
	"github.com",
	"api.github.com",
}

// AgentDefaultAllowDomains returns a cloned slice of essential registries and AI model
// endpoints required for autonomous coding assistants.
func AgentDefaultAllowDomains() []string {
	return slices.Clone(agentDefaultAllowDomains)
}

var infoStealerDefaultDenyPaths = []string{
	"~/.git-credentials",
	"~/.netrc",
	"~/.npmrc",
	"~/.pypirc",
	"~/.gem/credentials",
	"~/.cargo/credentials",
	"~/.cargo/credentials.toml",
	"~/.cursor",
	"~/.vscode",
	"~/.gemini",
	"~/.antigravity",
	"~/Library/Application Support/Cursor",
	"~/Library/Application Support/Code",
	"~/Library/Application Support/Antigravity",
	"~/.config/Cursor",
	"~/.config/Code",
	"/run/docker.sock",
}

// InfoStealerDefaultDenyPaths returns a cloned slice of credential dotfiles and
// IDE/agent secret stores targeted by info-stealers (RFC-2026-11-27-67).
func InfoStealerDefaultDenyPaths() []string {
	return slices.Clone(infoStealerDefaultDenyPaths)
}

func appendUniquePaths(base []string, extra ...[]string) []string {
	seen := make(map[string]struct{}, len(base))
	out := make([]string, 0, len(base))
	for _, p := range base {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	for _, group := range extra {
		for _, p := range group {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out
}

var agentDefaultDenyPaths = appendUniquePaths([]string{
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.config/gcloud",
	"/var/run/docker.sock",
	".env",
	".env.*",
}, infoStealerDefaultDenyPaths)

// AgentDefaultDenyPaths returns a cloned slice of forbidden host credential directories.
func AgentDefaultDenyPaths() []string {
	return slices.Clone(agentDefaultDenyPaths)
}

var agentDefaultSecrets = []string{
	"OPENAI_API_KEY",
	"ANTHROPIC_API_KEY",
	"GITHUB_TOKEN",
	"GEMINI_API_KEY",
}

// AgentDefaultSecrets returns a cloned slice of credentials dynamically leased via Locksmith ETX.
func AgentDefaultSecrets() []string {
	return slices.Clone(agentDefaultSecrets)
}

var devAgentDefaultDenyPaths = appendUniquePaths([]string{
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.config/gh",
	"~/.config/gcloud",
	"/var/run/docker.sock",
	".env",
	".env.*",
}, infoStealerDefaultDenyPaths)

// DevAgentDefaultDenyPaths returns a cloned slice of forbidden host credential directories for dev-agent.
func DevAgentDefaultDenyPaths() []string {
	return slices.Clone(devAgentDefaultDenyPaths)
}

var devAgentDefaultSecrets = []string{
	"OPENAI_API_KEY",
	"ANTHROPIC_API_KEY",
	"GITHUB_TOKEN",
	"GEMINI_API_KEY",
}

// DevAgentDefaultSecrets returns a cloned slice of credentials dynamically leased via Locksmith ETX for dev-agent.
func DevAgentDefaultSecrets() []string {
	return slices.Clone(devAgentDefaultSecrets)
}

var untrustedAgentDefaultDenyPaths = appendUniquePaths([]string{
	"~/.ssh",
	"~/.ssh/authorized_keys",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.locksmith",
	"~/Library/Keychains",
	"~/.config/gh",
	"~/.config/gcloud",
	"~/.azure",
	"~/.bashrc",
	"~/.zshrc",
	"~/.profile",
	"~/Library/LaunchAgents",
	"/etc/crontab",
	"/etc/cron.d",
	"/etc/cron.daily",
	"/etc/cron.hourly",
	"/etc/cron.weekly",
	"/etc/cron.monthly",
	"/var/run/docker.sock",
	".env",
	".env.*",
}, infoStealerDefaultDenyPaths)

// UntrustedAgentDefaultDenyPaths returns a cloned slice of forbidden host credential directories,
// SSH persistence, shell rc files, LaunchAgents, and cron paths for untrusted-agent (RFC-2026-11-27-70).
func UntrustedAgentDefaultDenyPaths() []string {
	return slices.Clone(untrustedAgentDefaultDenyPaths)
}

var mcpGatewayDefaultDenyPaths = appendUniquePaths([]string{
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.config/gh",
	"~/.config/gcloud",
	"~/.azure",
	"/var/run/docker.sock",
	".env",
	".env.*",
}, infoStealerDefaultDenyPaths)

// MCPGatewayDefaultDenyPaths returns a cloned slice of forbidden host credential directories for mcp-gateway (CVE-2026-125926).
func MCPGatewayDefaultDenyPaths() []string {
	return slices.Clone(mcpGatewayDefaultDenyPaths)
}

var webWorkerDefaultShellDenials = []string{
	"/bin/sh",
	"/bin/bash",
	"/bin/zsh",
	"/bin/csh",
	"/bin/tcsh",
	"/bin/ksh",
	"/usr/bin/python3",
	"/usr/bin/perl",
}

// WebWorkerDefaultShellDenials returns a cloned slice of forbidden shell and scripting runtimes for web-worker (AntiFox defense).
func WebWorkerDefaultShellDenials() []string {
	return slices.Clone(webWorkerDefaultShellDenials)
}

// IsUntrustedAgentProfile reports whether name resolves to the untrusted-agent profile.
func IsUntrustedAgentProfile(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	return norm == ProfileUntrustedAgent || norm == "untrusted_agent"
}

// IsSkillInstallProfile reports whether name resolves to the egress-blocked skill-install profile.
func IsSkillInstallProfile(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	return norm == ProfileSkillInstall || norm == "skill_install"
}

// IsUntrustedOrSkillInstallProfile reports whether name resolves to either untrusted-agent or skill-install.
func IsUntrustedOrSkillInstallProfile(name string) bool {
	return IsUntrustedAgentProfile(name) || IsSkillInstallProfile(name)
}

// GetBuiltinProfile constructs a pre-configured, hardened policy for known execution profiles.
func GetBuiltinProfile(name string) (*Config, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	switch norm {
	case "":
		return DefaultConfig(), nil
	case ProfileDefault, ProfileStandard, "standard-local-sandbox", "standard_local_sandbox":
		return buildStandardProfile(), nil
	case ProfileStrict:
		return buildStrictProfile(), nil
	case ProfileAirgap:
		return buildAirgapProfile(), nil
	case ProfileAgent:
		return buildAgentProfile(agentDefaultDenyPaths), nil
	case ProfileDevAgent, "dev_agent", ProfileAntiLoopback, "anti_loopback", "strict-agent", "strict_agent":
		return buildAgentProfile(devAgentDefaultDenyPaths), nil
	case ProfileMCPGateway, "mcp_gateway":
		return buildMCPGatewayProfile(), nil
	case ProfileWebWorker, "web_worker":
		return buildWebWorkerProfile(), nil
	case ProfileMCP, "mcp-wrap", "mcp_wrap":
		return buildMCPProfile(), nil
	case ProfileUntrustedAgent, "untrusted_agent", ProfileSkillInstall, "skill_install":
		return buildUntrustedAgentProfile(), nil
	default:
		return nil, fmt.Errorf("unknown execution profile %q (available: standard, agent, dev-agent, untrusted-agent, skill-install, mcp-gateway, mcp, web-worker, strict, airgap, anti-loopback, default)", name)
	}
}

func buildStandardProfile() *Config {
	cfg := DefaultConfig()
	cfg.Version = "1"
	cfg.Mode = ModeStrict
	cfg.Network.Airgap = false
	cfg.Network.AllowDomains = StandardDefaultAllowDomains()
	cfg.Network.UnknownDomainAction = "refused"
	cfg.Filesystem.DenyRead = AgentDefaultDenyPaths()
	cfg.Filesystem.DenyWrite = append(AgentDefaultDenyPaths(), ".git")
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	cfg.Interactive.PromptOnUnknownDomain = false
	cfg.Interactive.PromptTimeoutSec = 5
	return cfg
}

func buildStrictProfile() *Config {
	cfg := DefaultConfig()
	cfg.Mode = ModeStrict
	cfg.Filesystem.StrictHome = true
	cfg.Filesystem.DenyRead = DevAgentDefaultDenyPaths()
	cfg.Filesystem.DenyWrite = append(DevAgentDefaultDenyPaths(), ".git")
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	return cfg
}

func buildAirgapProfile() *Config {
	cfg := DefaultConfig()
	cfg.Network.Airgap = true
	cfg.Filesystem.DenyRead = DevAgentDefaultDenyPaths()
	cfg.Filesystem.DenyWrite = append(DevAgentDefaultDenyPaths(), ".git")
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	return cfg
}

func buildAgentProfile(denyPaths []string) *Config {
	cfg := DefaultConfig()
	cfg.Version = "1"
	cfg.Mode = ModeStrict
	cfg.Network.Airgap = false
	cfg.Network.AntiLoopback = true
	cfg.Network.AllowDomains = AgentDefaultAllowDomains()
	cfg.Network.UnknownDomainAction = "refused"
	cfg.Filesystem.DenyRead = slices.Clone(denyPaths)
	cfg.Filesystem.DenyWrite = append(slices.Clone(denyPaths), ".git")
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	cfg.Interactive.PromptOnUnknownDomain = false
	cfg.Interactive.PromptTimeoutSec = 5
	return cfg
}

func buildMCPGatewayProfile() *Config {
	cfg := DefaultConfig()
	cfg.Version = "1"
	cfg.Mode = ModeStrict
	cfg.Network.Airgap = false
	cfg.Network.AntiLoopback = true
	cfg.Network.AllowDomains = AgentDefaultAllowDomains()
	cfg.Network.UnknownDomainAction = "refused"
	cfg.Filesystem.DenyRead = MCPGatewayDefaultDenyPaths()
	cfg.Filesystem.DenyWrite = append(MCPGatewayDefaultDenyPaths(), ".git")
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	cfg.Interactive.PromptOnUnknownDomain = false
	cfg.Interactive.PromptTimeoutSec = 5
	return cfg
}

func buildWebWorkerProfile() *Config {
	cfg := DefaultConfig()
	cfg.Version = "1"
	cfg.Mode = ModeStrict
	cfg.Network.Airgap = false
	cfg.Network.AllowDomains = StandardDefaultAllowDomains()
	cfg.Network.UnknownDomainAction = "refused"
	cfg.Filesystem.DenyRead = append(DevAgentDefaultDenyPaths(), webWorkerDefaultShellDenials...)
	cfg.Filesystem.DenyWrite = append(append(DevAgentDefaultDenyPaths(), ".git"), webWorkerDefaultShellDenials...)
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	cfg.Interactive.PromptOnUnknownDomain = false
	cfg.Interactive.PromptTimeoutSec = 5
	return cfg
}

func buildMCPProfile() *Config {
	cfg := DefaultConfig()
	cfg.Version = "1"
	cfg.Mode = ModeStrict
	cfg.Network.Airgap = false
	cfg.Network.AntiLoopback = false
	cfg.Network.AllowDomains = nil
	cfg.Network.UnknownDomainAction = "refused"
	cfg.Filesystem.DenyRead = MCPGatewayDefaultDenyPaths()
	cfg.Filesystem.DenyWrite = append(MCPGatewayDefaultDenyPaths(), ".git")
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	cfg.Interactive.PromptOnUnknownDomain = false
	cfg.Interactive.PromptTimeoutSec = 5
	return cfg
}

func buildUntrustedAgentProfile() *Config {
	cfg := DefaultConfig()
	cfg.Version = "1"
	cfg.Mode = ModeStrict
	cfg.Network.Airgap = true
	cfg.Network.AntiLoopback = true
	cfg.Network.AllowDomains = nil
	cfg.Network.UnknownDomainAction = "refused"
	cfg.Filesystem.StrictHome = true
	cfg.Filesystem.DenyRead = UntrustedAgentDefaultDenyPaths()
	cfg.Filesystem.DenyWrite = append(UntrustedAgentDefaultDenyPaths(), ".git")
	cfg.Vetting.Enable = true
	cfg.Vetting.Strict = true
	cfg.Interactive.PromptOnUnknownDomain = false
	cfg.Interactive.PromptTimeoutSec = 5
	return cfg
}

// MergeProfiles overlays a custom policy on top of a base profile.
func MergeProfiles(base *Config, overlay *Config) *Config {
	if base == nil {
		return overlay
	}
	if overlay == nil {
		return base
	}

	merged := *base

	if overlay.Mode != "" {
		merged.Mode = overlay.Mode
	}
	if overlay.Network.Airgap {
		merged.Network.Airgap = true
	}
	if len(overlay.Network.AllowDomains) > 0 {
		merged.Network.AllowDomains = append(merged.Network.AllowDomains, overlay.Network.AllowDomains...)
	}
	if overlay.Network.UnknownDomainAction != "" {
		merged.Network.UnknownDomainAction = overlay.Network.UnknownDomainAction
	}

	if overlay.Network.AntiLoopback {
		merged.Network.AntiLoopback = true
	}
	if len(overlay.Network.AllowedUnixSockets) > 0 {
		merged.Network.AllowedUnixSockets = append(merged.Network.AllowedUnixSockets, overlay.Network.AllowedUnixSockets...)
	}
	if len(overlay.Network.AllowedLoopbackPorts) > 0 {
		merged.Network.AllowedLoopbackPorts = append(merged.Network.AllowedLoopbackPorts, overlay.Network.AllowedLoopbackPorts...)
	}

	if len(overlay.Env.Allow) > 0 {
		merged.Env.Allow = append(merged.Env.Allow, overlay.Env.Allow...)
	}
	if len(overlay.Env.Deny) > 0 {
		merged.Env.Deny = append(merged.Env.Deny, overlay.Env.Deny...)
	}

	if overlay.Filesystem.StrictHome {
		merged.Filesystem.StrictHome = true
	}
	if len(overlay.Filesystem.AllowRead) > 0 {
		merged.Filesystem.AllowRead = append(merged.Filesystem.AllowRead, overlay.Filesystem.AllowRead...)
	}
	if len(overlay.Filesystem.AllowWrite) > 0 {
		merged.Filesystem.AllowWrite = append(merged.Filesystem.AllowWrite, overlay.Filesystem.AllowWrite...)
	}
	if len(overlay.Filesystem.DenyRead) > 0 {
		merged.Filesystem.DenyRead = append(merged.Filesystem.DenyRead, overlay.Filesystem.DenyRead...)
	}
	if len(overlay.Filesystem.DenyWrite) > 0 {
		merged.Filesystem.DenyWrite = append(merged.Filesystem.DenyWrite, overlay.Filesystem.DenyWrite...)
	}

	if overlay.Vetting.Enable {
		merged.Vetting.Enable = true
	}
	if overlay.Vetting.Strict {
		merged.Vetting.Strict = true
	}

	return &merged
}

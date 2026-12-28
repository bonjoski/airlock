package config

import (
	"fmt"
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

// StandardDefaultAllowDomains lists the essential registries and code repositories
// required for modern language runtimes (Go, Rust, Node, Python).
var StandardDefaultAllowDomains = []string{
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

// AgentDefaultAllowDomains lists the essential registries and AI model endpoints
// required for autonomous coding assistants (Claude Code, Cursor, OpenCode, Aider).
var AgentDefaultAllowDomains = []string{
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

// InfoStealerDefaultDenyPaths enumerates credential dotfiles and IDE/agent secret stores
// targeted by PolinRider / Contagious Interview info-stealers (RFC-2026-11-27-67).
var InfoStealerDefaultDenyPaths = []string{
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

// AgentDefaultDenyPaths defines forbidden host credential directories.
var AgentDefaultDenyPaths = appendUniquePaths([]string{
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.config/gcloud",
	"/var/run/docker.sock",
	".env",
	".env.*",
}, InfoStealerDefaultDenyPaths)

// AgentDefaultSecrets lists credentials dynamically leased via Locksmith ETX.
var AgentDefaultSecrets = []string{
	"OPENAI_API_KEY",
	"ANTHROPIC_API_KEY",
	"GITHUB_TOKEN",
	"GEMINI_API_KEY",
}

// DevAgentDefaultDenyPaths defines forbidden host credential directories for dev-agent.
var DevAgentDefaultDenyPaths = appendUniquePaths([]string{
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.config/gh",
	"~/.config/gcloud",
	"/var/run/docker.sock",
	".env",
	".env.*",
}, InfoStealerDefaultDenyPaths)

// DevAgentDefaultSecrets lists credentials dynamically leased via Locksmith ETX for dev-agent.
var DevAgentDefaultSecrets = []string{
	"OPENAI_API_KEY",
	"ANTHROPIC_API_KEY",
	"GITHUB_TOKEN",
	"GEMINI_API_KEY",
}

// UntrustedAgentDefaultDenyPaths defines forbidden host credential directories, SSH persistence,
// shell rc files, LaunchAgents, and cron paths for untrusted-agent (RFC-2026-11-27-70).
var UntrustedAgentDefaultDenyPaths = appendUniquePaths([]string{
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
}, InfoStealerDefaultDenyPaths)

// MCPGatewayDefaultDenyPaths defines forbidden host credential directories for mcp-gateway (CVE-2026-125926).
var MCPGatewayDefaultDenyPaths = appendUniquePaths([]string{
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
}, InfoStealerDefaultDenyPaths)

// WebWorkerDefaultShellDenials defines forbidden shell and scripting runtimes for web-worker (AntiFox defense).
var WebWorkerDefaultShellDenials = []string{
	"/bin/sh",
	"/bin/bash",
	"/bin/zsh",
	"/bin/csh",
	"/bin/tcsh",
	"/bin/ksh",
	"/usr/bin/python3",
	"/usr/bin/perl",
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
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Pinned modern language runtimes (Go, Rust, Node, Python) package registries & VCS
		cfg.Network.Airgap = false
		cfg.Network.AllowDomains = make([]string, len(StandardDefaultAllowDomains))
		copy(cfg.Network.AllowDomains, StandardDefaultAllowDomains)
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Enforce read-only root and block host/workspace secrets
		cfg.Filesystem.DenyRead = make([]string, len(AgentDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, AgentDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyRead, ".git")

		// 3. Static Analysis: Argus/Siren strict inspection enabled by default (--no-vet opt-out)
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults for predictable local sandboxing
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	case ProfileStrict:
		cfg := DefaultConfig()
		cfg.Mode = ModeStrict
		cfg.Filesystem.StrictHome = true
		cfg.Filesystem.DenyRead = make([]string, len(DevAgentDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, DevAgentDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(append([]string(nil), DevAgentDefaultDenyPaths...), ".git")
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true
		return cfg, nil

	case ProfileAirgap:
		cfg := DefaultConfig()
		cfg.Network.Airgap = true
		cfg.Filesystem.DenyRead = make([]string, len(DevAgentDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, DevAgentDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(append([]string(nil), DevAgentDefaultDenyPaths...), ".git")
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true
		return cfg, nil

	case ProfileAgent:
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Pinned AI endpoints and package registries only
		cfg.Network.Airgap = false
		cfg.Network.AntiLoopback = true
		cfg.Network.AllowDomains = make([]string, len(AgentDefaultAllowDomains))
		copy(cfg.Network.AllowDomains, AgentDefaultAllowDomains)
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Explicit boundary blocks for credentials and metadata
		cfg.Filesystem.DenyRead = make([]string, len(AgentDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, AgentDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyRead, ".git")

		// 3. Static Analysis: Mandatory pre-execution AST inspection via Argus
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults for autonomous loops
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	case ProfileDevAgent, "dev_agent":
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Pinned AI endpoints and package registries only
		cfg.Network.Airgap = false
		cfg.Network.AntiLoopback = true
		cfg.Network.AllowDomains = make([]string, len(AgentDefaultAllowDomains))
		copy(cfg.Network.AllowDomains, AgentDefaultAllowDomains)
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Explicit boundary blocks for credentials and metadata (including ~/.config/gh)
		cfg.Filesystem.DenyRead = make([]string, len(DevAgentDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, DevAgentDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyRead, ".git")

		// 3. Static Analysis: Mandatory pre-execution AST inspection via Argus
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults for autonomous loops
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	case ProfileAntiLoopback, "anti_loopback", "strict-agent", "strict_agent":
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Strict Anti-Loopback Confinement (CVE-2026-25253)
		cfg.Network.Airgap = false
		cfg.Network.AntiLoopback = true
		cfg.Network.AllowDomains = make([]string, len(AgentDefaultAllowDomains))
		copy(cfg.Network.AllowDomains, AgentDefaultAllowDomains)
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Explicit boundary blocks for credentials and metadata
		cfg.Filesystem.DenyRead = make([]string, len(DevAgentDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, DevAgentDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyRead, ".git")

		// 3. Static Analysis: Mandatory pre-execution AST inspection via Argus
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults for autonomous loops
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	case ProfileMCPGateway, "mcp_gateway":
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Anti-loopback enforced (CVE-2026-125926), LLM & standard registries
		cfg.Network.Airgap = false
		cfg.Network.AntiLoopback = true
		cfg.Network.AllowDomains = make([]string, len(AgentDefaultAllowDomains))
		copy(cfg.Network.AllowDomains, AgentDefaultAllowDomains)
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Strict credential and socket masks
		cfg.Filesystem.DenyRead = make([]string, len(MCPGatewayDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, MCPGatewayDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyRead, ".git")

		// 3. Static Analysis: Mandatory pre-execution AST inspection via Argus
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	case ProfileWebWorker, "web_worker":
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Pinned language runtimes / registries by default
		cfg.Network.Airgap = false
		cfg.Network.AllowDomains = make([]string, len(StandardDefaultAllowDomains))
		copy(cfg.Network.AllowDomains, StandardDefaultAllowDomains)
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Confined read access with shell execution blockers (AntiFox defense) and credential masking
		cfg.Filesystem.DenyRead = make([]string, 0, len(DevAgentDefaultDenyPaths)+len(WebWorkerDefaultShellDenials))
		cfg.Filesystem.DenyRead = append(cfg.Filesystem.DenyRead, DevAgentDefaultDenyPaths...)
		cfg.Filesystem.DenyRead = append(cfg.Filesystem.DenyRead, WebWorkerDefaultShellDenials...)
		cfg.Filesystem.DenyWrite = make([]string, 0, len(DevAgentDefaultDenyPaths)+len(WebWorkerDefaultShellDenials)+1)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyWrite, DevAgentDefaultDenyPaths...)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyWrite, ".git")
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyWrite, WebWorkerDefaultShellDenials...)

		// 3. Static Analysis: Mandatory pre-execution AST inspection via Argus
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	case ProfileMCP, "mcp-wrap", "mcp_wrap":
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Loopback & UDS allowed, zero WAN egress by default
		cfg.Network.Airgap = false
		cfg.Network.AntiLoopback = false
		cfg.Network.AllowDomains = nil
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Strict credential and socket masks
		cfg.Filesystem.DenyRead = make([]string, len(MCPGatewayDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, MCPGatewayDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(cfg.Filesystem.DenyRead, ".git")

		// 3. Static Analysis: Strict pre-execution command vetting enabled by default (--no-vet opt-out)
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	case ProfileUntrustedAgent, "untrusted_agent", ProfileSkillInstall, "skill_install":
		cfg := DefaultConfig()
		cfg.Version = "1"
		cfg.Mode = ModeStrict

		// 1. Network: Default WAN=DENY (airgap=true) until explicit --allow-egress or --keyless-proxy is declared
		cfg.Network.Airgap = true
		cfg.Network.AntiLoopback = true
		cfg.Network.AllowDomains = nil
		cfg.Network.UnknownDomainAction = "refused"

		// 2. Filesystem: Default-deny $HOME (--strict-home) + host credential, SSH persistence, shell rc, LaunchAgents & cron lockdown
		cfg.Filesystem.StrictHome = true
		cfg.Filesystem.DenyRead = make([]string, len(UntrustedAgentDefaultDenyPaths))
		copy(cfg.Filesystem.DenyRead, UntrustedAgentDefaultDenyPaths)
		cfg.Filesystem.DenyWrite = append(append([]string(nil), UntrustedAgentDefaultDenyPaths...), ".git")

		// 3. Static Analysis: Mandatory strict pre-execution inspection
		cfg.Vetting.Enable = true
		cfg.Vetting.Strict = true

		// 4. Interactive: Non-interactive fail-closed defaults
		cfg.Interactive.PromptOnUnknownDomain = false
		cfg.Interactive.PromptTimeoutSec = 5

		return cfg, nil

	default:
		return nil, fmt.Errorf("unknown execution profile %q (available: standard, agent, dev-agent, untrusted-agent, skill-install, mcp-gateway, mcp, web-worker, strict, airgap, anti-loopback, default)", name)
	}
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

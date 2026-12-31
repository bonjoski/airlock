package profile

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/seatbelt"
)

// GenerateUntrustedAgentSeatbelt synthesizes a hardened macOS Seatbelt SBPL policy for
// third-party untrusted agent frameworks and skill-install sandboxes. It enforces WAN=DENY by default when no egress
// hosts or keyless proxy are configured, blocks loopback probing except the declared proxy
// port, and explicitly denies read/write/link access to ~/.ssh, ~/.ssh/authorized_keys,
// ~/.bashrc, ~/.zshrc, ~/.profile, ~/Library/LaunchAgents, and /etc/cron*.
func GenerateUntrustedAgentSeatbelt(p seatbelt.Params, cfg UntrustedAgentConfig) (string, error) {
	if config.IsSkillInstallProfile(p.Profile) {
		p.Profile = config.ProfileSkillInstall
	} else {
		p.Profile = UntrustedAgentProfileName
	}
	return generateHardenedUntrustedSeatbelt(p, cfg)
}

// GenerateSkillInstallSeatbelt synthesizes a hardened, strictly egress-blocked macOS Seatbelt
// SBPL policy for executing untrusted skill installers and helper scripts (RFC-2026-12-23-104).
// Any non-empty AllowEgressHosts, KeylessProxyAddr, ProxyPort, or AllowDirectNet is rejected fail-closed.
func GenerateSkillInstallSeatbelt(p seatbelt.Params, cfg UntrustedAgentConfig) (string, error) {
	if len(cfg.AllowEgressHosts) > 0 || strings.TrimSpace(cfg.KeylessProxyAddr) != "" || p.ProxyPort > 0 || p.AllowDirectNet {
		return "", fmt.Errorf("skill-install: egress hosts, keyless proxies, and direct networking are forbidden (egress-blocked profile)")
	}
	p.Profile = config.ProfileSkillInstall
	p.Airgap = true
	p.ProxyPort = 0
	p.AllowedLoopbackPorts = nil
	p.AllowDirectNet = false
	return generateHardenedUntrustedSeatbelt(p, UntrustedAgentConfig{WorkDir: cfg.WorkDir})
}

func generateHardenedUntrustedSeatbelt(p seatbelt.Params, cfg UntrustedAgentConfig) (string, error) {
	if len(cfg.AllowEgressHosts) > 0 {
		if err := ValidateEgressAllowlist(cfg.AllowEgressHosts); err != nil {
			return "", err
		}
	}

	var proxyPort int
	if cfg.KeylessProxyAddr != "" {
		ap, err := ValidateKeylessProxyAddr(cfg.KeylessProxyAddr)
		if err != nil {
			return "", err
		}
		proxyPort = int(ap.Port())
	}

	if p.WorkspaceRoot == "" && cfg.WorkDir != "" {
		p.WorkspaceRoot = cfg.WorkDir
	}
	if p.UserHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("untrusted-agent: failed to resolve user home: %w", err)
		}
		p.UserHome = home
	}

	if !config.IsUntrustedOrSkillInstallProfile(p.Profile) {
		p.Profile = UntrustedAgentProfileName
	}
	p.AntiLoopback = true
	p.StrictHome = true
	p.AllowDirectNet = false // Untrusted agents NEVER receive direct WAN socket access

	// Default WAN=DENY when neither declared egress allowlist nor keyless proxy is active
	if len(cfg.AllowEgressHosts) == 0 && cfg.KeylessProxyAddr == "" {
		p.Airgap = true
		p.ProxyPort = 0
		p.AllowedLoopbackPorts = nil
	} else if proxyPort > 0 {
		p.Airgap = false
		if p.ProxyPort == 0 {
			p.ProxyPort = proxyPort
		} else if p.ProxyPort != proxyPort {
			p.AllowedLoopbackPorts = append(p.AllowedLoopbackPorts, proxyPort)
		}
	} else {
		// AllowEgressHosts configured: if caller provided an Airlock proxy port, allow only that
		// loopback proxy; if ProxyPort == 0, Seatbelt stays fail-closed (deny network*).
		p.Airgap = (p.ProxyPort == 0)
	}

	// Ensure every host credential and persistence path is denied for BOTH read and write
	for _, deny := range untrustedAgentDefaultDenyPaths {
		if deny == ".env" || deny == ".env.*" {
			continue // Already covered by workspace secret regex rules in base template
		}
		p.ExtraDenyRead = append(p.ExtraDenyRead, deny)
		p.ExtraDenyWrite = append(p.ExtraDenyWrite, deny)
	}

	gen := seatbelt.NewGenerator()
	baseSBPL, err := gen.Generate(p)
	if err != nil {
		return "", err
	}

	// Append high-precedence persistence & cron wildcard deny block strictly after all file allows
	resolvedHome := p.UserHome
	if eval, sErr := filepath.EvalSymlinks(resolvedHome); sErr == nil && eval != "" {
		resolvedHome = eval
	}
	escHome, err := seatbelt.EscapeSBPLString(resolvedHome)
	if err != nil {
		return "", err
	}

	var extra strings.Builder
	extra.WriteString("\n;; Untrusted-Agent Persistence & SSH Lock (RFC-2026-11-27-70)\n")
	extra.WriteString("(deny file-read* file-write* file-link\n")
	fmt.Fprintf(&extra, "  (literal \"%s/.ssh/authorized_keys\")\n", escHome)
	fmt.Fprintf(&extra, "  (literal \"%s/.bashrc\")\n", escHome)
	fmt.Fprintf(&extra, "  (literal \"%s/.zshrc\")\n", escHome)
	fmt.Fprintf(&extra, "  (literal \"%s/.profile\")\n", escHome)
	fmt.Fprintf(&extra, "  (subpath \"%s/Library/LaunchAgents\")\n", escHome)
	if strings.HasPrefix(resolvedHome, "/Users/") {
		dataHome := path.Join("/System/Volumes/Data", filepath.ToSlash(resolvedHome))
		if escDataHome, dErr := seatbelt.EscapeSBPLString(dataHome); dErr == nil {
			fmt.Fprintf(&extra, "  (literal \"%s/.ssh/authorized_keys\")\n", escDataHome)
			fmt.Fprintf(&extra, "  (literal \"%s/.bashrc\")\n", escDataHome)
			fmt.Fprintf(&extra, "  (literal \"%s/.zshrc\")\n", escDataHome)
			fmt.Fprintf(&extra, "  (literal \"%s/.profile\")\n", escDataHome)
			fmt.Fprintf(&extra, "  (subpath \"%s/Library/LaunchAgents\")\n", escDataHome)
		}
	}
	extra.WriteString("  (regex #\"^/etc/cron.*\")\n")
	extra.WriteString("  (regex #\"^/private/etc/cron.*\"))\n")

	return baseSBPL + extra.String(), nil
}

// BuildUntrustedAgentLandlock synthesizes a strict fail-closed Linux Landlock LSM ruleset
// for the untrusted-agent profile. Unlike dev-agent, it omits user-writable home toolchains
// (~/.local/bin, ~/.cargo/bin, etc.) and filters out any extra paths targeting credentials
// or persistence locations (~/.ssh, ~/.bashrc, ~/.zshrc, ~/.profile, LaunchAgents, /etc/cron*).
func BuildUntrustedAgentLandlock(cfg landlock.Config, ua UntrustedAgentConfig) *landlock.Ruleset {
	wsRoot := cfg.WorkspaceRoot
	if wsRoot == "" {
		wsRoot = ua.WorkDir
	}

	denyList := UntrustedAgentDefaultDenyPaths()
	if len(cfg.ExtraDenyRead) > 0 {
		denyList = append(denyList, cfg.ExtraDenyRead...)
	}

	rs := &landlock.Ruleset{
		HandledAccessFS: landlock.AccessFSAll,
		DenyPaths:       denyList,
		WorkspaceRoot:   wsRoot,
		ScratchDir:      cfg.ScratchDir,
	}

	// Immutable system directories only (Read-Only)
	for _, sys := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin"} {
		rs.Rules = append(rs.Rules, landlock.PathRule{
			Path:   sys,
			Access: landlock.AccessFSRead,
		})
	}

	// Workspace root (Read-Write)
	if wsRoot != "" {
		rs.Rules = append(rs.Rules, landlock.PathRule{
			Path:   wsRoot,
			Access: landlock.AccessFSAll,
		})
	}

	// Per-session ephemeral scratch directory (Read-Write)
	if cfg.ScratchDir != "" {
		rs.Rules = append(rs.Rules, landlock.PathRule{
			Path:   cfg.ScratchDir,
			Access: landlock.AccessFSAll,
		})
	}

	// Filter extra allowlists strictly against forbidden credential, persistence, and ExtraDenyRead paths
	for _, p := range cfg.ExtraAllowRead {
		cleaned := strings.TrimSpace(p)
		if cleaned == "" || isUntrustedForbiddenPath(cleaned, cfg.UserHome, rs.DenyPaths) {
			continue
		}
		rs.Rules = append(rs.Rules, landlock.PathRule{
			Path:   cleaned,
			Access: landlock.AccessFSRead,
		})
	}
	for _, p := range cfg.ExtraAllowWrite {
		cleaned := strings.TrimSpace(p)
		if cleaned == "" || isUntrustedForbiddenPath(cleaned, cfg.UserHome, rs.DenyPaths) {
			continue
		}
		rs.Rules = append(rs.Rules, landlock.PathRule{
			Path:   cleaned,
			Access: landlock.AccessFSAll,
		})
	}

	return rs
}

func isUntrustedForbiddenPath(p string, userHome string, denyPaths []string) bool {
	if config.IsForbiddenPath(p) {
		return true
	}
	if landlock.IsPathDenied(p, userHome, denyPaths) {
		return true
	}
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	if norm == "/etc" {
		return true
	}
	persistenceSubstrings := []string{
		"authorized_keys",
		".bashrc",
		".zshrc",
		".profile",
		"launchagents",
		"/etc/cron",
		"/private/etc/cron",
		".azure",
	}
	for _, sub := range persistenceSubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

// UntrustedAgentSystemDenyTargets returns the non-home system persistence & socket paths
// masked by Bubblewrap under the untrusted-agent profile.
func UntrustedAgentSystemDenyTargets() []string {
	return []string{
		"/etc/crontab",
		"/etc/cron.d",
		"/etc/cron.daily",
		"/etc/cron.hourly",
		"/etc/cron.weekly",
		"/etc/cron.monthly",
		"/var/run/docker.sock",
		"/run/docker.sock",
	}
}

// AugmentBwrapRuntimeFlagsForUntrustedAgent appends capability drops, WAN=DENY network
// unsharing, /proc hardening, immutable PATH, and ambient secret unsets WITHOUT emitting
// path masks (for callers like LinuxEngine that merge & sort all path masks in a single pass).
func AugmentBwrapRuntimeFlagsForUntrustedAgent(args []string, unreadableMask string, cfg UntrustedAgentConfig) []string {
	args = append(args, "--cap-drop", "ALL")

	// Enforce default WAN=DENY via network namespace detachment when no egress/proxy configured
	if len(cfg.AllowEgressHosts) == 0 && cfg.KeylessProxyAddr == "" {
		hasUnshareNet := false
		for _, a := range args {
			if a == "--unshare-net" {
				hasUnshareNet = true
				break
			}
		}
		if !hasUnshareNet {
			args = append(args, "--unshare-net")
		}
	}

	if unreadableMask != "" {
		args = append(args,
			"--tmpfs", "/proc/sys",
			"--ro-bind-try", unreadableMask, "/proc/kcore",
		)
	}

	// Enforce immutable PATH inside bubblewrap container
	args = append(args, "--setenv", "PATH", strings.Join(untrustedAgentDefaultPATH, ":"))

	// Unset high-risk ambient credential & linker vars defensively
	for _, key := range []string{
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"ANTHROPIC_API_KEY",
		"OPENAI_API_KEY",
		"GEMINI_API_KEY",
		"GOOGLE_API_KEY",
		"GITHUB_TOKEN",
		"GH_TOKEN",
		"SSH_AUTH_SOCK",
		"LD_PRELOAD",
		"DYLD_INSERT_LIBRARIES",
		"PYTHONPATH",
		"NODE_OPTIONS",
	} {
		args = append(args, "--unsetenv", key)
	}

	return args
}

// AugmentBwrapArgsForUntrustedAgent appends Bubblewrap isolation flags for the
// untrusted-agent profile: drops all Linux capabilities, enforces network namespace
// detachment (WAN=DENY) when no egress/proxy is configured, masks host credentials,
// shell persistence files, LaunchAgents, and /etc/cron*, pins immutable PATH, and
// unsets ambient secret variables.
func AugmentBwrapArgsForUntrustedAgent(args []string, userHome string, unreadableMask string, cfg UntrustedAgentConfig) []string {
	return AugmentBwrapArgsForUntrustedAgentWithMasks(args, userHome, unreadableMask, "", cfg)
}

// AugmentBwrapArgsForUntrustedAgentWithMasks appends Bubblewrap isolation flags using
// distinct file and directory masks so directory targets never trigger ENOTDIR on mount.
func AugmentBwrapArgsForUntrustedAgentWithMasks(args []string, userHome string, unreadableMask, unreadableDirMask string, cfg UntrustedAgentConfig) []string {
	args = AugmentBwrapRuntimeFlagsForUntrustedAgent(args, unreadableMask, cfg)
	if unreadableMask != "" {
		targets := UntrustedAgentSystemDenyTargets()
		targets = append(targets, ExpandHomeDenyTargets(userHome, untrustedAgentDefaultDenyPaths)...)
		args = AppendBwrapDenyMasks(args, targets, unreadableMask, unreadableDirMask)
	}
	return args
}

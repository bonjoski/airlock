// Package seatbelt synthesizes hardened Apple Seatbelt Profile Language (SBPL)
// profiles for process confinement on macOS.
package seatbelt

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
)

//go:embed dev-agent.sb
var devAgentProfileTemplate string

//go:embed mcp.sb
var mcpProfileTemplate string

// DefaultStrictHomeToolchains enumerates read-only host package caches and runtime
// toolchains permitted inside $HOME when --strict-home flips $HOME to default-deny.
var DefaultStrictHomeToolchains = []string{
	"~/.npm",
	"~/Library/pnpm",
	"~/.local/share/pnpm",
	"~/.cache/pip",
	"~/Library/Caches/pip",
	"~/.cache/uv",
	"~/Library/Caches/uv",
	"~/go/pkg/mod",
	"~/.cache/go-build",
	"~/Library/Caches/go-build",
	"~/.cargo/registry",
	"~/.cargo/git",
	"~/Library/Caches/org.swift.swiftpm",
	"~/.cache/org.swift.swiftpm",
	"~/.swiftpm",
	"~/.cargo/bin",
	"~/.rustup",
	"~/go/bin",
	"~/.nvm",
	"~/.fnm",
	"~/.pyenv",
	"~/.local/bin",
	"~/.asdf",
	"~/.volta",
	"~/.mise",
}

// Params contains parameters interpolated into the Seatbelt Scheme profile.
type Params struct {
	Profile                     string
	UserHome                    string
	UserHomeData                string
	WorkspaceRoot               string
	WorkspaceRootEscaped        string
	ScratchDir                  string
	Airgap                      bool
	ProxyPort                   int
	AllowDirectNet              bool
	StrictHome                  bool     // Flip macOS Seatbelt $HOME from denylist to default-deny allowlist (RFC-2026-11-28-72)
	AllowedHomeToolchains       []string // Explicit read-only toolchain/cache subpaths inside UserHome
	StrictHomeMetadataAncestors []string // Computed ancestor directories between UserHome and WorkspaceRoot/ScratchDir
	ExtraAllowRead              []string
	ExtraAllowWrite             []string
	ExtraDenyRead               []string
	ExtraDenyWrite              []string
	AntiLoopback                bool
	AllowedUnixSockets          []string
	AllowedLoopbackPorts        []int
	AllowNetwork                string
	AllowNetworkPort            int
}

// Generator defines the interface for generating platform confinement profiles.
type Generator interface {
	Generate(p Params) (string, error)
}

// ProfileGenerator generates hardened macOS Seatbelt Scheme policies.
type ProfileGenerator struct{}

// NewGenerator creates a new Seatbelt profile generator.
func NewGenerator() *ProfileGenerator {
	return &ProfileGenerator{}
}

const profileTemplate = `;; Airlock Hardened Confinement Policy
(version 1)
(deny default)

(define workspace-root (if (param "WORKSPACE_ROOT") (param "WORKSPACE_ROOT") "{{.WorkspaceRoot}}"))
(define scratch-dir (if (param "SCRATCH_DIR") (param "SCRATCH_DIR") "{{.ScratchDir}}"))

;; 1. Core Process Lifecycle & System Discovery
(allow process-fork)
(allow process-exec)
(allow sysctl-read)

;; 2. Terminal and Pseudo-Device I/O & File Locking
(allow file-read* file-write*
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/random")
  (literal "/dev/urandom")
  (literal "/dev/dtracehelper")
  (regex #"^/dev/tty.*")
  (regex #"^/dev/ptmx.*"))

;; Block controlling terminal ioctl injection such as TIOCSTI (AIR-06 / V-05)
(deny file-ioctl (literal "/dev/tty"))

(allow file-lock)
(allow ipc-posix-shm*)

;; 3. Mach IPC Hardening (V-10: Neutralize Keychain, LaunchServices, Clipboard, TCC)
(deny mach-lookup
  (global-name "com.apple.securityd")
  (global-name "com.apple.CoreAuthentication.daemon")
  (global-name "com.apple.accountsd")
  (global-name "com.apple.keychainsharingreferent")
  (global-name "com.apple.coreservices.launchservicesd")
  (global-name "com.apple.pasteboard.pboard")
  (global-name "com.apple.tccd"))

(allow mach-lookup
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.trustd.agent")
  (global-name "com.apple.trustd"))

;; 4. Filesystem Read Policy: Allow system reads; denials follow all allows below
(allow file-read*)
{{if .StrictHome}}
;; 4b. Strict-Home Default-Deny $HOME Mode (RFC-2026-11-28-72)
;; Deny all reads inside $HOME by default, then re-allow ONLY workspace, scratch,
;; directory traversal metadata, and explicit read-only toolchains/caches.
(deny file-read*
  (subpath "{{.UserHome}}"){{if .UserHomeData}}
  (subpath "{{.UserHomeData}}"){{end}})
(allow file-read-metadata
  (literal "{{.UserHome}}"){{if .UserHomeData}}
  (literal "{{.UserHomeData}}"){{end}}{{range .StrictHomeMetadataAncestors}}
  (literal "{{.}}"){{end}})
(allow file-read*
  (subpath workspace-root)
  (subpath "{{.WorkspaceRoot}}")
  (subpath scratch-dir)
  (subpath "{{.ScratchDir}}"))
{{range .AllowedHomeToolchains}}
(allow file-read* (subpath "{{.}}"))
{{end}}
{{end}}
{{range .ExtraAllowRead}}
(allow file-read* (subpath "{{.}}"))
{{end}}

;; 5. Filesystem Write Policy: Strictly confined to Workspace, Scratch, and System Temp (V-03)
(deny file-write*)

(allow file-write*
  (subpath workspace-root)
  (subpath scratch-dir)
  (subpath "/tmp")
  (subpath "/private/tmp"))
{{range .ExtraAllowWrite}}
(allow file-write* (subpath "{{.}}"))
{{end}}

;; 5b. High-Precedence Credential, Secret & Metadata Denials (AIR-01 / AIR-05 / RFC-2026-11-28-72)
;; Placed strictly AFTER all file-read* and file-write* allows so denials always win.

;; Block host secrets, Locksmith vault/sockets, shell histories/rc, infra/DB creds, AI & browser stores
(deny file-read* file-write* file-link
  (subpath "{{.UserHome}}/.ssh")
  (subpath "{{.UserHome}}/.aws")
  (subpath "{{.UserHome}}/.gnupg")
  (subpath "{{.UserHome}}/.kube")
  (subpath "{{.UserHome}}/.docker")
  (subpath "{{.UserHome}}/.fabrial")
  (subpath "{{.UserHome}}/.locksmith")
  (subpath "{{.UserHome}}/.config/gh")
  (subpath "{{.UserHome}}/.config/gcloud")
  (subpath "{{.UserHome}}/.config/opencode")
  (subpath "{{.UserHome}}/.azure")
  (subpath "{{.UserHome}}/.terraform.d")
  (subpath "{{.UserHome}}/.oci")
  (subpath "{{.UserHome}}/.claude")
  (subpath "{{.UserHome}}/.codex")
  (subpath "{{.UserHome}}/Library/Keychains")
  (subpath "{{.UserHome}}/Library/Cookies")
  (subpath "{{.UserHome}}/Library/Safari")
  (subpath "{{.UserHome}}/Library/Application Support/Google/Chrome")
  (subpath "{{.UserHome}}/Library/Application Support/BraveSoftware")
  (subpath "{{.UserHome}}/Library/Application Support/Arc")
  (subpath "{{.UserHome}}/Library/Application Support/Firefox")
  (literal "{{.UserHome}}/.npmrc")
  (subpath "{{.UserHome}}/.npmrc")
  (literal "{{.UserHome}}/.pypirc")
  (subpath "{{.UserHome}}/.pypirc")
  (literal "{{.UserHome}}/.netrc")
  (subpath "{{.UserHome}}/.netrc")
  (literal "{{.UserHome}}/.git-credentials")
  (subpath "{{.UserHome}}/.git-credentials")
  (literal "{{.UserHome}}/.vault-token")
  (subpath "{{.UserHome}}/.vault-token")
  (literal "{{.UserHome}}/.pgpass")
  (subpath "{{.UserHome}}/.pgpass")
  (literal "{{.UserHome}}/.my.cnf")
  (subpath "{{.UserHome}}/.my.cnf")
  (literal "{{.UserHome}}/.s3cfg")
  (subpath "{{.UserHome}}/.s3cfg")
  (literal "{{.UserHome}}/.boto")
  (subpath "{{.UserHome}}/.boto")
  (literal "{{.UserHome}}/.cargo/credentials")
  (literal "{{.UserHome}}/.cargo/credentials.toml")
  (literal "{{.UserHome}}/.gem/credentials")
  (literal "{{.UserHome}}/.zsh_history")
  (literal "{{.UserHome}}/.bash_history")
  (literal "{{.UserHome}}/.psql_history")
  (literal "{{.UserHome}}/.rediscli_history")
  (literal "{{.UserHome}}/.zshenv")
  (literal "{{.UserHome}}/.zprofile")
  (literal "{{.UserHome}}/.zshrc")
  (literal "{{.UserHome}}/.bashrc")
  (literal "{{.UserHome}}/.bash_profile")
  (literal "{{.UserHome}}/.profile"))

{{if .UserHomeData}}
(deny file-read* file-write* file-link
  (subpath "{{.UserHomeData}}/.ssh")
  (subpath "{{.UserHomeData}}/.aws")
  (subpath "{{.UserHomeData}}/.gnupg")
  (subpath "{{.UserHomeData}}/.kube")
  (subpath "{{.UserHomeData}}/.docker")
  (subpath "{{.UserHomeData}}/.fabrial")
  (subpath "{{.UserHomeData}}/.locksmith")
  (subpath "{{.UserHomeData}}/.config/gh")
  (subpath "{{.UserHomeData}}/.config/gcloud")
  (subpath "{{.UserHomeData}}/.config/opencode")
  (subpath "{{.UserHomeData}}/.azure")
  (subpath "{{.UserHomeData}}/.terraform.d")
  (subpath "{{.UserHomeData}}/.oci")
  (subpath "{{.UserHomeData}}/.claude")
  (subpath "{{.UserHomeData}}/.codex")
  (subpath "{{.UserHomeData}}/Library/Keychains")
  (subpath "{{.UserHomeData}}/Library/Cookies")
  (subpath "{{.UserHomeData}}/Library/Safari")
  (subpath "{{.UserHomeData}}/Library/Application Support/Google/Chrome")
  (subpath "{{.UserHomeData}}/Library/Application Support/BraveSoftware")
  (subpath "{{.UserHomeData}}/Library/Application Support/Arc")
  (subpath "{{.UserHomeData}}/Library/Application Support/Firefox")
  (literal "{{.UserHomeData}}/.npmrc")
  (subpath "{{.UserHomeData}}/.npmrc")
  (literal "{{.UserHomeData}}/.pypirc")
  (subpath "{{.UserHomeData}}/.pypirc")
  (literal "{{.UserHomeData}}/.netrc")
  (subpath "{{.UserHomeData}}/.netrc")
  (literal "{{.UserHomeData}}/.git-credentials")
  (subpath "{{.UserHomeData}}/.git-credentials")
  (literal "{{.UserHomeData}}/.vault-token")
  (subpath "{{.UserHomeData}}/.vault-token")
  (literal "{{.UserHomeData}}/.pgpass")
  (subpath "{{.UserHomeData}}/.pgpass")
  (literal "{{.UserHomeData}}/.my.cnf")
  (subpath "{{.UserHomeData}}/.my.cnf")
  (literal "{{.UserHomeData}}/.s3cfg")
  (subpath "{{.UserHomeData}}/.s3cfg")
  (literal "{{.UserHomeData}}/.boto")
  (subpath "{{.UserHomeData}}/.boto")
  (literal "{{.UserHomeData}}/.cargo/credentials")
  (literal "{{.UserHomeData}}/.cargo/credentials.toml")
  (literal "{{.UserHomeData}}/.gem/credentials")
  (literal "{{.UserHomeData}}/.zsh_history")
  (literal "{{.UserHomeData}}/.bash_history")
  (literal "{{.UserHomeData}}/.psql_history")
  (literal "{{.UserHomeData}}/.rediscli_history")
  (literal "{{.UserHomeData}}/.zshenv")
  (literal "{{.UserHomeData}}/.zprofile")
  (literal "{{.UserHomeData}}/.zshrc")
  (literal "{{.UserHomeData}}/.bashrc")
  (literal "{{.UserHomeData}}/.bash_profile")
  (literal "{{.UserHomeData}}/.profile"))
{{end}}

;; Fallback defense-in-depth regex for non-standard user profiles and volume mounts
(deny file-read* file-write* file-link
  (regex #"^(/System/Volumes/Data)?/(Users|home)/[^/]+/(\.(ssh|aws|gnupg|kube|docker|fabrial|locksmith|npmrc|pypirc|netrc|git-credentials|azure|terraform\.d|vault-token|oci|pgpass|my\.cnf|s3cfg|boto|claude|codex|zsh_history|bash_history|psql_history|rediscli_history|zshenv|zprofile|zshrc|bashrc|bash_profile|profile|config/gh|config/gcloud|config/opencode|cargo/credentials|gem/credentials)|Library/(Keychains|Cookies|Safari|Application Support/(Google/Chrome|BraveSoftware|Arc|Firefox)))"))

;; Block Docker daemon socket (V-06: Localhost Pivoting)
(deny file-read* file-write* file-link
  (literal "/var/run/docker.sock")
  (literal "/private/var/run/docker.sock"))

;; Block access to launchd listeners in /tmp (V-10: ssh-agent socket protection)
(deny file-read* file-write* file-link
  (regex #"^(/private)?/tmp/com\.apple\.launchd\..*"))

;; Mask project secret files across workspace and all subdirectories (V-04 / AIR-05: strict .pem/.key masking)
(deny file-read* file-write* file-link
  (subpath (string-append workspace-root "/.env"))
  (subpath "{{.WorkspaceRoot}}/.env")
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/(.*/)?\.env(\..+)?$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/.*\.pem$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/.*\.key$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/(.*/)?(id_rsa|id_ed25519|id_ecdsa|id_dsa).*$"))
  (regex (string-append "^" "{{.WorkspaceRootEscaped}}" #"/(.*/)?(secrets|service-account)\.json$")))
{{range .ExtraDenyRead}}
(deny file-read* file-link (subpath "{{.}}"))
{{end}}

;; Prevent Workspace poisoning: protect .git directory from modification or hardlinking (V-03 / AIR-05)
(deny file-write* file-link
  (subpath (string-append workspace-root "/.git"))
  (subpath "{{.WorkspaceRoot}}/.git"))
;; Protect host-only scratch liveness lock and canary manifest from child read/tampering (RFC-2026-11-27-69)
(deny file-write* file-link
  (literal scratch-dir)
  (literal "{{.ScratchDir}}")
  (literal "/System/Volumes/Data{{.ScratchDir}}"))
(deny file-read* file-write* file-link
  (literal (string-append scratch-dir "/.lock"))
  (literal (string-append scratch-dir "/.canaries.json"))
  (literal "{{.ScratchDir}}/.lock")
  (literal "{{.ScratchDir}}/.canaries.json")
  (literal "/System/Volumes/Data{{.ScratchDir}}/.lock")
  (literal "/System/Volumes/Data{{.ScratchDir}}/.canaries.json"))
{{range .ExtraDenyWrite}}
(deny file-write* file-link (subpath "{{.}}"))
{{end}}

;; 6. Network Egress Policy (V-02 & V-08)
{{if .Airgap}}
(deny network*)
{{else if gt .ProxyPort 0}}
;; Kernel-Enforced Egress Proxy: Deny external; permit ONLY to local proxy port
(deny network*)
(allow network-outbound (to tcp "localhost:{{.ProxyPort}}"))
(allow network-inbound (local tcp "localhost:{{.ProxyPort}}"))
{{else if .AllowDirectNet}}
;; Direct external networking permitted for development
(allow network-outbound (to tcp "*:443") (to tcp "*:80"))
(allow network-outbound (to udp "*:53"))
(allow network-outbound (to tcp "*:53"))
(allow network-outbound (literal "/private/var/run/mDNSResponder") (literal "/var/run/mDNSResponder"))
{{else}}
(deny network*)
{{end}}

{{if .AntiLoopback}}
;; Anti-Loopback Confinement (CVE-2026-25253: Mitigate OpenClaw loopback control-plane pivoting)
;; Deny network-outbound to localhost / 127.0.0.1 / [::1] control planes
(deny network-outbound
  (to ip "localhost:*")
  (to tcp "localhost:8080")
  (to tcp "localhost:9090")
  (to tcp "localhost:2375")
  (to tcp "localhost:11434"))
{{if gt .ProxyPort 0}}
;; Re-allow supervisor egress proxy port
(allow network-outbound (to tcp "localhost:{{.ProxyPort}}"))
(allow network-inbound (local tcp "localhost:{{.ProxyPort}}"))
{{end}}
{{range .AllowedLoopbackPorts}}
(allow network-outbound (to tcp "localhost:{{.}}"))
{{end}}
{{end}}

{{if .AllowedUnixSockets}}
(allow network-outbound (remote unix-socket))
{{range .AllowedUnixSockets}}
;; Whitelisted Unix Domain Sockets (CVE-2026-25253: explicit IPC whitelist)
(allow network-outbound (literal "{{.}}") (subpath "{{.}}"))
(allow file-read* file-write* (literal "{{.}}") (subpath "{{.}}"))
{{end}}
{{end}}
`

// EscapeSBPLString validates and escapes a string literal before emitting it inside
// a double-quoted Apple Seatbelt SBPL string. It rejects control characters (NUL, CR, LF)
// to neutralize S-expression injection and escapes backslashes and double quotes (AIR-01).
func EscapeSBPLString(s string) (string, error) {
	if strings.ContainsAny(s, "\x00\r\n") {
		return "", fmt.Errorf("seatbelt: illegal control character in path or literal")
	}
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return escaped, nil
}

// ValidateParamValue verifies a raw value passed via sandbox-exec -D KEY=VALUE (AIR-01).
func ValidateParamValue(s string) (string, error) {
	if strings.ContainsAny(s, "\x00\r\n") {
		return "", fmt.Errorf("seatbelt: illegal control character in sandbox-exec parameter")
	}
	return s, nil
}

// SandboxExecArgs constructs parameterized sandbox-exec CLI arguments (-D WORKSPACE_ROOT=... -D SCRATCH_DIR=... -p <profile>).
func SandboxExecArgs(workspaceRoot, scratchDir, profile string, cmdArgs []string) ([]string, error) {
	if resolved, err := filepath.EvalSymlinks(workspaceRoot); err == nil && resolved != "" {
		workspaceRoot = resolved
	}
	if resolved, err := filepath.EvalSymlinks(scratchDir); err == nil && resolved != "" {
		scratchDir = resolved
	}
	if _, err := ValidateParamValue(workspaceRoot); err != nil {
		return nil, err
	}
	if _, err := ValidateParamValue(scratchDir); err != nil {
		return nil, err
	}
	args := make([]string, 0, 6+len(cmdArgs))
	args = append(args,
		"-D", "WORKSPACE_ROOT="+workspaceRoot,
		"-D", "SCRATCH_DIR="+scratchDir,
		"-p", profile,
	)
	args = append(args, cmdArgs...)
	return args, nil
}

// Generate renders the hardened Seatbelt Scheme profile string.
func (g *ProfileGenerator) Generate(p Params) (string, error) {
	if p.UserHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("seatbelt: failed to get user home directory: %w", err)
		}
		p.UserHome = home
	}

	// Reject control characters on raw inputs before symlink evaluation
	for _, rawInput := range []string{p.UserHome, p.WorkspaceRoot, p.ScratchDir} {
		if _, err := ValidateParamValue(rawInput); err != nil {
			return "", err
		}
	}

	// Canonicalize paths to resolve symlinks
	if resolved, err := filepath.EvalSymlinks(p.UserHome); err == nil {
		p.UserHome = resolved
	}
	if resolved, err := filepath.EvalSymlinks(p.WorkspaceRoot); err == nil {
		p.WorkspaceRoot = resolved
	}
	if resolved, err := filepath.EvalSymlinks(p.ScratchDir); err == nil {
		p.ScratchDir = resolved
	}

	rawUserHome := p.UserHome
	rawWorkspaceRoot := p.WorkspaceRoot

	// Determine physical data volume path on macOS (/System/Volumes/Data/Users/...)
	rawUserHomeData := ""
	if strings.HasPrefix(rawUserHome, "/Users/") {
		rawUserHomeData = path.Join("/System/Volumes/Data", filepath.ToSlash(rawUserHome))
	}

	expandAndEscapePaths := func(paths []string) ([]string, error) {
		var out []string
		for _, raw := range paths {
			if _, err := ValidateParamValue(raw); err != nil {
				return nil, err
			}
			cleaned := strings.TrimSpace(raw)
			if cleaned == "" {
				continue
			}
			if strings.HasPrefix(cleaned, "~/") {
				cleaned = path.Join(filepath.ToSlash(rawUserHome), cleaned[2:])
			}
			escaped, err := EscapeSBPLString(cleaned)
			if err != nil {
				return nil, err
			}
			out = append(out, escaped)
		}
		return out, nil
	}

	var err error
	if p.ExtraAllowRead, err = expandAndEscapePaths(p.ExtraAllowRead); err != nil {
		return "", err
	}
	if p.ExtraAllowWrite, err = expandAndEscapePaths(p.ExtraAllowWrite); err != nil {
		return "", err
	}
	if p.ExtraDenyRead, err = expandAndEscapePaths(p.ExtraDenyRead); err != nil {
		return "", err
	}
	if p.ExtraDenyWrite, err = expandAndEscapePaths(p.ExtraDenyWrite); err != nil {
		return "", err
	}
	if p.AllowedUnixSockets, err = expandAndEscapePaths(p.AllowedUnixSockets); err != nil {
		return "", err
	}

	if p.ProxyPort < 0 || p.ProxyPort > 65535 {
		return "", fmt.Errorf("seatbelt: invalid proxy port %d", p.ProxyPort)
	}
	for _, port := range p.AllowedLoopbackPorts {
		if port <= 0 || port > 65535 {
			return "", fmt.Errorf("seatbelt: invalid allowed loopback port %d", port)
		}
	}

	// Anti-loopback is default enabled for agent profiles and anti-loopback profile
	if strings.EqualFold(p.Profile, "anti-loopback") ||
		strings.EqualFold(p.Profile, "anti_loopback") ||
		strings.EqualFold(p.Profile, "dev-agent") ||
		strings.EqualFold(p.Profile, "dev_agent") ||
		strings.EqualFold(p.Profile, "untrusted-agent") ||
		strings.EqualFold(p.Profile, "untrusted_agent") ||
		strings.EqualFold(p.Profile, "mcp-gateway") ||
		strings.EqualFold(p.Profile, "mcp_gateway") ||
		strings.EqualFold(p.Profile, "agent") ||
		strings.EqualFold(p.Profile, "strict-agent") {
		p.AntiLoopback = true
	}

	// Default-deny $HOME (--strict-home) is enabled by default for untrusted-agent and strict profiles (RFC-2026-11-28-72 / RFC-2026-11-30-76).
	isUntrusted := strings.EqualFold(p.Profile, "untrusted-agent") || strings.EqualFold(p.Profile, "untrusted_agent")
	if isUntrusted || strings.EqualFold(p.Profile, "strict") {
		p.StrictHome = true
	}

	if p.StrictHome {
		rawToolchains := p.AllowedHomeToolchains
		if len(rawToolchains) == 0 {
			for _, tc := range DefaultStrictHomeToolchains {
				if isUntrusted && tc == "~/.local/bin" {
					continue
				}
				rawToolchains = append(rawToolchains, tc)
			}
		}
		if p.AllowedHomeToolchains, err = expandAndEscapePaths(rawToolchains); err != nil {
			return "", err
		}

		// Compute intermediate directory metadata ancestors between UserHome and WorkspaceRoot/ScratchDir
		// so getwd()/realpath() traversal works under default-deny $HOME without exposing sibling files.
		ancestorSet := make(map[string]struct{})
		var rawAncestors []string
		collectAncestors := func(baseHome, target string) {
			if baseHome == "" || target == "" {
				return
			}
			baseClean := path.Clean(filepath.ToSlash(baseHome))
			targetClean := path.Clean(filepath.ToSlash(target))
			if targetClean == baseClean {
				return
			}
			prefix := baseClean + "/"
			if baseClean == "/" {
				prefix = "/"
			}
			if !strings.HasPrefix(targetClean, prefix) {
				return
			}
			cur := path.Dir(targetClean)
			for cur != "" && cur != baseClean && cur != "/" && cur != "." {
				if _, seen := ancestorSet[cur]; !seen {
					ancestorSet[cur] = struct{}{}
					rawAncestors = append(rawAncestors, cur)
				}
				parent := path.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
			}
		}
		collectAncestors(rawUserHome, rawWorkspaceRoot)
		collectAncestors(rawUserHome, p.ScratchDir)
		if rawUserHomeData != "" {
			if strings.HasPrefix(rawWorkspaceRoot, "/Users/") {
				collectAncestors(rawUserHomeData, path.Join("/System/Volumes/Data", filepath.ToSlash(rawWorkspaceRoot)))
			}
			if strings.HasPrefix(p.ScratchDir, "/Users/") {
				collectAncestors(rawUserHomeData, path.Join("/System/Volumes/Data", filepath.ToSlash(p.ScratchDir)))
			}
		}
		if p.StrictHomeMetadataAncestors, err = expandAndEscapePaths(rawAncestors); err != nil {
			return "", err
		}
	}

	// Escape all dynamic path literals & regex prefixes for SBPL (AIR-01)
	if p.UserHome, err = EscapeSBPLString(rawUserHome); err != nil {
		return "", err
	}
	if rawUserHomeData != "" {
		if p.UserHomeData, err = EscapeSBPLString(rawUserHomeData); err != nil {
			return "", err
		}
	}
	if p.WorkspaceRoot, err = EscapeSBPLString(rawWorkspaceRoot); err != nil {
		return "", err
	}
	if p.ScratchDir, err = EscapeSBPLString(p.ScratchDir); err != nil {
		return "", err
	}
	if p.WorkspaceRootEscaped, err = EscapeSBPLString(regexp.QuoteMeta(rawWorkspaceRoot)); err != nil {
		return "", err
	}

	if p.AllowNetwork != "" {
		p.AllowNetwork = strings.TrimSpace(p.AllowNetwork)
		if parts := strings.Split(p.AllowNetwork, ":"); len(parts) == 2 {
			var port int
			if _, err := fmt.Sscanf(parts[1], "%d", &port); err == nil && port > 0 {
				p.AllowNetworkPort = port
			}
		} else {
			var port int
			if _, err := fmt.Sscanf(p.AllowNetwork, "%d", &port); err == nil && port > 0 {
				p.AllowNetworkPort = port
			}
		}
	}

	selectedTemplate := profileTemplate
	if strings.EqualFold(p.Profile, "dev-agent") || strings.EqualFold(p.Profile, "dev_agent") ||
		strings.EqualFold(p.Profile, "untrusted-agent") || strings.EqualFold(p.Profile, "untrusted_agent") ||
		strings.EqualFold(p.Profile, "mcp-gateway") || strings.EqualFold(p.Profile, "mcp_gateway") {
		selectedTemplate = devAgentProfileTemplate
	} else if strings.EqualFold(p.Profile, "mcp") || strings.EqualFold(p.Profile, "mcp-wrap") || strings.EqualFold(p.Profile, "mcp_wrap") {
		selectedTemplate = mcpProfileTemplate
	}

	tmpl, err := template.New("seatbelt").Parse(selectedTemplate)
	if err != nil {
		return "", fmt.Errorf("seatbelt: failed to parse template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, p); err != nil {
		return "", fmt.Errorf("seatbelt: failed to execute template: %w", err)
	}

	return strings.ReplaceAll(buf.String(), "\r\n", "\n"), nil
}

// GenerateMCP renders the dedicated MCP server wrapper Seatbelt profile.
func (g *ProfileGenerator) GenerateMCP(p Params) (string, error) {
	p.Profile = "mcp"
	return g.Generate(p)
}

// GenerateDevAgent renders the dedicated dev-agent Seatbelt profile.
func (g *ProfileGenerator) GenerateDevAgent(p Params) (string, error) {
	p.Profile = "dev-agent"
	return g.Generate(p)
}

// GenerateAntiLoopback renders the dedicated anti-loopback Seatbelt profile.
func (g *ProfileGenerator) GenerateAntiLoopback(p Params) (string, error) {
	p.Profile = "anti-loopback"
	p.AntiLoopback = true
	return g.Generate(p)
}

// GenerateMCPGateway renders the dedicated mcp-gateway Seatbelt profile.
func (g *ProfileGenerator) GenerateMCPGateway(p Params) (string, error) {
	p.Profile = "mcp-gateway"
	p.AntiLoopback = true
	return g.Generate(p)
}

// GenerateWebWorker renders the dedicated web-worker Seatbelt profile.
func (g *ProfileGenerator) GenerateWebWorker(p Params) (string, error) {
	p.Profile = "web-worker"
	return g.Generate(p)
}

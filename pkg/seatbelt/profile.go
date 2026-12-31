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
	"runtime"
	"strings"
	"text/template"

	"github.com/bonjoski/airlock/pkg/config"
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
	return SandboxExecArgsWithHome("", workspaceRoot, scratchDir, profile, cmdArgs)
}

// isSeatbeltAbs reports whether p is an absolute POSIX path for macOS Seatbelt SBPL profiles,
// or an absolute OS path when synthesizing dry-run/vet profiles on Windows.
func isSeatbeltAbs(p string) bool {
	if path.IsAbs(p) {
		return true
	}
	return runtime.GOOS == "windows" && filepath.IsAbs(p)
}

// SandboxExecArgsWithHome constructs parameterized sandbox-exec CLI arguments including optional
// -D HOME=... binding for PolinRider / InfoStealer credential and IDE denials (AIR-01 / RFC-2026-11-27-67).
func SandboxExecArgsWithHome(userHome, workspaceRoot, scratchDir, profile string, cmdArgs []string) ([]string, error) {
	if userHome != "" {
		if _, err := ValidateParamValue(userHome); err != nil {
			return nil, err
		}
		if !isSeatbeltAbs(userHome) {
			return nil, fmt.Errorf("seatbelt: HOME parameter must be an absolute path")
		}
		if runtime.GOOS == "windows" {
			userHome = path.Clean(filepath.ToSlash(userHome))
		} else {
			if resolved, err := filepath.EvalSymlinks(userHome); err == nil && resolved != "" {
				userHome = resolved
			}
			userHome = filepath.Clean(userHome)
		}
		if userHome != "/" {
			userHome = strings.TrimRight(userHome, "/")
		}
		if _, err := ValidateParamValue(userHome); err != nil {
			return nil, err
		}
	}
	if _, err := ValidateParamValue(workspaceRoot); err != nil {
		return nil, err
	}
	if _, err := ValidateParamValue(scratchDir); err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if resolved, err := filepath.EvalSymlinks(workspaceRoot); err == nil && resolved != "" {
			workspaceRoot = resolved
		}
		if resolved, err := filepath.EvalSymlinks(scratchDir); err == nil && resolved != "" {
			scratchDir = resolved
		}
	}
	if _, err := ValidateParamValue(workspaceRoot); err != nil {
		return nil, err
	}
	if _, err := ValidateParamValue(scratchDir); err != nil {
		return nil, err
	}
	args := make([]string, 0, 8+len(cmdArgs))
	if userHome != "" {
		args = append(args, "-D", "HOME="+userHome)
	}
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

	for _, rawInput := range []string{p.UserHome, p.WorkspaceRoot, p.ScratchDir} {
		if _, err := ValidateParamValue(rawInput); err != nil {
			return "", err
		}
	}

	p.UserHome = resolveSeatbeltBestEffort(p.UserHome)
	p.WorkspaceRoot = resolveSeatbeltBestEffort(p.WorkspaceRoot)
	p.ScratchDir = resolveSeatbeltBestEffort(p.ScratchDir)

	rawUserHome := p.UserHome
	rawWorkspaceRoot := p.WorkspaceRoot
	rawUserHomeData := ""
	if strings.HasPrefix(rawUserHome, "/Users/") {
		rawUserHomeData = path.Join("/System/Volumes/Data", filepath.ToSlash(rawUserHome))
	}

	if err := validateAndPrepareSBPLPaths(&p, rawUserHome, rawUserHomeData, rawWorkspaceRoot); err != nil {
		return "", err
	}

	if err := validateSBPLPorts(p); err != nil {
		return "", err
	}

	applySBPLProfileDefaults(&p)

	if p.StrictHome {
		if err := populateStrictHomePaths(&p, rawUserHome, rawUserHomeData, rawWorkspaceRoot); err != nil {
			return "", err
		}
	}

	if err := escapeCoreSBPLParams(&p, rawUserHome, rawUserHomeData, rawWorkspaceRoot); err != nil {
		return "", err
	}

	return renderSBPLTemplate(p)
}

func validateSBPLPorts(p Params) error {
	if p.ProxyPort < 0 || p.ProxyPort > 65535 {
		return fmt.Errorf("seatbelt: invalid proxy port %d", p.ProxyPort)
	}
	for _, port := range p.AllowedLoopbackPorts {
		if port <= 0 || port > 65535 {
			return fmt.Errorf("seatbelt: invalid allowed loopback port %d", port)
		}
	}
	return nil
}

func applySBPLProfileDefaults(p *Params) {
	if strings.EqualFold(p.Profile, "anti-loopback") ||
		strings.EqualFold(p.Profile, "anti_loopback") ||
		strings.EqualFold(p.Profile, "dev-agent") ||
		strings.EqualFold(p.Profile, "dev_agent") ||
		config.IsUntrustedOrSkillInstallProfile(p.Profile) ||
		strings.EqualFold(p.Profile, "mcp-gateway") ||
		strings.EqualFold(p.Profile, "mcp_gateway") ||
		strings.EqualFold(p.Profile, "agent") ||
		strings.EqualFold(p.Profile, "strict-agent") {
		p.AntiLoopback = true
	}
	if config.IsUntrustedOrSkillInstallProfile(p.Profile) || strings.EqualFold(p.Profile, "strict") {
		p.StrictHome = true
	}
}

func populateStrictHomePaths(p *Params, rawUserHome, rawUserHomeData, rawWorkspaceRoot string) error {
	isUntrusted := config.IsUntrustedOrSkillInstallProfile(p.Profile)
	rawToolchains := p.AllowedHomeToolchains
	if len(rawToolchains) == 0 {
		for _, tc := range DefaultStrictHomeToolchains {
			if isUntrusted && tc == "~/.local/bin" {
				continue
			}
			rawToolchains = append(rawToolchains, tc)
		}
	}
	var err error
	if p.AllowedHomeToolchains, err = expandAndEscapeSBPLPaths(rawUserHome, rawToolchains); err != nil {
		return err
	}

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
	p.StrictHomeMetadataAncestors, err = expandAndEscapeSBPLPaths(rawUserHome, rawAncestors)
	return err
}

func escapeCoreSBPLParams(p *Params, rawUserHome, rawUserHomeData, rawWorkspaceRoot string) error {
	var err error
	if p.UserHome, err = EscapeSBPLString(rawUserHome); err != nil {
		return err
	}
	if rawUserHomeData != "" {
		if p.UserHomeData, err = EscapeSBPLString(rawUserHomeData); err != nil {
			return err
		}
	}
	if p.WorkspaceRoot, err = EscapeSBPLString(rawWorkspaceRoot); err != nil {
		return err
	}
	if p.ScratchDir, err = EscapeSBPLString(p.ScratchDir); err != nil {
		return err
	}
	if p.WorkspaceRootEscaped, err = EscapeSBPLString(regexp.QuoteMeta(rawWorkspaceRoot)); err != nil {
		return err
	}
	return nil
}

func renderSBPLTemplate(p Params) (string, error) {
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
		config.IsUntrustedOrSkillInstallProfile(p.Profile) ||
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

// Package profile provides centralized security definitions and profiles
// for specialized Airlock execution contexts, including dev-agent and mcp-gateway.
package profile

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/seatbelt"
)

// MCPGatewayProfileName is the canonical profile identifier for MCP gateway and registry instances.
const MCPGatewayProfileName = "mcp-gateway"

// MCPGatewayDefaultDenyPaths enumerates sensitive host directories and credential files
// that must be strictly masked from MCP gateway and registry workloads (CVE-2026-125926; single source of truth from pkg/config).
var MCPGatewayDefaultDenyPaths = append([]string(nil), config.MCPGatewayDefaultDenyPaths...)

// GenerateMCPGatewaySeatbelt synthesizes a macOS Seatbelt profile for an MCP gateway,
// enforcing strict isolation of host credentials and anti-loopback controls.
func GenerateMCPGatewaySeatbelt(p seatbelt.Params) (string, error) {
	p.Profile = MCPGatewayProfileName
	p.AntiLoopback = true

	// Expand MCP gateway deny paths into ExtraDenyRead
	if p.UserHome != "" {
		for _, deny := range MCPGatewayDefaultDenyPaths {
			if strings.HasPrefix(deny, "~/") {
				p.ExtraDenyRead = append(p.ExtraDenyRead, path.Join(filepath.ToSlash(p.UserHome), deny[2:]))
			} else {
				p.ExtraDenyRead = append(p.ExtraDenyRead, deny)
			}
		}
	}

	gen := seatbelt.NewGenerator()
	return gen.Generate(p)
}

// BuildMCPGatewayLandlock synthesizes the Landlock LSM ruleset for Linux MCP gateways.
// MCPGatewayDefaultDenyPaths are injected into cfg.ExtraDenyRead BEFORE filtering ExtraAllowRead/Write/Sockets.
func BuildMCPGatewayLandlock(cfg landlock.Config) *landlock.Ruleset {
	cfg.ExtraDenyRead = append(append([]string(nil), cfg.ExtraDenyRead...), MCPGatewayDefaultDenyPaths...)
	return landlock.BuildDevAgentRuleset(cfg)
}

// AugmentBwrapArgsForMCPGateway appends Bubblewrap isolation flags required
// for MCP gateway isolation, including network capability dropping and credential masking.
func AugmentBwrapArgsForMCPGateway(args []string, userHome string, unreadableMask string) []string {
	return AugmentBwrapArgsForMCPGatewayWithMasks(args, userHome, unreadableMask, "")
}

// AugmentBwrapArgsForMCPGatewayWithMasks appends Bubblewrap isolation flags using distinct
// file and directory masks so directory targets never trigger ENOTDIR on mount.
func AugmentBwrapArgsForMCPGatewayWithMasks(args []string, userHome string, unreadableMask, unreadableDirMask string) []string {
	// Drop all capabilities
	args = append(args, "--cap-drop", "ALL")

	if unreadableMask != "" {
		args = append(args,
			"--tmpfs", "/proc/sys",
			"--ro-bind-try", unreadableMask, "/proc/kcore",
		)

		targets := ExpandHomeDenyTargets(userHome, MCPGatewayDefaultDenyPaths)
		args = AppendBwrapDenyMasks(args, targets, unreadableMask, unreadableDirMask)
	}

	return args
}

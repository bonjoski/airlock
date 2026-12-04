// Package profile provides centralized security definitions and profiles
// for specialized Airlock execution contexts, including mcp hermetic wrapper.
package profile

import (
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/seatbelt"
)

// MCPProfileName is the canonical profile identifier for hermetic MCP wrapper executions.
const MCPProfileName = "mcp"

// MCPDefaultDenyPaths enumerates sensitive host directories and credential files
// that are strictly denied read/write access under the hermetic MCP profile (single source of truth from pkg/config).
var MCPDefaultDenyPaths = append([]string(nil), config.MCPGatewayDefaultDenyPaths...)

// GenerateMCPSeatbelt synthesizes the hardened macOS Seatbelt Scheme profile for MCP servers.
func GenerateMCPSeatbelt(p seatbelt.Params) (string, error) {
	p.Profile = MCPProfileName
	gen := seatbelt.NewGenerator()
	return gen.Generate(p)
}

// BuildMCPLandlock synthesizes the Landlock LSM ruleset for Linux MCP servers.
// MCPDefaultDenyPaths are injected into cfg.ExtraDenyRead BEFORE filtering ExtraAllowRead/Write/Sockets.
func BuildMCPLandlock(cfg landlock.Config) *landlock.Ruleset {
	cfg.ExtraDenyRead = append(append([]string(nil), cfg.ExtraDenyRead...), MCPDefaultDenyPaths...)
	return landlock.BuildDevAgentRuleset(cfg)
}

// AugmentBwrapArgsForMCP appends Bubblewrap isolation flags required
// for MCP server isolation, including capability dropping and credential masking.
func AugmentBwrapArgsForMCP(args []string, userHome string, unreadableMask string) []string {
	return AugmentBwrapArgsForMCPWithMasks(args, userHome, unreadableMask, "")
}

// AugmentBwrapArgsForMCPWithMasks appends Bubblewrap isolation flags using distinct
// file and directory masks so directory targets never trigger ENOTDIR on mount.
func AugmentBwrapArgsForMCPWithMasks(args []string, userHome string, unreadableMask, unreadableDirMask string) []string {
	// Drop dangerous capabilities (CAP_SYS_ADMIN, CAP_PTRACE, CAP_NET_RAW)
	args = append(args, "--cap-drop", "ALL")

	if unreadableMask != "" {
		args = append(args,
			"--tmpfs", "/proc/sys",
			"--ro-bind-try", unreadableMask, "/proc/kcore",
		)

		targets := ExpandHomeDenyTargets(userHome, MCPDefaultDenyPaths)
		args = AppendBwrapDenyMasks(args, targets, unreadableMask, unreadableDirMask)
	}

	return args
}

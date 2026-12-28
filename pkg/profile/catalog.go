package profile

import (
	"fmt"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
)

// ProfileInfo is the declarative single source of truth describing each built-in
// Airlock execution profile. CLI help, `airlock profile list/show`, shell completions,
// and CI `llms.txt` drift tests all derive from this catalog.
type ProfileInfo struct {
	Name              string   `json:"name"`
	Category          string   `json:"category"`
	Summary           string   `json:"summary"`
	UseWhen           string   `json:"use_when"`
	NetworkPosture    string   `json:"network_posture"`
	EgressSummary     string   `json:"egress_summary"`
	LoopbackSummary   string   `json:"loopback_summary"`
	PathSummary       string   `json:"path_summary"`
	StrictHome        bool     `json:"strict_home"`
	VetStrict         bool     `json:"vet_strict"`
	AntiLoopback      bool     `json:"anti_loopback"`
	Airgap            bool     `json:"airgap"`
	DeprecatedAliasOf string   `json:"deprecated_alias_of,omitempty"`
	Aliases           []string `json:"aliases,omitempty"`
	AllowedDomains    []string `json:"allowed_domains,omitempty"`
	DenyRead          []string `json:"deny_read,omitempty"`
	DenyWrite         []string `json:"deny_write,omitempty"`
}

// ProfileCategory constants define grouped sections for `airlock profile list`.
const (
	CategoryBuildsAndPackages = "Builds & Package Managers"
	CategoryCodingAgents      = "Coding Agents"
	CategoryRuntimesAndMCP    = "Runtimes & MCP"
)

// ProfileDiff describes concrete rule differences between two profiles.
type ProfileDiff struct {
	Left             string   `json:"left"`
	Right            string   `json:"right"`
	ChangedFlags     []string `json:"changed_flags,omitempty"`
	AddedDomains     []string `json:"added_domains,omitempty"`
	RemovedDomains   []string `json:"removed_domains,omitempty"`
	AddedDenyRead    []string `json:"added_deny_read,omitempty"`
	RemovedDenyRead  []string `json:"removed_deny_read,omitempty"`
	AddedDenyWrite   []string `json:"added_deny_write,omitempty"`
	RemovedDenyWrite []string `json:"removed_deny_write,omitempty"`
	Identical        bool     `json:"identical"`
}

var builtinCatalog = []ProfileInfo{
	{
		Name:            config.ProfileStandard,
		Category:        CategoryBuildsAndPackages,
		Summary:         "Baseline hardened sandbox for polyglot package managers & builds (Go, Rust, Node, Python, Swift)",
		UseWhen:         "Daily local installs, tests, and builds that need curated package registries.",
		NetworkPosture:  "curated-registries (refuse unknown)",
		EgressSummary:   "registries",
		LoopbackSummary: "allow",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    false,
		Airgap:          false,
		Aliases:         []string{config.ProfileDefault},
	},
	{
		Name:            config.ProfileAgent,
		Category:        CategoryCodingAgents,
		Summary:         "Autonomous coding assistants with AI model API egress, anti-loopback, and auto-leased agent keys",
		UseWhen:         "Running trusted AI assistants that talk to Anthropic/OpenAI/Gemini and need Locksmith auto-leases.",
		NetworkPosture:  "ai-apis + registries + anti-loopback",
		EgressSummary:   "ai+registries",
		LoopbackSummary: "blocked",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    true,
		Airgap:          false,
	},
	{
		Name:            config.ProfileDevAgent,
		Category:        CategoryCodingAgents,
		Summary:         "Interactive coding agents with expanded host credential masking (~/.ssh, ~/.aws, ~/.gnupg, ~/.config/gh)",
		UseWhen:         "Interactive or headless coding agents (Claude Code, Codex, Aider) operating on your repo without auto-leasing.",
		NetworkPosture:  "ai-apis + registries + anti-loopback",
		EgressSummary:   "ai+registries",
		LoopbackSummary: "blocked",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    true,
		Airgap:          false,
	},
	{
		Name:            config.ProfileUntrustedAgent,
		Category:        CategoryCodingAgents,
		Summary:         "Strict confinement for third-party agent frameworks (immutable PATH, --strict-home, --vet-strict, WAN=DENY)",
		UseWhen:         "Running unfamiliar or third-party agent runtimes; add --allow-egress or --keyless-proxy for API access.",
		NetworkPosture:  "WAN=DENY (declared --allow-egress or --keyless-proxy only)",
		EgressSummary:   "none (opt-in)",
		LoopbackSummary: "blocked",
		PathSummary:     "immutable",
		StrictHome:      true,
		VetStrict:       true,
		AntiLoopback:    true,
		Airgap:          true,
	},
	{
		Name:            config.ProfileSkillInstall,
		Category:        CategoryBuildsAndPackages,
		Summary:         "Strictly egress-blocked skill installer sandbox (WAN=DENY, --strict-home, immutable PATH, no ~/.ssh/~/.locksmith/keychain)",
		UseWhen:         "Executing downloaded skill installers or helper scripts offline after argus vet-workspace and oathgate checkpoint.",
		NetworkPosture:  "WAN=DENY (strictly egress-blocked)",
		EgressSummary:   "blocked",
		LoopbackSummary: "blocked",
		PathSummary:     "immutable",
		StrictHome:      true,
		VetStrict:       true,
		AntiLoopback:    true,
		Airgap:          true,
	},
	{
		Name:            config.ProfileStrict,
		Category:        CategoryBuildsAndPackages,
		Summary:         "Default-deny $HOME (--strict-home) with strict Argus/Siren pre-execution vetting (--vet-strict)",
		UseWhen:         "High-assurance local builds and CI verification where $HOME must be allowlist-only.",
		NetworkPosture:  "proxy-filtered",
		EgressSummary:   "proxy",
		LoopbackSummary: "allow",
		PathSummary:     "inherited",
		StrictHome:      true,
		VetStrict:       true,
		AntiLoopback:    false,
		Airgap:          false,
	},
	{
		Name:            config.ProfileAirgap,
		Category:        CategoryBuildsAndPackages,
		Summary:         "Total offline kernel isolation (denies all outbound network traffic)",
		UseWhen:         "Offline builds, auditing untrusted repos, or zero-egress code exploration.",
		NetworkPosture:  "WAN=DENY (offline)",
		EgressSummary:   "offline",
		LoopbackSummary: "offline",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    false,
		Airgap:          true,
	},
	{
		Name:            config.ProfileAntiLoopback,
		Category:        CategoryRuntimesAndMCP,
		Summary:         "Hardened anti-loopback confinement blocking host localhost control-plane probing (CVE-2026-25253)",
		UseWhen:         "Blocking localhost SSRF/control-plane pivoting (8080, 9090, 2375, 11434) while retaining curated egress.",
		NetworkPosture:  "ai-apis + registries + strict anti-loopback",
		EgressSummary:   "ai+registries",
		LoopbackSummary: "blocked",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    true,
		Airgap:          false,
	},
	{
		Name:            config.ProfileMCPGateway,
		Category:        CategoryRuntimesAndMCP,
		Summary:         "Model Context Protocol gateways with anti-loopback and credential isolation (CVE-2026-125926)",
		UseWhen:         "Confining local MCP gateways that connect to remote APIs without accessing host credentials or localhost.",
		NetworkPosture:  "ai-apis + registries + anti-loopback",
		EgressSummary:   "ai+registries",
		LoopbackSummary: "blocked",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    true,
		Airgap:          false,
	},
	{
		Name:            config.ProfileMCP,
		Category:        CategoryRuntimesAndMCP,
		Summary:         "Hermetic MCP server wrapper with zero WAN egress and explicit loopback/UDS allowances",
		UseWhen:         "Used by `airlock mcp wrap` to confine stdio MCP servers offline.",
		NetworkPosture:  "WAN=DENY (loopback/UDS only)",
		EgressSummary:   "wan=deny",
		LoopbackSummary: "uds/loopback",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    false,
		Airgap:          false,
	},
	{
		Name:            config.ProfileWebWorker,
		Category:        CategoryRuntimesAndMCP,
		Summary:         "Web application runtimes defended against webshell execution (blocks /bin/sh, bash, zsh, python3)",
		UseWhen:         "Confining local web servers or SSR workers against command-injection shell spawns.",
		NetworkPosture:  "curated-registries",
		EgressSummary:   "registries",
		LoopbackSummary: "allow",
		PathSummary:     "inherited",
		StrictHome:      false,
		VetStrict:       true,
		AntiLoopback:    false,
		Airgap:          false,
	},
	{
		Name:              config.ProfileDefault,
		Category:          CategoryBuildsAndPackages,
		Summary:           "Deprecated alias for 'standard' (use --profile standard)",
		UseWhen:           "Legacy compatibility only; prefer --profile standard.",
		NetworkPosture:    "curated-registries (refuse unknown)",
		EgressSummary:     "registries",
		LoopbackSummary:   "allow",
		PathSummary:       "inherited",
		StrictHome:        false,
		VetStrict:         true,
		AntiLoopback:      false,
		Airgap:            false,
		DeprecatedAliasOf: config.ProfileStandard,
	},
}

// Catalog returns hydrated ProfileInfo entries synced directly with pkg/config built-in profiles.
func Catalog() []ProfileInfo {
	out := make([]ProfileInfo, 0, len(builtinCatalog))
	for _, entry := range builtinCatalog {
		hydrated := entry
		if cfg, err := config.GetBuiltinProfile(entry.Name); err == nil && cfg != nil {
			hydrated.StrictHome = cfg.Filesystem.StrictHome
			hydrated.VetStrict = cfg.Vetting.Strict
			hydrated.AntiLoopback = cfg.Network.AntiLoopback
			hydrated.Airgap = cfg.Network.Airgap
			hydrated.AllowedDomains = append([]string(nil), cfg.Network.AllowDomains...)
			hydrated.DenyRead = append([]string(nil), cfg.Filesystem.DenyRead...)
			hydrated.DenyWrite = append([]string(nil), cfg.Filesystem.DenyWrite...)
		}
		out = append(out, hydrated)
	}
	return out
}

// CanonicalNames returns non-deprecated canonical profile names in display order.
func CanonicalNames() []string {
	var names []string
	for _, entry := range builtinCatalog {
		if entry.DeprecatedAliasOf != "" {
			continue
		}
		names = append(names, entry.Name)
	}
	return names
}

// Lookup resolves a profile name (including underscore variants and aliases) to its hydrated ProfileInfo.
func Lookup(name string) (ProfileInfo, bool) {
	norm := strings.ToLower(strings.TrimSpace(name))
	norm = strings.ReplaceAll(norm, "_", "-")
	if norm == "" {
		norm = config.ProfileStandard
	}
	if norm == "mcp-wrap" {
		norm = config.ProfileMCP
	}
	if norm == "strict-agent" {
		norm = config.ProfileAntiLoopback
	}
	for _, item := range Catalog() {
		if item.Name == norm {
			return item, true
		}
	}
	return ProfileInfo{}, false
}

func stringSetDiff(left, right []string) (added, removed []string) {
	lset := make(map[string]struct{}, len(left))
	rset := make(map[string]struct{}, len(right))
	for _, s := range left {
		lset[s] = struct{}{}
	}
	for _, s := range right {
		rset[s] = struct{}{}
		if _, ok := lset[s]; !ok {
			added = append(added, s)
		}
	}
	for _, s := range left {
		if _, ok := rset[s]; !ok {
			removed = append(removed, s)
		}
	}
	return added, removed
}

// Diff computes a deterministic comparison between two resolved ProfileInfo definitions.
func Diff(a, b ProfileInfo) ProfileDiff {
	d := ProfileDiff{Left: a.Name, Right: b.Name}
	if a.StrictHome != b.StrictHome {
		d.ChangedFlags = append(d.ChangedFlags, fmt.Sprintf("strict_home: %t -> %t", a.StrictHome, b.StrictHome))
	}
	if a.VetStrict != b.VetStrict {
		d.ChangedFlags = append(d.ChangedFlags, fmt.Sprintf("vet_strict: %t -> %t", a.VetStrict, b.VetStrict))
	}
	if a.AntiLoopback != b.AntiLoopback {
		d.ChangedFlags = append(d.ChangedFlags, fmt.Sprintf("anti_loopback: %t -> %t", a.AntiLoopback, b.AntiLoopback))
	}
	if a.Airgap != b.Airgap {
		d.ChangedFlags = append(d.ChangedFlags, fmt.Sprintf("airgap: %t -> %t", a.Airgap, b.Airgap))
	}
	if a.PathSummary != b.PathSummary {
		d.ChangedFlags = append(d.ChangedFlags, fmt.Sprintf("path: %s -> %s", a.PathSummary, b.PathSummary))
	}
	d.AddedDomains, d.RemovedDomains = stringSetDiff(a.AllowedDomains, b.AllowedDomains)
	d.AddedDenyRead, d.RemovedDenyRead = stringSetDiff(a.DenyRead, b.DenyRead)
	d.AddedDenyWrite, d.RemovedDenyWrite = stringSetDiff(a.DenyWrite, b.DenyWrite)
	d.Identical = len(d.ChangedFlags) == 0 && len(d.AddedDomains) == 0 && len(d.RemovedDomains) == 0 &&
		len(d.AddedDenyRead) == 0 && len(d.RemovedDenyRead) == 0 && len(d.AddedDenyWrite) == 0 && len(d.RemovedDenyWrite) == 0
	return d
}

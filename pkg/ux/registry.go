package ux

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/bonjoski/airlock/pkg/profile"
)

// Canonical Airlock CLI exit codes (RFC-2026-11-30-76).
// Reconciled across the binary, AGENTS.md, and llms.txt.
const (
	ExitSuccess         = 0   // Success (including --help, version, explain, healthy or CONFINED-only doctor)
	ExitError           = 1   // Runtime / unhealthy doctor / generic tool error
	ExitUsage           = 2   // CLI usage / unknown flag / invalid config syntax
	ExitPolicyBlocked   = 30  // Pre-flight policy / airlock vet --strict / Siren violation blocked
	ExitSecretViolation = 40  // Fail-closed secret scrub / MCP credential boundary violation
	ExitSandboxDenied   = 126 // Kernel sandbox execution denial (EPERM / EACCES / unsupported OS fail-closed)
	ExitCommandNotFound = 127 // Target command binary not found
)

// ExitCodeSpec documents a single canonical exit code.
type ExitCodeSpec struct {
	Code      int    `json:"code"`
	Meaning   string `json:"meaning"`
	EmittedBy string `json:"emitted_by"`
}

// CanonicalExitCodes returns the authoritative Airlock exit-code contract in ascending order.
func CanonicalExitCodes() []ExitCodeSpec {
	return []ExitCodeSpec{
		{Code: ExitSuccess, Meaning: "Success (including --help, version, explain, healthy or CONFINED-only doctor)", EmittedBy: "All commands"},
		{Code: ExitError, Meaning: "Runtime / unhealthy doctor / generic tool error", EmittedBy: "doctor, runtime failures"},
		{Code: ExitUsage, Meaning: "CLI usage / unknown flag / invalid config syntax", EmittedBy: "All flag parsers (UB-CLI-v2)"},
		{Code: ExitPolicyBlocked, Meaning: "Pre-flight policy / airlock vet --strict / Siren violation blocked", EmittedBy: "vet, pre-exec policy gate"},
		{Code: ExitSecretViolation, Meaning: "Fail-closed secret scrub / MCP credential boundary violation", EmittedBy: "mcp, redact gate"},
		{Code: ExitSandboxDenied, Meaning: "Kernel sandbox execution denial (EPERM / EACCES / unsupported OS fail-closed)", EmittedBy: "run, exec"},
		{Code: ExitCommandNotFound, Meaning: "Target command binary not found", EmittedBy: "run, exec"},
	}
}

// CommandGroup defines the 5 task-oriented sections for root `airlock --help`.
type CommandGroup string

const (
	GroupStartHere      CommandGroup = "Start Here"
	GroupRunAndSandbox  CommandGroup = "Run & Sandbox"
	GroupSetupAndDoctor CommandGroup = "Setup & Doctor"
	GroupPolicyAndAudit CommandGroup = "Policy & Audit"
	GroupMCP            CommandGroup = "MCP"
)

// GroupOrder defines the canonical display order for root help sections.
var GroupOrder = []CommandGroup{
	GroupStartHere,
	GroupRunAndSandbox,
	GroupSetupAndDoctor,
	GroupPolicyAndAudit,
	GroupMCP,
}

// FlagSpec describes a CLI flag in the declarative registry.
type FlagSpec struct {
	Name       string `json:"name"`
	Short      string `json:"short,omitempty"`
	Arg        string `json:"arg,omitempty"`
	Summary    string `json:"summary"`
	Advanced   bool   `json:"advanced,omitempty"`
	Deprecated bool   `json:"deprecated,omitempty"`
	HumanOnly  bool   `json:"human_only,omitempty"`
}

// CommandSpec describes a top-level Airlock command in the declarative registry.
type CommandSpec struct {
	Name        string       `json:"name"`
	Aliases     []string     `json:"aliases,omitempty"`
	Group       CommandGroup `json:"group"`
	Usage       string       `json:"usage"`
	Summary     string       `json:"summary"`
	Subcommands []string     `json:"subcommands,omitempty"`
}

// ExplainTopics lists the canonical topics accepted by `airlock explain`.
var ExplainTopics = []string{
	"sandbox",
	"shims",
	"seatbelt",
	"landlock",
	"ssh",
	"worktree",
	"profiles",
	"strict-home",
	"egress",
}

// HumanOnlyBoundaries documents flags/actions that AI agents should NOT invoke without explicit human consent.
var HumanOnlyBoundaries = []string{
	"--net",
	"--allow-egress",
	"--egress-preset",
	"--no-vet",
	"--lease-secret",
	"shim install",
}

// ProfileCatalog returns the live profile catalog directly from pkg/profile.
func ProfileCatalog() []profile.ProfileInfo {
	return profile.Catalog()
}

// ProfileNamesCSV returns a comma-separated string of canonical profile names synced from pkg/profile.
func ProfileNamesCSV() string {
	return strings.Join(profile.CanonicalNames(), ", ")
}

// CommandRegistry returns the single source of truth for all top-level Airlock commands.
func CommandRegistry() []CommandSpec {
	return []CommandSpec{
		{
			Name:    "doctor",
			Group:   GroupStartHere,
			Usage:   "airlock doctor [--json] [--all] [--only-issues] [--strict-posture] [--why] [--quiet] [--fix] [--ai] [--workspace <path>]",
			Summary: "Check kernel sandbox readiness, caches, shims, and $HOME posture (nested-sandbox aware)",
		},
		{
			Name:    "init",
			Group:   GroupStartHere,
			Usage:   "airlock init [--type <node|python|rust|go|swift|agent|general>] [--output <path>] [--force]",
			Summary: "Generate a project-tailored airlock.yaml policy file",
		},
		{
			Name:    "explain",
			Group:   GroupStartHere,
			Usage:   "airlock explain [sandbox|shims|seatbelt|landlock|ssh|worktree|profiles|strict-home|egress|--last] [--why] [--json]",
			Summary: "Calm progressive-disclosure explanations of sandbox boundaries, profiles, or --last denial",
		},
		{
			Name:    "run",
			Aliases: []string{"exec"},
			Group:   GroupRunAndSandbox,
			Usage:   "airlock run [flags] -- <command> [args...]",
			Summary: "Execute a command inside sub-15ms OS kernel confinement (use --dry-run to preview)",
		},
		{
			Name:        "profile",
			Aliases:     []string{"profiles"},
			Group:       GroupRunAndSandbox,
			Usage:       "airlock profile [list|show <name>|diff <a> <b>] [--json] [--quiet]",
			Summary:     "List built-in execution profiles, inspect policy rules, or diff two profiles",
			Subcommands: []string{"list", "show", "diff"},
		},
		{
			Name:        "shim",
			Group:       GroupSetupAndDoctor,
			Usage:       "airlock shim [install|uninstall|list|status] [--target <dir>] [--json] [--quiet]",
			Summary:     "Manage transparent $PATH package-manager shims and inspect activation status",
			Subcommands: []string{"install", "uninstall", "list", "status"},
		},
		{
			Name:        "config",
			Group:       GroupSetupAndDoctor,
			Usage:       "airlock config [validate|show] [--config <path>] [--json] [--quiet]",
			Summary:     "Validate declarative airlock.yaml guardrails or display effective config",
			Subcommands: []string{"validate", "show"},
		},
		{
			Name:    "gc",
			Group:   GroupSetupAndDoctor,
			Usage:   "airlock gc [--base <dir>] [--max-age <dur>] [--dry-run] [--json] [--quiet]",
			Summary: "Safely reclaim abandoned /tmp/airlock-* scratch dirs using non-blocking flock liveness guards",
		},
		{
			Name:        "completion",
			Group:       GroupSetupAndDoctor,
			Usage:       "airlock completion [zsh|bash|fish]",
			Summary:     "Emit dynamic shell completion script driven by the live command registry",
			Subcommands: []string{"zsh", "bash", "fish"},
		},
		{
			Name:    "version",
			Group:   GroupSetupAndDoctor,
			Usage:   "airlock version [--json] [--quiet]",
			Summary: "Print Airlock semantic version and build metadata",
		},
		{
			Name:    "vet",
			Group:   GroupPolicyAndAudit,
			Usage:   "airlock vet [--strict] [--dir <path>] [--profile <name>] [--config <path>] [--sbpl <path>] [--json] [--why] [-- <command>]",
			Summary: "Run Argus supply-chain analysis and Siren hard-boundary profile linting (exits 30 on findings)",
		},
		{
			Name:        "policy",
			Group:       GroupPolicyAndAudit,
			Usage:       "airlock policy <manifest|validate> [--json|--stdin]",
			Summary:     "Emit canonical PPMS v1 policy manifest or validate EPVP v1 policy blocks via stdin",
			Subcommands: []string{"manifest", "validate"},
		},
		{
			Name:        "audit",
			Group:       GroupPolicyAndAudit,
			Usage:       "airlock audit [list|tail|stats|export|prune] [flags]",
			Summary:     "Query, stream, summarize, export, or prune ~/.airlock/audit.log telemetry",
			Subcommands: []string{"list", "tail", "stats", "export", "prune"},
		},
		{
			Name:        "mcp",
			Group:       GroupMCP,
			Usage:       "airlock mcp [wrap [flags] -- <command> [args...]]",
			Summary:     "Run stdio MCP server or wrap an external MCP server inside an offline sandbox",
			Subcommands: []string{"wrap"},
		},
	}
}

// RunFlags returns the declarative specification of flags accepted by `airlock run` / `airlock exec`.
func RunFlags() []FlagSpec {
	return []FlagSpec{
		// Core flags shown in default `airlock --help`
		{Name: "profile", Short: "p", Arg: "<name>", Summary: fmt.Sprintf("Execution profile (%s)", ProfileNamesCSV())},
		{Name: "strict-home", Summary: "Flip macOS Seatbelt $HOME from denylist to default-deny allowlist"},
		{Name: "airgap", Summary: "Total offline kernel isolation (denies all outbound network traffic)"},
		{Name: "allow-egress", Arg: "<hosts>", Summary: "Comma-separated declared API/registry hostnames (rejects wildcards/RFC1918/IMDS on untrusted-agent)", HumanOnly: true},
		{Name: "egress-preset", Arg: "<presets>", Summary: "Polyglot CDN presets (node, python, rust, go, swift)", HumanOnly: true},
		{Name: "dry-run", Short: "n", Summary: "Preview compiled SBPL/Landlock policy, mounts, and scrubbed env keys (zero execs, zero leases)"},
		{Name: "config", Arg: "<path>", Summary: "Path to declarative airlock.yaml policy file (airlock.yaml > .airlock.yaml)"},
		{Name: "json", Short: "j", Summary: "Emit structured JSON output (or UB-CLI-v2 FixForwardError JSON on errors)"},
		{Name: "why", Short: "w", Summary: "Progressive disclosure: expand confinement rationale and remediation guidance"},

		// Advanced flags shown with `airlock --help --all`
		{Name: "net", Summary: "Permit direct external outbound networking (development escape hatch; human-approved only)", Advanced: true, HumanOnly: true},
		{Name: "allow-domain", Arg: "<hosts>", Summary: "Deprecated alias for --allow-egress (prefer --allow-egress)", Advanced: true, Deprecated: true},
		{Name: "keyless-proxy", Arg: "<ip:port>", Summary: "Strict loopback proxy (127.0.0.1:<port> or [::1]:<port>) for keyless credential swapping", Advanced: true},
		{Name: "keep-env", Arg: "<vars>", Summary: "Comma-separated list of host environment variable keys to preserve", Advanced: true},
		{Name: "vet", Summary: "Enable Argus pre-execution static analysis inspection", Advanced: true},
		{Name: "vet-strict", Summary: "Fail closed / block execution on High or Critical security findings (exit 30)", Advanced: true},
		{Name: "no-vet", Summary: "Explicitly disable default pre-execution command vetting", Advanced: true, HumanOnly: true},
		{Name: "argus", Arg: "<path>", Summary: "Path to external argus binary analyzer", Advanced: true},
		{Name: "vetpkg", Arg: "<path>", Summary: "Deprecated alias for --argus", Advanced: true, Deprecated: true},
		{Name: "microvm", Summary: "Tier 2 confinement via Aegisbox hypervisor MicroVM", Advanced: true},
		{Name: "lease-secret", Arg: "<keys>", Summary: "Comma-separated secrets to lease dynamically via Locksmith", Advanced: true, HumanOnly: true},
		{Name: "session-ticket", Arg: "<ticket>", Summary: "Session ticket for autonomous agent batch loops", Advanced: true},
		{Name: "non-interactive", Summary: "Headless non-interactive pipe execution (for autonomous agent loops)", Advanced: true},
		{Name: "workspace", Arg: "<path>", Summary: "Override the detected workspace root directory", Advanced: true},
		{Name: "scratch-base", Arg: "<dir>", Summary: "Base directory for ephemeral scratch space allocation", Advanced: true},
		{Name: "honeytokens", Summary: "Plant profile-safe opt-in canary decoys in virtual HOME with proxy/DNS tripwires", Advanced: true},
		{Name: "debug", Summary: "Verbose diagnostics (e.g. static ELF capability pre-pass)", Advanced: true},
		{Name: "quiet", Short: "q", Summary: "Suppress non-essential terminal output", Advanced: true},
	}
}

// RenderRootHelp writes the task-grouped root help output to w.
// When showAll is false, it shows the 5 concise task groups and core flags with a pointer to `--help --all`.
func RenderRootHelp(w io.Writer, showAll bool) {
	_, _ = fmt.Fprintln(w, "Airlock — Sub-15ms Zero-Trust Workstation Sandbox for Package Managers & AI Agents")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  airlock <command> [flags] [args...]")
	_, _ = fmt.Fprintln(w, "  airlock run [flags] -- <command> [args...]")
	_, _ = fmt.Fprintln(w, "  airlock <executable> [args...]   (shorthand for `airlock run -- <executable>`)")

	cmds := CommandRegistry()
	for _, group := range GroupOrder {
		var groupCmds []CommandSpec
		for _, c := range cmds {
			if c.Group == group {
				groupCmds = append(groupCmds, c)
			}
		}
		if len(groupCmds) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(w, "\n%s:\n", group)
		for _, c := range groupCmds {
			label := c.Name
			if len(c.Aliases) > 0 {
				label = fmt.Sprintf("%s (%s)", c.Name, strings.Join(c.Aliases, ", "))
			}
			_, _ = fmt.Fprintf(w, "  %-18s %s\n", label, c.Summary)
		}
	}

	_, _ = fmt.Fprintln(w, "\nCore Run Flags:")
	for _, f := range RunFlags() {
		if f.Advanced {
			continue
		}
		_, _ = fmt.Fprintf(w, "  %-24s %s\n", formatFlagSpecLabel(f), f.Summary)
	}

	if showAll {
		_, _ = fmt.Fprintln(w, "\nAdvanced Run Flags:")
		for _, f := range RunFlags() {
			if !f.Advanced {
				continue
			}
			_, _ = fmt.Fprintf(w, "  %-24s %s\n", formatFlagSpecLabel(f), f.Summary)
		}
		_, _ = fmt.Fprintln(w, "\nCanonical Exit Codes:")
		for _, ec := range CanonicalExitCodes() {
			_, _ = fmt.Fprintf(w, "  %-4d %s\n", ec.Code, ec.Meaning)
		}
	} else {
		_, _ = fmt.Fprintln(w, "\nRun `airlock --help --all` to list all advanced flags and canonical exit codes.")
		_, _ = fmt.Fprintln(w, "Run `airlock <command> --help` for detailed subcommand flags.")
	}
}

func formatFlagSpecLabel(f FlagSpec) string {
	var parts []string
	if f.Short != "" {
		parts = append(parts, "-"+f.Short)
	}
	name := "--" + f.Name
	if f.Arg != "" {
		name += " " + f.Arg
	}
	parts = append(parts, name)
	return strings.Join(parts, ", ")
}

// RenderFlagSetHelp formats a Go *flag.FlagSet with POSIX `--double-dash` flags (never single-dash
// `-strict` or `-json` for multi-character flags) and writes it cleanly to STDOUT.
func RenderFlagSetHelp(w io.Writer, usageHeader string, fs *flag.FlagSet) {
	if strings.TrimSpace(usageHeader) != "" {
		_, _ = fmt.Fprintln(w, strings.TrimRight(usageHeader, "\n"))
	} else if fs != nil && fs.Name() != "" {
		_, _ = fmt.Fprintf(w, "Usage: %s [flags]\n", fs.Name())
	}

	if fs == nil {
		return
	}

	var flags []*flag.Flag
	fs.VisitAll(func(f *flag.Flag) {
		flags = append(flags, f)
	})
	if len(flags) == 0 {
		return
	}

	sort.Slice(flags, func(i, j int) bool {
		return flags[i].Name < flags[j].Name
	})

	_, _ = fmt.Fprintln(w, "\nFlags:")
	for _, f := range flags {
		prefix := "--"
		if len(f.Name) == 1 {
			prefix = "-"
		}
		typeName, usage := flag.UnquoteUsage(f)
		label := prefix + f.Name
		if typeName != "" {
			label += " <" + typeName + ">"
		}
		defNote := ""
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
			defNote = fmt.Sprintf(" (default: %s)", f.DefValue)
		}
		_, _ = fmt.Fprintf(w, "  %-24s %s%s\n", label, usage, defNote)
	}
}

// normalizeGoFlagParseErr converts Go flag's single-dash multi-char error format
// ("flag provided but not defined: -bogus-flag") into canonical POSIX double-dash syntax ("--bogus-flag").
func normalizeGoFlagParseErr(raw string) string {
	const prefix = "flag provided but not defined: -"
	if idx := strings.Index(raw, prefix); idx != -1 {
		rest := raw[idx+len(prefix):]
		name := rest
		suffix := ""
		if sp := strings.IndexAny(rest, " \t\n"); sp != -1 {
			name = rest[:sp]
			suffix = rest[sp:]
		}
		trimmed := strings.TrimLeft(name, "-")
		if len(trimmed) > 1 {
			return raw[:idx] + "unknown flag --" + trimmed + suffix
		}
		if len(trimmed) == 1 {
			return raw[:idx] + "unknown flag -" + trimmed + suffix
		}
	}
	return raw
}

// FormatUnknownFlagError constructs a UB-CLI-v2 FixForwardError (exit 2) for flag parsing errors.
func FormatUnknownFlagError(cmdName, parseErr, remediationCmd string) *FixForwardError {
	cleanCmd := sanitizeSingleLine(cmdName)
	if cleanCmd == "" {
		cleanCmd = "airlock"
	}
	cleanErr := normalizeGoFlagParseErr(sanitizeSingleLine(parseErr))
	summary := fmt.Sprintf("Invalid flag for %s: %s", cleanCmd, cleanErr)
	if remediationCmd == "" {
		remediationCmd = cleanCmd + " --help"
	}
	whyOneLiner := fmt.Sprintf("Run `%s --help` to see all supported flags and syntax.", cleanCmd)
	if cleanCmd == "airlock" {
		whyOneLiner = "Run `airlock --help` (or `airlock --help --all`) to see supported commands and flags."
	}
	return &FixForwardError{
		Tool:           "airlock",
		Code:           "AIRLOCK_CLI_USAGE_ERROR",
		Summary:        summary,
		RemediationCmd: remediationCmd,
		WhyOneLiner:    whyOneLiner,
		DeepWhy:        fmt.Sprintf("Flag parser for %q rejected the provided arguments (%s). Use `--help` for canonical double-dash flags or `airlock --help --all` for the complete flag catalog.", cleanCmd, cleanErr),
		References:     []string{"UB-CLI-v2", "RFC-2026-11-30-76"},
		ExitCode:       ExitUsage,
	}
}

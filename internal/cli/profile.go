package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/ux"
)

func runProfile(args []string, stdout, stderr io.Writer) int {
	usage := `Airlock Profile — Execution Profile Catalog & Policy Inspector

Usage:
  airlock profile list [--json] [-q|--quiet]
  airlock profile show <name> [--json] [-q|--quiet]
  airlock profile diff <a> <b> [--json] [-q|--quiet]

Subcommands:
  list  List all built-in execution profiles grouped by role
  show  Inspect resolved network, filesystem, and vetting rules for a specific profile
  diff  Compare flags, egress domains, and filesystem masks between two profiles`

	if len(args) == 0 {
		return runProfileList(nil, stdout, stderr)
	}

	first := args[0]
	switch first {
	case "help", "-h", "--help":
		_, _ = fmt.Fprintln(stdout, usage)
		return ux.ExitSuccess
	case "list":
		return runProfileList(args[1:], stdout, stderr)
	case "show":
		return runProfileShow(args[1:], stdout, stderr)
	case "diff":
		return runProfileDiff(args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(first, "-") {
			// Allow `airlock profile --json` or `airlock profile --quiet` as shorthand for `profile list`
			return runProfileList(args, stdout, stderr)
		}
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CLI_USAGE_ERROR",
			Summary:        fmt.Sprintf("Unknown profile action %q (supported: list, show, diff)", first),
			RemediationCmd: "airlock profile --help",
			WhyOneLiner:    "Use `airlock profile list`, `airlock profile show <name>`, or `airlock profile diff <a> <b>`.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}
}

func runProfileList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock profile list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output profile catalog as structured JSON")
	quiet := fs.Bool("quiet", false, "Print profile names only (one per line)")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock profile list [--json] [-q|--quiet]\n\nList all built-in execution profiles synced directly from pkg/profile."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock profile list --help"); handled {
		return code
	}

	catalog := ux.ProfileCatalog()
	if isJSONOutput(*asJSON) {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(catalog)
		return ux.ExitSuccess
	}

	if *quiet {
		for _, p := range catalog {
			if p.DeprecatedAliasOf != "" {
				continue
			}
			_, _ = fmt.Fprintln(stdout, p.Name)
		}
		return ux.ExitSuccess
	}

	groups := []string{
		profile.CategoryBuildsAndPackages,
		profile.CategoryCodingAgents,
		profile.CategoryRuntimesAndMCP,
	}
	_, _ = fmt.Fprintln(stdout, "Airlock Execution Profiles:")
	for _, cat := range groups {
		_, _ = fmt.Fprintf(stdout, "\n%s:\n", cat)
		_, _ = fmt.Fprintf(stdout, "  %-20s %-14s %-12s %-11s %-10s %-9s %s\n", "PROFILE", "EGRESS", "LOOPBACK", "STRICT-HOME", "VET-STRICT", "PATH", "SUMMARY")
		_, _ = fmt.Fprintf(stdout, "  %-20s %-14s %-12s %-11s %-10s %-9s %s\n", "--------------------", "--------------", "------------", "-----------", "----------", "---------", "----------------------------------------")
		for _, p := range catalog {
			if p.DeprecatedAliasOf != "" || p.Category != cat {
				continue
			}
			displayName := p.Name
			if p.Name == config.ProfileStandard {
				displayName = "standard (default)"
			}
			sh := "no"
			if p.StrictHome {
				sh = "yes"
			}
			vs := "no"
			if p.VetStrict {
				vs = "yes"
			}
			_, _ = fmt.Fprintf(stdout, "  %-20s %-14s %-12s %-11s %-10s %-9s %s\n", displayName, p.EgressSummary, p.LoopbackSummary, sh, vs, p.PathSummary, p.Summary)
		}
	}
	_, _ = fmt.Fprintln(stdout, "\nDeprecated aliases:")
	for _, p := range catalog {
		if p.DeprecatedAliasOf != "" {
			_, _ = fmt.Fprintf(stdout, "  %-20s -> %s (%s)\n", p.Name, p.DeprecatedAliasOf, p.Summary)
		}
	}
	_, _ = fmt.Fprintln(stdout, "\nRun `airlock profile show <name>` or `airlock profile diff <a> <b>`, or `airlock explain profiles --why`.")
	return ux.ExitSuccess
}

func runProfileDiff(args []string, stdout, stderr io.Writer) int {
	var flagArgs, posArgs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else {
			posArgs = append(posArgs, a)
		}
	}
	fs := flag.NewFlagSet("airlock profile diff", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output profile diff as structured JSON")
	quiet := fs.Bool("quiet", false, "Compact summary output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock profile diff <left> <right> [--json] [-q|--quiet]\n\nCompare security posture, egress domains, and filesystem masks across two Airlock profiles."
	if handled, code := parseFlagSet(fs, flagArgs, stdout, stderr, usage, "airlock profile diff --help"); handled {
		return code
	}
	effectiveJSON := isJSONOutput(*asJSON)
	if len(posArgs) != 2 {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CLI_USAGE_ERROR",
			Summary:        fmt.Sprintf("`airlock profile diff` expects two profile names (got %d)", len(posArgs)),
			RemediationCmd: "airlock profile diff standard strict",
			WhyOneLiner:    fmt.Sprintf("Available profiles: %s.", ux.ProfileNamesCSV()),
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}
	left, okL := profile.Lookup(posArgs[0])
	if !okL {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_UNKNOWN_PROFILE",
			Summary:        fmt.Sprintf("Unknown execution profile %q", posArgs[0]),
			RemediationCmd: "airlock profile list",
			WhyOneLiner:    fmt.Sprintf("Available profiles: %s.", ux.ProfileNamesCSV()),
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}
	right, okR := profile.Lookup(posArgs[1])
	if !okR {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_UNKNOWN_PROFILE",
			Summary:        fmt.Sprintf("Unknown execution profile %q", posArgs[1]),
			RemediationCmd: "airlock profile list",
			WhyOneLiner:    fmt.Sprintf("Available profiles: %s.", ux.ProfileNamesCSV()),
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}

	diff := profile.Diff(left, right)
	if effectiveJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(diff)
		return ux.ExitSuccess
	}
	if *quiet {
		_, _ = fmt.Fprintf(stdout, "%s -> %s: identical=%t flags=%d domains=+%d/-%d\n", diff.Left, diff.Right, diff.Identical, len(diff.ChangedFlags), len(diff.AddedDomains), len(diff.RemovedDomains))
		return ux.ExitSuccess
	}
	_, _ = fmt.Fprintf(stdout, "Profile Diff: %s -> %s\n", diff.Left, diff.Right)
	if diff.Identical {
		_, _ = fmt.Fprintln(stdout, "  No rule differences.")
		return ux.ExitSuccess
	}
	for _, f := range diff.ChangedFlags {
		_, _ = fmt.Fprintf(stdout, "  [~] %s\n", f)
	}
	for _, d := range diff.AddedDomains {
		_, _ = fmt.Fprintf(stdout, "  [+] domain: %s\n", d)
	}
	for _, d := range diff.RemovedDomains {
		_, _ = fmt.Fprintf(stdout, "  [-] domain: %s\n", d)
	}
	for _, p := range diff.AddedDenyRead {
		_, _ = fmt.Fprintf(stdout, "  [+] deny_read: %s\n", p)
	}
	for _, p := range diff.RemovedDenyRead {
		_, _ = fmt.Fprintf(stdout, "  [-] deny_read: %s\n", p)
	}
	for _, p := range diff.AddedDenyWrite {
		_, _ = fmt.Fprintf(stdout, "  [+] deny_write: %s\n", p)
	}
	for _, p := range diff.RemovedDenyWrite {
		_, _ = fmt.Fprintf(stdout, "  [-] deny_write: %s\n", p)
	}
	return ux.ExitSuccess
}

func runProfileShow(args []string, stdout, stderr io.Writer) int {
	// Separate positional profile name from flags so both `profile show strict --json` and `profile show --json strict` work.
	var flagArgs []string
	var posArgs []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else {
			posArgs = append(posArgs, a)
		}
	}

	fs := flag.NewFlagSet("airlock profile show", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output profile specification as structured JSON")
	quiet := fs.Bool("quiet", false, "Print compact one-line profile summary")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := fmt.Sprintf("Usage: airlock profile show <name> [--json] [-q|--quiet]\n\nInspect resolved rules for an Airlock execution profile (%s).", ux.ProfileNamesCSV())
	if handled, code := parseFlagSet(fs, flagArgs, stdout, stderr, usage, "airlock profile show --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	if len(posArgs) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CLI_USAGE_ERROR",
			Summary:        "Missing profile name for `airlock profile show <name>`",
			RemediationCmd: "airlock profile list",
			WhyOneLiner:    fmt.Sprintf("Available profiles: %s.", ux.ProfileNamesCSV()),
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}

	info, ok := profile.Lookup(posArgs[0])
	if !ok {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_UNKNOWN_PROFILE",
			Summary:        fmt.Sprintf("Unknown execution profile %q", posArgs[0]),
			RemediationCmd: "airlock profile list",
			WhyOneLiner:    fmt.Sprintf("Available profiles: %s.", ux.ProfileNamesCSV()),
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}

	if effectiveJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
		return ux.ExitSuccess
	}

	if *quiet {
		_, _ = fmt.Fprintf(stdout, "%s: strict_home=%v vet_strict=%v airgap=%v anti_loopback=%v\n",
			info.Name, info.StrictHome, info.VetStrict, info.Airgap, info.AntiLoopback)
		return ux.ExitSuccess
	}

	_, _ = fmt.Fprintf(stdout, "Airlock Profile: %s\n", info.Name)
	_, _ = fmt.Fprintln(stdout, strings.Repeat("=", 17+len(info.Name)))
	if info.DeprecatedAliasOf != "" {
		_, _ = fmt.Fprintf(stdout, "Notice:          Deprecated alias for %q\n", info.DeprecatedAliasOf)
	}
	_, _ = fmt.Fprintf(stdout, "Summary:         %s\n", info.Summary)
	_, _ = fmt.Fprintf(stdout, "Use When:        %s\n", info.UseWhen)
	_, _ = fmt.Fprintf(stdout, "Network:         %s (airgap=%v, anti_loopback=%v)\n", info.NetworkPosture, info.Airgap, info.AntiLoopback)
	_, _ = fmt.Fprintf(stdout, "$HOME Posture:   strict_home=%v\n", info.StrictHome)
	_, _ = fmt.Fprintf(stdout, "Pre-Exec Vet:    vet_strict=%v\n", info.VetStrict)
	if len(info.AllowedDomains) > 0 {
		_, _ = fmt.Fprintf(stdout, "Allowed Domains (%d): %s\n", len(info.AllowedDomains), strings.Join(info.AllowedDomains, ", "))
	} else {
		_, _ = fmt.Fprintln(stdout, "Allowed Domains: (none by default)")
	}
	if len(info.DenyRead) > 0 {
		_, _ = fmt.Fprintf(stdout, "Explicit Deny Read (%d): %s\n", len(info.DenyRead), strings.Join(info.DenyRead, ", "))
	}
	_, _ = fmt.Fprintf(stdout, "\nPreview compiled kernel rules: airlock run --profile %s --dry-run -- true\n", info.Name)
	return ux.ExitSuccess
}

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/ux"
)

func runAuditWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printAuditUsage(stdout)
		return ux.ExitSuccess
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "list":
		return runAuditList(subArgs, stdout, stderr)
	case "tail":
		return runAuditTail(ctx, subArgs, stdout, stderr)
	case "stats":
		return runAuditStats(subArgs, stdout, stderr)
	case "export":
		return runAuditExport(subArgs, stdout, stderr)
	case "prune":
		return runAuditPrune(subArgs, stdout, stderr)
	case "help", "-h", "--help":
		printAuditUsage(stdout)
		return ux.ExitSuccess
	default:
		if strings.HasPrefix(sub, "-") {
			ffe := ux.FormatUnknownFlagError("airlock audit", fmt.Sprintf("flag provided but not defined: %s", sub), "airlock audit --help")
			_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
			return ux.ExitUsage
		}
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CLI_USAGE_ERROR",
			Summary:        fmt.Sprintf("Unknown audit subcommand %q (supported: list, tail, stats, export, prune)", sub),
			RemediationCmd: "airlock audit --help",
			WhyOneLiner:    "Use `airlock audit list`, `tail`, `stats`, `export`, or `prune` to query or maintain ~/.airlock/audit.log.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}
}

func printAuditUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Airlock Audit — Telemetry & Security Violation Query Engine

Usage:
  airlock audit list [--limit N] [--type TYPE] [--status STATUS] [--search STR] [--since TIME] [--json] [-q|--quiet]
  airlock audit tail [-n N] [-f] [--json] [-q|--quiet]
  airlock audit stats [--since TIME] [--json] [-q|--quiet]
  airlock audit export [--format json|csv] [--output FILE] [--type TYPE] [--status STATUS] [--since TIME]
  airlock audit prune --older-than <dur> [--dry-run] [--json] [-q|--quiet]

Subcommands:
  list    Display structured audit records matching filters
  tail    Stream and follow real-time audit logs
  stats   Aggregate telemetry metrics (executions, egress denials, DNS tunneling, top domains)
  export  Export audit log in JSON or CSV format
  prune   Atomically prune audit log records older than a specified duration (e.g. 7d, 30d, 24h)`)
}

func parseSinceTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	s = strings.TrimSpace(s)
	if dur, err := parseHumanDuration(s); err == nil {
		return time.Now().Add(-dur), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02 15:04:05", s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("invalid time/duration format: %s", s)
}

func runAuditList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock audit list", flag.ContinueOnError)
	limit := fs.Int("limit", 0, "Maximum number of records to return")
	recType := fs.String("type", "", "Filter by record type (exec, network, dns, security)")
	status := fs.String("status", "", "Filter by status (allow, deny, blocked)")
	search := fs.String("search", "", "Filter by substring in command, host, domain, details")
	sinceStr := fs.String("since", "", "Filter by time/duration (e.g. 1h, 24h, 7d, 2026-09-28T00:00:00Z)")
	asJSON := fs.Bool("json", false, "Output results as JSON")
	quiet := fs.Bool("quiet", false, "Suppress table headers and empty notices")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock audit list [flags]\n\nDisplay structured audit records matching filters."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock audit list --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	engine, err := audit.DefaultQueryEngine()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitError
	}

	sinceTime, err := parseSinceTime(*sinceStr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitUsage
	}

	filter := audit.Filter{
		RecordType: *recType,
		Status:     *status,
		Search:     *search,
		Since:      sinceTime,
		Limit:      *limit,
	}

	records, err := engine.Query(filter)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: failed to query logs: %v\n", err)
		return ux.ExitError
	}
	if records == nil {
		records = []audit.Entry{}
	}

	if effectiveJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(records); err != nil {
			_, _ = fmt.Fprintf(stderr, "airlock audit: failed to output JSON: %v\n", err)
			return ux.ExitError
		}
		return ux.ExitSuccess
	}

	if len(records) == 0 {
		if !*quiet {
			_, _ = fmt.Fprintln(stdout, "No audit records matching criteria found.")
		}
		return ux.ExitSuccess
	}

	if !*quiet {
		_, _ = fmt.Fprintf(stdout, "%-19s  %-18s  %-7s  %s\n", "TIMESTAMP", "TYPE", "STATUS", "SUMMARY")
		_, _ = fmt.Fprintf(stdout, "%-19s  %-18s  %-7s  %s\n", "-------------------", "------------------", "-------", "----------------------------------------")
	}
	for _, rec := range records {
		_, _ = fmt.Fprintln(stdout, audit.FormatEntryLine(rec))
	}
	return ux.ExitSuccess
}

func runAuditTail(parentCtx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock audit tail", flag.ContinueOnError)
	lines := fs.Int("n", 10, "Number of preceding lines to show")
	fs.IntVar(lines, "lines", 10, "Number of preceding lines to show")
	follow := fs.Bool("f", false, "Follow log stream in real time")
	fs.BoolVar(follow, "follow", false, "Follow log stream in real time")
	asJSON := fs.Bool("json", false, "Output tailed records as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock audit tail [flags]\n\nDisplay or stream recent records from ~/.airlock/audit.log."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock audit tail --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	engine, err := audit.DefaultQueryEngine()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitError
	}

	if effectiveJSON && !*follow {
		records, err := engine.Query(audit.Filter{Limit: *lines})
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "airlock audit: failed to query logs: %v\n", err)
			return ux.ExitError
		}
		if records == nil {
			records = []audit.Entry{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(records)
		return ux.ExitSuccess
	}

	if *quiet && !*follow {
		return ux.ExitSuccess
	}

	ctx, cancel := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := engine.Tail(ctx, *lines, *follow, stdout); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "airlock audit: tail error: %v\n", err)
		return ux.ExitError
	}
	return ux.ExitSuccess
}

func runAuditStats(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock audit stats", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output statistics as JSON")
	sinceStr := fs.String("since", "", "Filter statistics by time/duration (e.g. 1h, 24h, 7d)")
	quiet := fs.Bool("quiet", false, "Emit compact single-line summary")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock audit stats [flags]\n\nAggregate telemetry metrics from ~/.airlock/audit.log."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock audit stats --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	engine, err := audit.DefaultQueryEngine()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitError
	}

	sinceTime, err := parseSinceTime(*sinceStr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitUsage
	}

	stats, err := engine.Stats(audit.Filter{Since: sinceTime})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: failed to calculate stats: %v\n", err)
		return ux.ExitError
	}

	if effectiveJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(stats); err != nil {
			_, _ = fmt.Fprintf(stderr, "airlock audit: failed to output JSON: %v\n", err)
			return ux.ExitError
		}
		return ux.ExitSuccess
	}

	if *quiet {
		_, _ = fmt.Fprintf(stdout, "records=%d executions=%d denied_egress=%d blocked_dns=%d violations=%d\n",
			stats.TotalRecords, stats.TotalExecutions, stats.DeniedEgressAttempts, stats.BlockedDNSTunneling, stats.SecurityEvents)
		return ux.ExitSuccess
	}

	_, _ = fmt.Fprintln(stdout, "Airlock Audit Telemetry Summary")
	_, _ = fmt.Fprintln(stdout, "===============================")
	_, _ = fmt.Fprintf(stdout, "Total Records:               %d\n", stats.TotalRecords)
	_, _ = fmt.Fprintf(stdout, "Total Executions:            %d\n", stats.TotalExecutions)
	_, _ = fmt.Fprintf(stdout, "Allowed Network Egress:      %d\n", stats.AllowedEgressAttempts)
	_, _ = fmt.Fprintf(stdout, "Denied Network Egress:       %d\n", stats.DeniedEgressAttempts)
	_, _ = fmt.Fprintf(stdout, "Allowed DNS Queries:         %d\n", stats.AllowedDNSQueries)
	_, _ = fmt.Fprintf(stdout, "Blocked DNS Tunneling:       %d\n", stats.BlockedDNSTunneling)
	_, _ = fmt.Fprintf(stdout, "Security Policy Violations:  %d\n", stats.SecurityEvents)

	_, _ = fmt.Fprintln(stdout, "\nTop Accessed Domains:")
	if len(stats.TopDomains) == 0 {
		_, _ = fmt.Fprintln(stdout, "  (none)")
	} else {
		for i, dom := range stats.TopDomains {
			_, _ = fmt.Fprintf(stdout, "  %d. %-30s (%d)\n", i+1, dom.Domain, dom.Count)
		}
	}

	_, _ = fmt.Fprintln(stdout, "\nTop Executed Commands:")
	if len(stats.TopCommands) == 0 {
		_, _ = fmt.Fprintln(stdout, "  (none)")
	} else {
		for i, cmd := range stats.TopCommands {
			_, _ = fmt.Fprintf(stdout, "  %d. %-30s (%d)\n", i+1, cmd.Command, cmd.Count)
		}
	}
	return ux.ExitSuccess
}

func runAuditExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock audit export", flag.ContinueOnError)
	format := fs.String("format", "json", "Export format: json or csv")
	output := fs.String("output", "", "Output file path (default stdout)")
	recType := fs.String("type", "", "Filter by record type (exec, network, dns, security)")
	status := fs.String("status", "", "Filter by status (allow, deny, blocked)")
	sinceStr := fs.String("since", "", "Filter by time/duration")

	usage := "Usage: airlock audit export [flags]\n\nExport filtered audit log entries in JSON or CSV format."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock audit export --help"); handled {
		return code
	}

	engine, err := audit.DefaultQueryEngine()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitError
	}

	sinceTime, err := parseSinceTime(*sinceStr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitUsage
	}

	records, err := engine.Query(audit.Filter{
		RecordType: *recType,
		Status:     *status,
		Since:      sinceTime,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: failed to query records: %v\n", err)
		return ux.ExitError
	}

	outWriter := stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "airlock audit: failed to create output file %s: %v\n", *output, err)
			return ux.ExitError
		}
		defer func() { _ = f.Close() }()
		outWriter = f
	}

	exportFmt := audit.ExportFormat(strings.ToLower(*format))
	if err := engine.Export(records, exportFmt, outWriter); err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: export failed: %v\n", err)
		return ux.ExitError
	}

	if *output != "" {
		_, _ = fmt.Fprintf(stdout, "Exported %d audit records to %s (%s)\n", len(records), *output, exportFmt)
	}
	return ux.ExitSuccess
}

func runAuditPrune(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock audit prune", flag.ContinueOnError)
	olderThanStr := fs.String("older-than", "", "Delete audit records older than duration (e.g. 7d, 30d, 24h)")
	dryRun := fs.Bool("dry-run", false, "Preview how many records would be pruned without modifying the log")
	asJSON := fs.Bool("json", false, "Output prune report as structured JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential terminal output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock audit prune --older-than <dur> [--dry-run] [--json] [-q|--quiet]\n\nAtomically prune old records from ~/.airlock/audit.log."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock audit prune --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	if strings.TrimSpace(*olderThanStr) == "" {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CLI_USAGE_ERROR",
			Summary:        "Missing required flag --older-than <dur> for airlock audit prune",
			RemediationCmd: "airlock audit prune --older-than 30d --dry-run",
			WhyOneLiner:    "Specify a positive retention window (e.g. 24h, 7d, 30d) so recent audit entries are preserved.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}

	dur, err := parseHumanDuration(*olderThanStr)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_INVALID_DURATION",
			Summary:        fmt.Sprintf("Invalid --older-than duration %q: %v", *olderThanStr, err),
			RemediationCmd: "airlock audit prune --older-than 30d --dry-run",
			WhyOneLiner:    "Use a positive duration such as 24h, 7d, or 30d.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}

	engine, err := audit.DefaultQueryEngine()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: %v\n", err)
		return ux.ExitError
	}

	res, err := engine.Prune(dur, *dryRun)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock audit: prune failed: %v\n", err)
		return ux.ExitError
	}

	if effectiveJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return ux.ExitSuccess
	}

	if *quiet {
		return ux.ExitSuccess
	}

	verb := "Pruned"
	if res.DryRun {
		verb = "Would prune"
	}
	_, _ = fmt.Fprintf(stdout, "Airlock Audit Prune (%s): %s %d record(s) older than %s (%d kept)\n",
		res.LogPath, verb, res.Removed, *olderThanStr, res.Kept)
	return ux.ExitSuccess
}

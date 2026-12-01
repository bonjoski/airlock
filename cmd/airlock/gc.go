package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/ux"
)

func runGC(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock gc", flag.ContinueOnError)
	baseDir := fs.String("base", "", "Base temp directory containing airlock-* scratch dirs (defaults to OS temp dir)")
	maxAgeStr := fs.String("max-age", "24h", "Minimum age before reclaiming legacy lockless airlock-* dirs (e.g. 1h, 24h, 7d)")
	dryRun := fs.Bool("dry-run", false, "Report reclaimable scratch directories without deleting them")
	asJSON := fs.Bool("json", false, "Output garbage-collection report as structured JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential terminal output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock gc [--base <dir>] [--max-age <dur>] [--dry-run] [--json] [-q|--quiet]\n\nSafely reclaim abandoned /tmp/airlock-* scratch directories using non-blocking flock liveness guards."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock gc --help"); handled {
		return code
	}

	maxAge := 24 * time.Hour
	if *maxAgeStr != "" {
		d, err := parseHumanDuration(*maxAgeStr)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_INVALID_DURATION",
				Summary:        fmt.Sprintf("Invalid --max-age duration %q: %v", *maxAgeStr, err),
				RemediationCmd: "airlock gc --max-age 24h",
				WhyOneLiner:    "Use a positive duration such as 30m, 24h, or 7d.",
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, isJSONOutput(*asJSON), false)
			return ux.ExitUsage
		}
		maxAge = d
	}

	rep, err := scratch.ScavengeOrphansDetailed(scratch.ScavengeOptions{
		BaseDir: *baseDir,
		MaxAge:  maxAge,
		DryRun:  *dryRun,
	})
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_GC_FAILED",
			Summary:        fmt.Sprintf("Scratch garbage collection failed: %v", err),
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Airlock refuses to traverse unreadable or symlinked scratch base directories.",
			ExitCode:       ux.ExitError,
		}
		_ = ffe.Render(stderr, isJSONOutput(*asJSON), false)
		return ux.ExitError
	}

	if isJSONOutput(*asJSON) {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return ux.ExitSuccess
	}

	if *quiet {
		return ux.ExitSuccess
	}

	verb := "Reclaimed"
	if rep.DryRun {
		verb = "Would reclaim"
	}
	_, _ = fmt.Fprintf(stdout, "Airlock GC (%s): %s %d abandoned scratch dir(s) (%d bytes); preserved %d active, %d within 5s grace, %d unsafe/symlink skipped\n",
		rep.BaseDir, verb, rep.Removed, rep.ReclaimedBytes, rep.ActiveSkipped, rep.GraceSkipped, rep.UnsafeSkipped)
	return ux.ExitSuccess
}

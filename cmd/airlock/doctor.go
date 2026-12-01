package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/airlock/pkg/doctor"
	"github.com/bonjoski/airlock/pkg/pty"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/ux"
)

func handleDoctor(args []string) {
	os.Exit(runDoctor(args, os.Stdout, os.Stderr))
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock doctor", flag.ContinueOnError)
	jsonOutput := fs.Bool("json", false, "Output diagnostic report in JSON format")
	aiOutput := fs.Bool("ai", false, "Analyze diagnostic findings with sovereign Shield-protected AI")
	workspace := fs.String("workspace", "", "Override workspace root directory")
	fixMode := fs.Bool("fix", false, "Automatically repair misconfigured shims, permissions, and declarative policy")
	showWhy := fs.Bool("why", false, "Show technical Mach/SBPL diagnostic details and nested-sandbox context")
	quiet := fs.Bool("quiet", false, "Suppress terminal output (exit code still reflects health)")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock doctor [flags]\n\nCheck kernel sandbox readiness, toolchain caches, shims, and $HOME posture (nested-sandbox aware)."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock doctor --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*jsonOutput)

	resolvedWorkspace := *workspace
	if resolvedWorkspace == "" {
		cwd, err := os.Getwd()
		if err == nil {
			resolvedWorkspace = sandbox.FindWorkspaceRoot(cwd)
		}
	}

	opts := doctor.Options{
		WorkspaceRoot: resolvedWorkspace,
	}

	detector := pty.NewDetector()
	useColor := stdout == os.Stdout && detector.IsTerminal(os.Stdout)

	var fixReport *doctor.FixReport
	if *fixMode {
		var fixErr error
		fixReport, fixErr = doctor.AutoFix(context.Background(), opts)
		if fixErr != nil {
			fmt.Fprintf(stderr, "airlock doctor: auto-remediation error: %v\n", fixErr)
		}
		if fixReport != nil && !effectiveJSON && !*quiet {
			fmt.Fprint(stdout, fixReport.FormatTerminal(useColor))
			fmt.Fprintln(stdout)
		}
	}

	report, err := doctor.RunChecks(context.Background(), opts)
	if err != nil {
		fmt.Fprintf(stderr, "airlock doctor: diagnostic execution failed: %v\n", err)
		return ux.ExitError
	}

	if fixReport != nil {
		report.FixReport = fixReport
	}

	if effectiveJSON {
		data, err := report.ToJSON()
		if err != nil {
			fmt.Fprintf(stderr, "airlock doctor: failed to serialize JSON report: %v\n", err)
			return ux.ExitError
		}
		fmt.Fprintln(stdout, string(data))
	} else if !*quiet {
		fmt.Fprint(stdout, report.FormatTerminalWithOptions(useColor, *showWhy))
	}

	if *aiOutput && !*quiet {
		advisory, err := report.GenerateAIAdvisory(context.Background())
		if err != nil {
			fmt.Fprintf(stderr, "airlock doctor: AI advisory failed: %v\n", err)
		} else {
			fmt.Fprintln(stdout, "\n[Shield Protected AI Advisory]")
			fmt.Fprintln(stdout, advisory)
		}
	}

	if !report.Healthy {
		return ux.ExitError
	}
	return ux.ExitSuccess
}

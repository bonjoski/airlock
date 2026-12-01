package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/ux"
)

func runPolicy(args []string, stdout, stderr io.Writer) int {
	return runPolicyWithStdin(args, os.Stdin, stdout, stderr)
}

func runPolicyWithStdin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := `Usage: airlock policy <manifest|validate> [flags]

PPMS v1 / EPVP v1 policy introspection and delegated validation.

Subcommands:
  manifest [--json]      Print Airlock's canonical PPMS v1 policy manifest JSON
  validate --stdin       Validate an EPVP v1 policy envelope piped on stdin`

	if len(args) == 0 {
		_, _ = fmt.Fprintln(stdout, usage)
		return ux.ExitUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, usage)
		return ux.ExitSuccess
	case "manifest":
		return runPolicyManifest(args[1:], stdout, stderr)
	case "validate":
		return runPolicyValidate(args[1:], stdin, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "Error: unknown policy subcommand %q\n\n%s\n", args[0], usage)
		return ux.ExitUsage
	}
}

func runPolicyManifest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock policy manifest", flag.ContinueOnError)
	_ = fs.Bool("json", true, "Emit PPMS v1 manifest as JSON (default true)")

	usage := "Usage: airlock policy manifest [--json]\n\nPrint Airlock's canonical PPMS v1 policy manifest JSON to stdout."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock policy manifest --help"); handled {
		return code
	}

	raw := epvp.ManifestBytes()
	_, err := stdout.Write(raw)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Error writing policy manifest: %v\n", err)
		return ux.ExitError
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		_, _ = fmt.Fprintln(stdout)
	}
	return ux.ExitSuccess
}

func runPolicyValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock policy validate", flag.ContinueOnError)
	useStdin := fs.Bool("stdin", false, "Read EPVP v1 JSON validation envelope from stdin (required)")

	usage := "Usage: airlock policy validate --stdin\n\nValidate an EPVP v1 JSON policy block read strictly from stdin (never argv)."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock policy validate --help"); handled {
		return code
	}

	// STRIDE Information Disclosure invariant: never accept policy payloads via argv.
	if !*useStdin || fs.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "Error: airlock policy validate requires --stdin with no positional arguments")
		return ux.ExitUsage
	}

	resp := epvp.ValidateReader(stdin)
	enc := json.NewEncoder(stdout)
	if err := enc.Encode(resp); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error encoding validation response: %v\n", err)
		return ux.ExitError
	}
	if !resp.Valid {
		return ux.ExitError
	}
	return ux.ExitSuccess
}

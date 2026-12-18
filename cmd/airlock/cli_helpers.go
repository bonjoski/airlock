package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/ux"
)

// isJSONOutput returns true when --json is passed or AIRLOCK_OUTPUT=json is set.
func isJSONOutput(flagVal bool) bool {
	if flagVal {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("AIRLOCK_OUTPUT")), "json")
}

// argsWantJSON inspects raw argument slices for --json/-json or AIRLOCK_OUTPUT=json
// prior to flag parsing so unknown-flag errors still honor JSON mode (last flag wins).
func argsWantJSON(args []string) bool {
	want := strings.EqualFold(strings.TrimSpace(os.Getenv("AIRLOCK_OUTPUT")), "json")
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--json", "-json", "-j", "--json=true", "-json=true", "-j=true", "--json=1", "-json=1", "-j=1":
			want = true
		case "--json=false", "-json=false", "-j=false", "--json=0", "-json=0", "-j=0":
			want = false
		}
	}
	return want
}

// argsWantWhy inspects raw argument slices for --why/-why/-w prior to flag parsing.
func argsWantWhy(args []string) bool {
	want := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--why", "-why", "-w", "--why=true", "-why=true", "-w=true":
			want = true
		case "--why=false", "-why=false", "-w=false":
			want = false
		}
	}
	return want
}

// parseFlagSet is the unified UB-CLI-v2 flag parser shared by every Airlock subcommand.
//   - Intercepts flag.ErrHelp, prints POSIX --double-dash help to STDOUT, and returns (true, 0).
//   - Routes unknown/malformed flags to ux.FixForwardError on STDERR (JSON if --json or
//     AIRLOCK_OUTPUT=json, else calm <=3 lines) and returns (true, 2).
//   - Returns (false, 0) when parsing succeeds and command execution should continue.
func parseFlagSet(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, usageHeader, remediationCmd string) (bool, int) {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	if err == nil {
		return false, ux.ExitSuccess
	}
	if errors.Is(err, flag.ErrHelp) {
		ux.RenderFlagSetHelp(stdout, usageHeader, fs)
		return true, ux.ExitSuccess
	}
	ffe := ux.FormatUnknownFlagError(fs.Name(), err.Error(), remediationCmd)
	_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
	return true, ux.ExitUsage
}

// splitFlagAndCmdArgs splits arguments into leading Airlock flag args and target command args.
// Scanning proceeds strictly left-to-right:
//   - An explicit "--" encountered before any positional token terminates Airlock flags and is consumed.
//   - The first positional token (non-flag or "-") immediately ends flag scanning so the entire
//     remainder of argv (including any wrapped command's own "--") is forwarded verbatim.
//   - Value-taking flags registered in fs consume their following token unless it is "--".
func splitFlagAndCmdArgs(args []string, fs *flag.FlagSet) (flagArgs []string, cmdArgs []string) {
	type boolFlagger interface {
		IsBoolFlag() bool
	}

	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			return args[:i], args[i+1:]
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return args[:i], args[i:]
		}
		if strings.Contains(arg, "=") {
			i++
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if name == "h" || name == "help" {
			i++
			continue
		}
		f := fs.Lookup(name)
		if f != nil {
			if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
				i++
				continue
			}
			// Flag takes a value: consume next token if available (do not swallow "--")
			if i+1 < len(args) && args[i+1] != "--" {
				i += 2
				continue
			}
		}
		// Unknown flag: let fs.Parse report the UB-CLI-v2 error
		i++
	}
	return args, nil
}

// parseHumanDuration parses Go durations ("24h", "30m") as well as day/week suffixes ("7d", "2w").
func parseHumanDuration(s string) (time.Duration, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if strings.HasSuffix(trimmed, "d") {
		numStr := strings.TrimSuffix(trimmed, "d")
		days, err := strconv.ParseFloat(numStr, 64)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	if strings.HasSuffix(trimmed, "w") {
		numStr := strings.TrimSuffix(trimmed, "w")
		weeks, err := strconv.ParseFloat(numStr, 64)
		if err != nil || weeks <= 0 {
			return 0, fmt.Errorf("invalid week duration %q", s)
		}
		return time.Duration(weeks * float64(7*24*time.Hour)), nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive: %q", s)
	}
	return d, nil
}

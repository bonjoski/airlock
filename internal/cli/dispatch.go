package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
)

// Run executes the Airlock CLI with the given context, arguments, and standard streams.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		return ux.ExitError
	}
	if stdin == nil {
		stdin = os.Stdin
	}
	return dispatchWithContext(ctx, args, stdin, stdout, stderr)
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	return dispatchWithContext(context.Background(), args, os.Stdin, stdout, stderr)
}

func dispatchWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		ux.RenderRootHelp(stdout, false)
		return ux.ExitUsage
	}

	activePolicy, policyActive, preCode := startupPolicyPreflight(args, stderr)
	if preCode != 0 {
		return preCode
	}

	firstArg := args[0]

	switch firstArg {
	case "help", "-h", "--help":
		showAll := false
		for _, a := range args[1:] {
			if a == "--all" || a == "-all" {
				showAll = true
			}
		}
		ux.RenderRootHelp(stdout, showAll)
		return ux.ExitSuccess
	case "version", "-v", "--version":
		return runVersion(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "config":
		return runConfig(args[1:], stdout, stderr)
	case "policy":
		return runPolicyWithStdin(args[1:], stdin, stdout, stderr)
	case "shim":
		return runShim(args[1:], stdout, stderr)
	case "doctor":
		return runDoctorWithContext(ctx, args[1:], stdout, stderr)
	case "vet":
		return runVetWithContext(ctx, args[1:], stdout, stderr)
	case "audit":
		return runAuditWithContext(ctx, args[1:], stdout, stderr)
	case "mcp":
		return runMCPWithContext(ctx, args[1:], stdin, stdout, stderr)
	case "profile", "profiles":
		return runProfile(args[1:], stdout, stderr)
	case "explain":
		return runExplain(args[1:], stdout, stderr)
	case "gc":
		return runGC(args[1:], stdout, stderr)
	case "completion":
		return runCompletion(args[1:], stdout, stderr)
	case "run", "exec":
		return runExecWithContext(ctx, args[1:], stdin, stdout, stderr, activePolicy, policyActive)
	default:
		// Intercept unknown leading -*/--* flags before direct shorthand fallthrough
		// to `airlock run`, while preserving valid shorthand like `airlock --airgap npm test`.
		if strings.HasPrefix(firstArg, "-") && firstArg != "-" && firstArg != "--" {
			if badFlag := findUnknownLeadingRunFlag(args); badFlag != "" {
				ffe := ux.FormatUnknownFlagError("airlock", fmt.Sprintf("flag provided but not defined: %s", badFlag), "airlock --help")
				_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
				return ux.ExitUsage
			}
		}
		// Direct shorthand: airlock npm install, airlock --airgap npm install
		return runExecWithContext(ctx, args, stdin, stdout, stderr, activePolicy, policyActive)
	}
}

func isPolicyExemptCommand(args []string) bool {
	if len(args) == 0 {
		return true
	}
	cmd := args[0]
	var sub string
	if len(args) > 1 {
		sub = args[1]
	}
	switch cmd {
	case "help", "-h", "--help", "version", "-v", "--version", "doctor":
		return true
	case "policy":
		return sub == "manifest" || sub == "validate" || sub == "help" || sub == "-h" || sub == "--help"
	}
	if len(args) == 2 && (sub == "-h" || sub == "--help") {
		switch cmd {
		case "run", "exec", "init", "config", "profile", "profiles", "audit", "shim", "mcp", "vet", "explain", "gc", "completion":
			return true
		}
	}
	if len(args) == 3 && !strings.HasPrefix(sub, "-") && (args[2] == "-h" || args[2] == "--help") {
		switch cmd {
		case "mcp":
			return sub == "wrap"
		case "config":
			return sub == "validate" || sub == "show"
		case "profile", "profiles":
			return sub == "list" || sub == "show" || sub == "diff"
		case "audit":
			return sub == "list" || sub == "tail" || sub == "stats" || sub == "export" || sub == "prune"
		case "shim":
			return sub == "install" || sub == "uninstall" || sub == "list" || sub == "status"
		}
	}
	return false
}

func wantsStartupJSON(args []string, stderr io.Writer) bool {
	if argsWantJSON(args) {
		return true
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json=false" || a == "-json=false" || a == "-j=false" || a == "--json=0" || a == "-json=0" || a == "-j=0" {
			return false
		}
	}
	if f, ok := stderr.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) == 0 {
			return true
		}
	}
	return false
}

func renderInvalidPolicyError(args []string, stderr io.Writer, pErr error) int {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	ffe := &ux.FixForwardError{
		Tool:           "airlock",
		Code:           "AIRLOCK_POLICY_INVALID",
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "airlock policy validate --stdin",
		WhyOneLiner:    "BONJOSKI_POLICY_AIRLOCK failed fail-closed PPMS v1 schema validation at startup.",
		ExitCode:       ux.ExitPolicyBlocked,
	}
	_ = ffe.Render(stderr, wantsStartupJSON(args, stderr), argsWantWhy(args))
	return ux.ExitPolicyBlocked
}

func startupPolicyPreflight(args []string, stderr io.Writer) (epvp.Policy, bool, int) {
	if isPolicyExemptCommand(args) {
		return epvp.DefaultPolicy(), false, 0
	}
	pol, active, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		return epvp.Policy{}, false, renderInvalidPolicyError(args, stderr, pErr)
	}
	return pol, active, 0
}

type runFlagOptions struct {
	configPath        string
	airgap            bool
	allowDirectNet    bool
	allowDomains      string
	allowEgress       string
	egressPreset      string
	keylessProxy      string
	keepEnv           string
	vetEnabled        bool
	vetStrict         bool
	noVet             bool
	vetTool           string
	nonInteractive    bool
	workspace         string
	scratchBase       string
	strictHome        bool
	enableHoneytokens bool
	profileName       string
	microvm           bool
	leaseSecrets      string
	sessionTicket     string
	debug             bool
	showWhy           bool
	asJSON            bool
	dryRun            bool
	quiet             bool
}

func newRunFlagSet() (*flag.FlagSet, *runFlagOptions) {
	fs := flag.NewFlagSet("airlock run", flag.ContinueOnError)
	opts := &runFlagOptions{}

	fs.StringVar(&opts.configPath, "config", "", "Path to declarative policy file (airlock.yaml > .airlock.yaml)")
	fs.StringVar(&opts.profileName, "profile", "", fmt.Sprintf("Execution profile: %s", ux.ProfileNamesCSV()))
	fs.StringVar(&opts.profileName, "p", "", "Shorthand for --profile")
	fs.BoolVar(&opts.microvm, "microvm", false, "Tier 2 hypervisor MicroVM isolation via Aegisbox")
	fs.StringVar(&opts.leaseSecrets, "lease-secret", "", "Comma-separated secrets to lease via Locksmith")
	fs.StringVar(&opts.sessionTicket, "session-ticket", "", "Session ticket for batch agent sub-commands")
	fs.BoolVar(&opts.debug, "debug", false, "Enable verbose diagnostics (e.g. ELF pre-pass)")
	fs.BoolVar(&opts.showWhy, "why", false, "Progressive disclosure of sandbox confinement details on errors")
	fs.BoolVar(&opts.showWhy, "w", false, "Shorthand for --why")
	fs.BoolVar(&opts.asJSON, "json", false, "Emit structured JSON output (or UB-CLI-v2 FixForwardError JSON on errors)")
	fs.BoolVar(&opts.asJSON, "j", false, "Shorthand for --json")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "Preview compiled SBPL/Landlock policy, mounts, and scrubbed env keys (zero execs, zero leases)")
	fs.BoolVar(&opts.dryRun, "n", false, "Shorthand for --dry-run")
	fs.BoolVar(&opts.quiet, "quiet", false, "Suppress non-essential warnings")
	fs.BoolVar(&opts.quiet, "q", false, "Shorthand for --quiet")
	fs.BoolVar(&opts.airgap, "airgap", false, "Offline isolation (denies all outbound network traffic)")
	fs.BoolVar(&opts.allowDirectNet, "net", false, "Permit direct external network (development escape hatch; human-approved only)")
	fs.StringVar(&opts.allowDomains, "allow-domain", "", "Deprecated alias for --allow-egress (prefer --allow-egress)")
	fs.StringVar(&opts.allowEgress, "allow-egress", "", "Comma-separated declared API/registry hostnames (rejects wildcards/RFC1918/IMDS on untrusted-agent)")
	fs.StringVar(&opts.egressPreset, "egress-preset", "", fmt.Sprintf("Polyglot registry/CDN egress presets (%s)", strings.Join(config.EgressPresetNames(), ",")))
	fs.StringVar(&opts.keylessProxy, "keyless-proxy", "", "Strict loopback proxy ip:port (127.0.0.1:<port> or [::1]:<port>)")
	fs.StringVar(&opts.keepEnv, "keep-env", "", "Preserve environment variable keys")
	fs.BoolVar(&opts.vetEnabled, "vet", false, "Enable Argus static analysis inspection")
	fs.BoolVar(&opts.vetStrict, "vet-strict", false, "Fail closed on high/critical findings (exit 30)")
	fs.BoolVar(&opts.noVet, "no-vet", false, "Explicitly disable default pre-execution command vetting")
	fs.StringVar(&opts.vetTool, "vetpkg", "", "Deprecated alias for --argus")
	fs.StringVar(&opts.vetTool, "argus", "", "Path to external argus analyzer")
	fs.BoolVar(&opts.nonInteractive, "non-interactive", false, "Force headless non-interactive pipe")
	fs.StringVar(&opts.workspace, "workspace", "", "Override workspace root")
	fs.StringVar(&opts.scratchBase, "scratch-base", "", "Scratch directory base")
	fs.BoolVar(&opts.strictHome, "strict-home", false, "Flip macOS Seatbelt $HOME from denylist to default-deny allowlist")
	fs.BoolVar(&opts.enableHoneytokens, "honeytokens", false, "Plant profile-safe opt-in canary decoys in virtual HOME with proxy/DNS tripwires")

	return fs, opts
}

// findUnknownLeadingRunFlag scans leading flag tokens before "--" or the first
// positional command token and returns the first flag not defined on `airlock run`.
func findUnknownLeadingRunFlag(args []string) string {
	fs, _ := newRunFlagSet()
	type boolFlagger interface {
		IsBoolFlag() bool
	}
	for i := 0; i < len(args); {
		arg := args[i]
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			return ""
		}
		rawName := arg
		hasEq := false
		if eq := strings.IndexByte(arg, '='); eq != -1 {
			rawName = arg[:eq]
			hasEq = true
		}
		if strings.HasPrefix(rawName, "---") {
			return rawName
		}
		name := strings.TrimPrefix(strings.TrimPrefix(rawName, "-"), "-")
		if name == "" {
			return rawName
		}
		if name == "h" || name == "help" {
			i++
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			return "-" + name
		}
		if hasEq {
			i++
			continue
		}
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			i++
			continue
		}
		if i+1 < len(args) && args[i+1] == "--" {
			return ""
		}
		i += 2
	}
	return ""
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock version", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output version metadata as structured JSON")
	quiet := fs.Bool("quiet", false, "Print bare semantic version only")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock version [--json] [-q|--quiet]\n\nPrint Airlock semantic version and build metadata."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock version --help"); handled {
		return code
	}

	if isJSONOutput(*asJSON) {
		payload := struct {
			Tool      string `json:"tool"`
			Version   string `json:"version"`
			Commit    string `json:"commit"`
			BuildTime string `json:"build_time"`
			GoVersion string `json:"go_version"`
			Platform  string `json:"platform"`
		}{
			Tool:      "airlock",
			Version:   version.Version,
			Commit:    version.Commit,
			BuildTime: version.BuildTime,
			GoVersion: runtime.Version(),
			Platform:  fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return ux.ExitSuccess
	}

	if *quiet {
		_, _ = fmt.Fprintln(stdout, version.Version)
		return ux.ExitSuccess
	}

	if version.Commit != "unknown" && version.Commit != "" {
		_, _ = fmt.Fprintf(stdout, "Airlock version %s (%s, go=%s, built %s)\n", version.Version, version.Commit, runtime.Version(), version.BuildTime)
	} else {
		_, _ = fmt.Fprintf(stdout, "Airlock version %s (go=%s)\n", version.Version, runtime.Version())
	}
	return ux.ExitSuccess
}

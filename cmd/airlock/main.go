// Command airlock is the entrypoint for the Airlock workstation sandbox.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/bridge"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/interactive"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/pty"
	"github.com/bonjoski/airlock/pkg/redact"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/shim"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
	"gopkg.in/yaml.v3"
)

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

func dispatch(args []string, stdout, stderr io.Writer) int {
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
		return runPolicy(args[1:], stdout, stderr)
	case "shim":
		return runShim(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "vet":
		return runVet(args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(args[1:], stdout, stderr)
	case "profile", "profiles":
		return runProfile(args[1:], stdout, stderr)
	case "explain":
		return runExplain(args[1:], stdout, stderr)
	case "gc":
		return runGC(args[1:], stdout, stderr)
	case "completion":
		return runCompletion(args[1:], stdout, stderr)
	case "run", "exec":
		return runExecWithPolicy(args[1:], stdout, stderr, activePolicy, policyActive)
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
		return runExecWithPolicy(args, stdout, stderr, activePolicy, policyActive)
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

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock init", flag.ContinueOnError)
	projectType := fs.String("type", "", "Project profile: node, python, rust, go, swift, agent, java, dotnet, ruby, container, or general")
	force := fs.Bool("force", false, "Overwrite existing policy file if present")
	outPath := fs.String("output", "airlock.yaml", "Destination configuration file path")
	asJSON := fs.Bool("json", false, "Output initialization result as structured JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock init [--type <node|python|rust|go|swift|agent|general>] [--output <path>] [--force] [--json] [-q|--quiet]\n\nGenerate a project-tailored airlock.yaml declarative policy file."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock init --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	if _, err := os.Stat(*outPath); err == nil && !*force {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CONFIG_EXISTS",
			Summary:        fmt.Sprintf("%s already exists", *outPath),
			RemediationCmd: fmt.Sprintf("airlock init --output %s --force", *outPath),
			WhyOneLiner:    "Airlock refuses to overwrite an existing policy file unless --force is passed.",
			ExitCode:       ux.ExitError,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitError
	}

	typ := *projectType
	if typ == "" {
		typ = detectProjectType(".")
	}

	content := config.GenerateTemplate(typ)
	if err := os.WriteFile(*outPath, []byte(content), 0644); err != nil {
		fmt.Fprintf(stderr, "airlock: failed to write %s: %v\n", *outPath, err)
		return ux.ExitError
	}

	if effectiveJSON {
		payload := struct {
			Path        string `json:"path"`
			ProjectType string `json:"project_type"`
			Created     bool   `json:"created"`
		}{
			Path:        *outPath,
			ProjectType: typ,
			Created:     true,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return ux.ExitSuccess
	}

	if !*quiet {
		_, _ = fmt.Fprintf(stdout, "Airlock: initialized %s declarative policy (%s profile)\n", *outPath, typ)
	}
	return ux.ExitSuccess
}

func runConfig(args []string, stdout, stderr io.Writer) int {
	usage := `Airlock Config — Declarative Policy Validation & Inspection

Usage:
  airlock config validate [--config <path>] [--json] [-q|--quiet]
  airlock config show [--config <path>] [--json] [-q|--quiet]

Subcommands:
  validate  Validate syntax and security guardrails for airlock.yaml / .airlock.yaml
  show      Display the active discovered (or explicit) declarative policy`

	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, _ = fmt.Fprintln(stdout, usage)
		return ux.ExitSuccess
	}

	switch args[0] {
	case "validate":
		return runConfigValidate(args[1:], stdout, stderr)
	case "show":
		return runConfigShow(args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(args[0], "-") {
			ffe := ux.FormatUnknownFlagError("airlock config", fmt.Sprintf("flag provided but not defined: %s", args[0]), "airlock config --help")
			_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
			return ux.ExitUsage
		}
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CLI_USAGE_ERROR",
			Summary:        fmt.Sprintf("Unknown config subcommand %q (supported: validate, show)", args[0]),
			RemediationCmd: "airlock config --help",
			WhyOneLiner:    "Use `airlock config validate` or `airlock config show`.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}
}

func runConfigValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock config validate", flag.ContinueOnError)
	configPath := fs.String("config", "", "Path to configuration file")
	asJSON := fs.Bool("json", false, "Output validation report as structured JSON")
	quiet := fs.Bool("quiet", false, "Suppress terminal output (exit code reflects validity)")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock config validate [--config <path>] [--json] [-q|--quiet]\n\nValidate airlock.yaml syntax and invariant security guardrails."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock config validate --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	path := *configPath
	var cfg *config.Config
	var issues []config.ValidationIssue
	var err error
	if path != "" {
		cfg, issues, err = config.LoadFromFileWithIssues(path)
	} else {
		path, cfg, issues, err = config.DiscoverConfigWithIssues(".")
	}

	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CONFIG_INVALID",
			Summary:        fmt.Sprintf("Invalid configuration: %v", err),
			RemediationCmd: "airlock init --force",
			WhyOneLiner:    "Fix YAML/JSON syntax or schema errors in your airlock policy file.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}

	if effectiveJSON {
		payload := struct {
			Valid           bool                     `json:"valid"`
			Path            string                   `json:"path,omitempty"`
			UsingDefaults   bool                     `json:"using_defaults"`
			Mode            config.Mode              `json:"mode,omitempty"`
			StrictHome      bool                     `json:"strict_home"`
			AllowDomains    int                      `json:"allow_domains"`
			AllowRead       int                      `json:"allow_read"`
			AllowWrite      int                      `json:"allow_write"`
			GuardrailIssues []config.ValidationIssue `json:"guardrail_issues"`
		}{
			Valid:           true,
			Path:            path,
			UsingDefaults:   cfg == nil,
			GuardrailIssues: issues,
		}
		if payload.GuardrailIssues == nil {
			payload.GuardrailIssues = []config.ValidationIssue{}
		}
		if cfg != nil {
			payload.Mode = cfg.Mode
			payload.StrictHome = cfg.Filesystem.StrictHome
			payload.AllowDomains = len(cfg.Network.AllowDomains)
			payload.AllowRead = len(cfg.Filesystem.AllowRead)
			payload.AllowWrite = len(cfg.Filesystem.AllowWrite)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return ux.ExitSuccess
	}

	if *quiet {
		return ux.ExitSuccess
	}

	if cfg == nil {
		_, _ = fmt.Fprintln(stdout, "airlock config: no airlock.yaml or .airlockrc found (using baseline hardened defaults)")
		return ux.ExitSuccess
	}

	if len(issues) > 0 {
		_, _ = fmt.Fprintf(stdout, "airlock config: %s validated with security guardrail alerts:\n", path)
		for _, issue := range issues {
			_, _ = fmt.Fprintf(stdout, "  [%s] %s: %s\n", issue.Severity, issue.Field, issue.Message)
		}
	} else {
		_, _ = fmt.Fprintf(stdout, "airlock config: %s is valid (mode: %s, strict_home: %v, allow_domains: %d, allow_read: %d, allow_write: %d)\n",
			path, cfg.Mode, cfg.Filesystem.StrictHome, len(cfg.Network.AllowDomains), len(cfg.Filesystem.AllowRead), len(cfg.Filesystem.AllowWrite))
	}
	return ux.ExitSuccess
}

func runConfigShow(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock config show", flag.ContinueOnError)
	configPath := fs.String("config", "", "Explicit path to configuration file")
	asJSON := fs.Bool("json", false, "Output effective configuration as structured JSON")
	quiet := fs.Bool("quiet", false, "Suppress header comments")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := "Usage: airlock config show [--config <path>] [--json] [-q|--quiet]\n\nDisplay the effective declarative Airlock configuration."
	if handled, code := parseFlagSet(fs, args, stdout, stderr, usage, "airlock config show --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	path := *configPath
	var cfg *config.Config
	var issues []config.ValidationIssue
	var err error
	if path != "" {
		cfg, issues, err = config.LoadFromFileWithIssues(path)
	} else {
		path, cfg, issues, err = config.DiscoverConfigWithIssues(".")
	}

	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CONFIG_INVALID",
			Summary:        fmt.Sprintf("Failed to load configuration: %v", err),
			RemediationCmd: "airlock config validate",
			WhyOneLiner:    "Verify YAML/JSON syntax before inspecting the effective configuration.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, false)
		return ux.ExitUsage
	}

	source := path
	if cfg == nil {
		cfg = config.DefaultConfig()
		source = "defaults"
	}

	if effectiveJSON {
		payload := struct {
			Source          string                   `json:"source"`
			Config          *config.Config           `json:"config"`
			GuardrailIssues []config.ValidationIssue `json:"guardrail_issues"`
		}{
			Source:          source,
			Config:          cfg,
			GuardrailIssues: issues,
		}
		if payload.GuardrailIssues == nil {
			payload.GuardrailIssues = []config.ValidationIssue{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return ux.ExitSuccess
	}

	if !*quiet {
		_, _ = fmt.Fprintf(stdout, "# Source: %s\n", source)
	}
	raw, marshalErr := yaml.Marshal(cfg)
	if marshalErr != nil {
		fmt.Fprintf(stderr, "airlock config: failed to format YAML: %v\n", marshalErr)
		return ux.ExitError
	}
	_, _ = fmt.Fprint(stdout, string(raw))
	return ux.ExitSuccess
}

func detectProjectType(dir string) string {
	return config.DetectProjectType(dir)
}

func runExec(args []string, stdout, stderr io.Writer) int {
	activePolicy, policyActive, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		return renderInvalidPolicyError(args, stderr, pErr)
	}
	return runExecWithPolicy(args, stdout, stderr, activePolicy, policyActive)
}

func runExecWithPolicy(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs, fopts := newRunFlagSet()

	flagArgs, cmdArgs := splitFlagAndCmdArgs(args, fs)

	usageHeader := "Usage: airlock run [flags] -- <command> [args...]\n\nExecute a command inside sub-15ms OS kernel confinement (use --dry-run to preview compiled rules)."
	if handled, code := parseFlagSet(fs, flagArgs, stdout, stderr, usageHeader, "airlock run --help"); handled {
		return code
	}

	configPath := fopts.configPath
	airgap := fopts.airgap
	allowDirectNet := fopts.allowDirectNet
	allowDomains := fopts.allowDomains
	allowEgress := fopts.allowEgress
	keylessProxy := fopts.keylessProxy
	keepEnv := fopts.keepEnv
	vetEnabled := fopts.vetEnabled
	vetStrict := fopts.vetStrict
	noVet := fopts.noVet
	vetTool := fopts.vetTool
	nonInteractive := fopts.nonInteractive
	workspace := fopts.workspace
	scratchBase := fopts.scratchBase
	strictHome := fopts.strictHome
	enableHoneytokens := fopts.enableHoneytokens
	profileName := fopts.profileName
	microvm := fopts.microvm
	leaseSecrets := fopts.leaseSecrets
	sessionTicket := fopts.sessionTicket
	egressPreset := fopts.egressPreset
	debug := fopts.debug
	showWhy := fopts.showWhy
	asJSON := fopts.asJSON
	dryRun := fopts.dryRun
	quiet := fopts.quiet

	effectiveJSON := isJSONOutput(asJSON)

	if len(cmdArgs) == 0 && !dryRun {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_MISSING_COMMAND",
			Summary:        "No command specified for sandboxed execution",
			RemediationCmd: "airlock run -- npm test",
			WhyOneLiner:    "Pass the command to confine after `--` or directly after `airlock`.",
			DeepWhy:        "Airlock wraps any package manager, test runner, or coding agent inside sub-15ms kernel confinement without requiring YAML configuration.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, effectiveJSON, showWhy)
		return ux.ExitUsage
	}

	// 1. Resolve Workspace Root and Working Directory
	currentWorkingDir, _ := os.Getwd()
	resolvedWorkspace := workspace
	if resolvedWorkspace == "" {
		if currentWorkingDir != "" {
			resolvedWorkspace = sandbox.FindWorkspaceRoot(currentWorkingDir)
		}
	}

	// 2. Discover & Load Declarative Policy (airlock.yaml) or Profile
	var loadedCfg *config.Config
	var discoveredConfigPath string
	var dryRunWarnings []string

	if allowDomains != "" {
		dryRunWarnings = append(dryRunWarnings, "--allow-domain is a deprecated alias for --allow-egress; prefer --allow-egress.")
	}

	if profileName != "" {
		if strings.EqualFold(strings.TrimSpace(profileName), config.ProfileDefault) {
			dryRunWarnings = append(dryRunWarnings, "profile 'default' is a deprecated alias for 'standard'; prefer --profile standard.")
		}
		prof, err := config.GetBuiltinProfile(profileName)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_UNKNOWN_PROFILE",
				Summary:        err.Error(),
				RemediationCmd: "airlock profile list",
				WhyOneLiner:    fmt.Sprintf("Available profiles: %s.", ux.ProfileNamesCSV()),
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		loadedCfg = prof
		// If profile is agent and no secrets explicitly specified, auto-lease common agent credentials
		if strings.EqualFold(profileName, config.ProfileAgent) && leaseSecrets == "" {
			leaseSecrets = strings.Join(config.AgentDefaultSecrets, ",")
		}
	} else if configPath == "" {
		if prof, err := config.GetBuiltinProfile(config.ProfileStandard); err == nil {
			loadedCfg = prof
		}
	}

	if configPath != "" {
		cfg, err := config.LoadFromFile(configPath)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_CONFIG_INVALID",
				Summary:        fmt.Sprintf("Error loading config %q: %v", configPath, err),
				RemediationCmd: fmt.Sprintf("airlock config validate --config %s", configPath),
				WhyOneLiner:    "Verify YAML/JSON syntax in the specified policy file.",
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		if config.IsUntrustedWorkspaceConfigPath(configPath, resolvedWorkspace) {
			loadedCfg, _ = config.AttenuateWorkspaceConfig(loadedCfg, cfg, resolvedWorkspace)
		} else if loadedCfg != nil {
			loadedCfg = config.MergeProfiles(loadedCfg, cfg)
		} else {
			loadedCfg = cfg
		}
		discoveredConfigPath = configPath
	} else {
		p, cfg, _, err := config.DiscoverAndMergeConfig(loadedCfg, resolvedWorkspace)
		if err == nil && cfg != nil {
			loadedCfg = cfg
			if p != "" {
				discoveredConfigPath = p
			}
		}
	}

	var extraDomains []string
	var keptEnvVars []string
	var deniedEnvVars []string
	var extraAllowRead []string
	var extraAllowWrite []string
	var extraDenyRead []string
	var extraDenyWrite []string
	var ignoredVetRules []string
	var antiLoopback bool
	var allowedUnixSockets []string
	var allowedLoopbackPorts []int
	promptTimeout := 15

	if loadedCfg != nil {
		config.SanitizeAndEnforceGuardrails(loadedCfg)

		if loadedCfg.Network.Airgap && !allowDirectNet {
			airgap = true
		}
		if loadedCfg.Network.AntiLoopback {
			antiLoopback = true
		}
		allowedUnixSockets = append(allowedUnixSockets, loadedCfg.Network.AllowedUnixSockets...)
		allowedLoopbackPorts = append(allowedLoopbackPorts, loadedCfg.Network.AllowedLoopbackPorts...)
		extraDomains = append(extraDomains, loadedCfg.Network.AllowDomains...)
		keptEnvVars = append(keptEnvVars, loadedCfg.Env.Allow...)
		deniedEnvVars = append(deniedEnvVars, loadedCfg.Env.Deny...)
		extraAllowRead = append(extraAllowRead, loadedCfg.Filesystem.AllowRead...)
		extraAllowWrite = append(extraAllowWrite, loadedCfg.Filesystem.AllowWrite...)
		extraDenyRead = append(extraDenyRead, loadedCfg.Filesystem.DenyRead...)
		extraDenyWrite = append(extraDenyWrite, loadedCfg.Filesystem.DenyWrite...)
		if loadedCfg.Filesystem.StrictHome {
			strictHome = true
		}

		if loadedCfg.Vetting.Enable {
			vetEnabled = true
		}
		if loadedCfg.Vetting.Strict {
			vetStrict = true
		}
		ignoredVetRules = append(ignoredVetRules, loadedCfg.Vetting.IgnoredRules...)
		if loadedCfg.Interactive.PromptTimeoutSec > 0 {
			promptTimeout = loadedCfg.Interactive.PromptTimeoutSec
		}
	}

	isUntrustedAgent := config.IsUntrustedAgentProfile(profileName)
	isSkillInstall := config.IsSkillInstallProfile(profileName)
	isUntrustedOrSkill := isUntrustedAgent || isSkillInstall
	isStrictProfile := strings.EqualFold(profileName, config.ProfileStrict)
	isMCPProfile := strings.EqualFold(profileName, config.ProfileMCP) || strings.EqualFold(profileName, "mcp-wrap") || strings.EqualFold(profileName, "mcp_wrap")

	if noVet {
		if isUntrustedOrSkill || isStrictProfile || fopts.vetEnabled || fopts.vetStrict {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_NO_VET_FORBIDDEN",
				Summary:        "--no-vet cannot be combined with mandatory-vet profiles (`untrusted-agent`, `skill-install`, `strict`) or `--vet`/`--vet-strict`",
				RemediationCmd: "airlock run --profile strict --dry-run -- <cmd>",
				WhyOneLiner:    "Mandatory confinement profiles enforce pre-execution command vetting fail-closed.",
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		vetEnabled = false
		vetStrict = false
	}

	var egressHosts []string
	if allowEgress != "" {
		for _, h := range strings.Split(allowEgress, ",") {
			egressHosts = append(egressHosts, strings.TrimSpace(h))
		}
		if err := profile.ValidateEgressAllowlist(egressHosts); err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_INVALID_EGRESS_ALLOWLIST",
				Summary:        err.Error(),
				RemediationCmd: "airlock run --profile untrusted-agent --allow-egress api.anthropic.com -- <cmd>",
				WhyOneLiner:    "Egress allowlists only accept declared public FQDNs; wildcards, RFC1918, and IMDS addresses are blocked fail-closed.",
				DeepWhy:        "To prevent data exfiltration and SSRF to local services or cloud metadata (169.254.169.254), --allow-egress strictly rejects wildcards (*), shell metacharacters, private IPv4/IPv6 ranges, and local hostnames.",
				References:     []string{"RFC-2026-11-27-70", "CWE-918", "OWASP-LLM06"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
	}

	if egressPreset != "" {
		if fopts.airgap || (airgap && !isUntrustedAgent) || isMCPProfile {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_CONFLICTING_FLAGS",
				Summary:        "--egress-preset cannot be combined with --airgap, offline profile, or offline `mcp` profile",
				RemediationCmd: "airlock run --egress-preset node --dry-run -- npm test",
				WhyOneLiner:    "Offline and MCP profiles disable WAN egress while --egress-preset enables curated registry CDNs.",
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		presetHosts, pErr := config.ResolveEgressPresets(egressPreset)
		if pErr != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_INVALID_EGRESS_PRESET",
				Summary:        pErr.Error(),
				RemediationCmd: "airlock run --egress-preset node,go --dry-run -- true",
				WhyOneLiner:    fmt.Sprintf("Valid presets: %s.", strings.Join(config.EgressPresetNames(), ", ")),
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		egressHosts = append(egressHosts, presetHosts...)
	}

	var validatedKeylessProxy string
	if keylessProxy != "" {
		ap, err := profile.ValidateKeylessProxyAddr(keylessProxy)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_INVALID_KEYLESS_PROXY",
				Summary:        err.Error(),
				RemediationCmd: "airlock run --profile untrusted-agent --keyless-proxy 127.0.0.1:8443 -- <cmd>",
				WhyOneLiner:    "Keyless proxies must bind strictly to a canonical loopback IP and port (127.0.0.1:<port> or [::1]:<port>).",
				DeepWhy:        "Airlock validates --keyless-proxy via netip.ParseAddrPort and rejects hostnames, remote IPs, and non-loopback addresses to prevent credential redirection or DNS rebinding.",
				References:     []string{"RFC-2026-11-27-70", "CWE-918"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		validatedKeylessProxy = ap.String()
		allowedLoopbackPorts = append(allowedLoopbackPorts, int(ap.Port()))
	}

	if isSkillInstall {
		strictHome = true
		antiLoopback = true
		if allowDirectNet || allowEgress != "" || allowDomains != "" || keylessProxy != "" {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_SKILL_INSTALL_EGRESS_FORBIDDEN",
				Summary:        "Network egress flags (--net, --allow-egress, --allow-domain, --keyless-proxy) are forbidden under --profile skill-install",
				RemediationCmd: "airlock run --profile skill-install -- <cmd>",
				WhyOneLiner:    "The skill-install profile is strictly egress-blocked (WAN=DENY) to prevent stolen credentials or payloads from leaving the workstation.",
				DeepWhy:        "Run skill-install offline after staging files (`airlock run --profile skill-install -- <cmd>`). If a trusted agent runtime requires declared public LLM API access, use `--profile untrusted-agent --allow-egress <fqdn>` instead.",
				References:     []string{"RFC-2026-12-23-104", "OWASP-LLM06"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		airgap = true
		allowDirectNet = false
		extraDomains = nil
		egressHosts = nil
		validatedKeylessProxy = ""
	} else if isUntrustedOrSkill {
		strictHome = true
		if allowDirectNet {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_UNTRUSTED_DIRECT_NET_FORBIDDEN",
				Summary:        fmt.Sprintf("Direct unrestricted networking (--net) is forbidden under --profile %s", profileName),
				RemediationCmd: fmt.Sprintf("airlock run --profile %s --allow-egress api.anthropic.com -- <cmd>", profileName),
				WhyOneLiner:    "Untrusted agent frameworks must declare explicit API egress hosts or a loopback keyless proxy.",
				DeepWhy:        "The untrusted-agent profile enforces WAN=DENY by default and prohibits raw unrestricted outbound sockets so third-party frameworks cannot exfiltrate workspace code or credentials.",
				References:     []string{"RFC-2026-11-27-70", "OWASP-LLM06"},
				ExitCode:       ux.ExitUsage,
			}
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
			return ux.ExitUsage
		}
		if len(egressHosts) == 0 && validatedKeylessProxy == "" {
			airgap = true
			extraDomains = nil
		} else {
			airgap = false
			extraDomains = egressHosts
		}
	} else if len(egressHosts) > 0 {
		extraDomains = append(extraDomains, egressHosts...)
	}

	if allowDomains != "" {
		for _, d := range strings.Split(allowDomains, ",") {
			if trimmed := strings.TrimSpace(d); trimmed != "" {
				extraDomains = append(extraDomains, trimmed)
			}
		}
	}

	if keepEnv != "" {
		for _, k := range strings.Split(keepEnv, ",") {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				keptEnvVars = append(keptEnvVars, trimmed)
			}
		}
	}

	var secretsToLease []string
	if leaseSecrets != "" {
		for _, s := range strings.Split(leaseSecrets, ",") {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				secretsToLease = append(secretsToLease, trimmed)
			}
		}
	}

	if policyActive {
		cfgMode := ""
		if loadedCfg != nil {
			cfgMode = string(loadedCfg.Mode)
		}
		if pErr := activePolicy.CheckRun(epvp.RunCheckRequest{
			ProfileName:       profileName,
			ConfigMode:        cfgMode,
			AllowDirectNet:    allowDirectNet,
			HasAllowEgress:    allowEgress != "" || allowDomains != "",
			HasEgressPreset:   egressPreset != "",
			HasKeylessProxy:   validatedKeylessProxy != "",
			HasLoopbackAllows: validatedKeylessProxy != "" || len(allowedLoopbackPorts) > 0 || len(allowedUnixSockets) > 0,
			NoVet:             noVet,
			KeepEnv:           keptEnvVars,
			LeasedSecrets:     secretsToLease,
			WorkspaceRoot:     resolvedWorkspace,
			ExplicitWorkspace: workspace != "",
		}); pErr != nil {
			field := "$"
			var pe *epvp.PolicyError
			if errors.As(pErr, &pe) && pe.Field != "" {
				field = pe.Field
			}
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_POLICY_BLOCK",
				EnvVar:         epvp.PolicyEnvVar,
				Field:          field,
				Summary:        ux.SanitizeSingleLine(pErr.Error()),
				RemediationCmd: "airlock run --profile strict --dry-run --json -- true",
				WhyOneLiner:    "BONJOSKI_POLICY_AIRLOCK enforces fail-closed sandbox profile, egress, and environment boundaries.",
				ExitCode:       ux.ExitPolicyBlocked,
			}
			_ = ffe.Render(stderr, effectiveJSON || wantsStartupJSON(args, stderr), showWhy)
			return ux.ExitPolicyBlocked
		}
		if activePolicy.BlockLoopbackNet {
			antiLoopback = true
			validatedKeylessProxy = ""
			allowedLoopbackPorts = nil
			allowedUnixSockets = nil
		}
		if activePolicy.DenyNetworkEgress {
			airgap = true
			allowDirectNet = false
			extraDomains = nil
			egressHosts = nil
			validatedKeylessProxy = ""
			allowedLoopbackPorts = nil
			allowedUnixSockets = nil
		}
		if activePolicy.StrictHome {
			strictHome = true
		}
		if len(activePolicy.RestrictedPaths) > 0 {
			extraDenyRead = append(extraDenyRead, activePolicy.RestrictedPaths...)
			extraDenyWrite = append(extraDenyWrite, activePolicy.RestrictedPaths...)
		}
		if len(activePolicy.StripEnvVars) > 0 {
			deniedEnvVars = append(deniedEnvVars, activePolicy.StripEnvVars...)
		}
		if activePolicy.ProfileMode == "read-only" && resolvedWorkspace != "" {
			canonWS := resolvedWorkspace
			if resWS, rErr := filepath.EvalSymlinks(resolvedWorkspace); rErr == nil && resWS != "" {
				canonWS = resWS
			}
			extraDenyWrite = append(extraDenyWrite, canonWS)
			extraAllowWrite = nil
		}
	}

	// Dry-run mode: compile policy, mount table, and key-only env diff with ZERO execs, ZERO writes, and ZERO Locksmith leases.
	if dryRun {
		previewOpts := sandbox.Options{
			WorkspaceRoot:        resolvedWorkspace,
			WorkingDir:           currentWorkingDir,
			Profile:              profileName,
			ConfigPath:           discoveredConfigPath,
			Airgap:               airgap,
			AllowDirectNet:       allowDirectNet,
			AntiLoopback:         antiLoopback,
			AllowedUnixSockets:   allowedUnixSockets,
			AllowedLoopbackPorts: allowedLoopbackPorts,
			AllowedDomains:       extraDomains,
			AllowEgressHosts:     egressHosts,
			KeylessProxyAddr:     validatedKeylessProxy,
			KeepEnv:              keptEnvVars,
			DenyEnv:              deniedEnvVars,
			ExtraAllowRead:       extraAllowRead,
			ExtraAllowWrite:      extraAllowWrite,
			ExtraDenyRead:        extraDenyRead,
			ExtraDenyWrite:       extraDenyWrite,
			StrictHome:           strictHome,
			VetEnabled:           vetEnabled,
			VetStrict:            vetStrict,
			LeasedSecrets:        secretsToLease,
		}
		rep, repErr := buildDryRunReport(previewOpts, cmdArgs, os.Environ(), dryRunWarnings)
		if repErr != nil {
			fmt.Fprintf(stderr, "airlock: %v\n", repErr)
			return ux.ExitError
		}
		if effectiveJSON {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
			return ux.ExitSuccess
		}
		if !quiet {
			renderDryRunText(stdout, rep)
		}
		return ux.ExitSuccess
	}

	// 3. Open structured audit logger (~/.airlock/audit.log)
	auditLogger, auditErr := audit.NewDefaultLogger()
	if auditErr != nil && !quiet {
		fmt.Fprintf(stderr, "airlock: warning: failed to open audit log: %v\n", auditErr)
		auditLogger = nil
	}
	if auditLogger != nil {
		defer func() { _ = auditLogger.Close() }()
	}

	argusLogger := audit.NewArgusStreamLogger("")
	defer func() { _ = argusLogger.Close() }()

	var effectiveLogger audit.Logger
	if auditLogger != nil {
		effectiveLogger = audit.NewMultiLogger(auditLogger, argusLogger)
	} else {
		effectiveLogger = argusLogger
	}

	// 4. Configure Dynamic Capability Prompter for interactive sessions
	detector := pty.NewDetector()
	isTTY := detector.IsTerminal(os.Stdin) && !nonInteractive
	var promptHandler func(domain string) interactive.Grant

	if isTTY && (loadedCfg == nil || loadedCfg.Interactive.PromptOnUnknownDomain) {
		prompter := interactive.NewTerminalPrompter(discoveredConfigPath, time.Duration(promptTimeout)*time.Second)
		promptHandler = prompter.PromptDomain
	}

	redactingStdout := redact.NewWriter(stdout)
	defer func() { _ = redactingStdout.Close() }()
	redactingStderr := redact.NewWriter(stderr)
	defer func() { _ = redactingStderr.Close() }()

	opts := sandbox.Options{
		WorkspaceRoot:        resolvedWorkspace,
		WorkingDir:           currentWorkingDir,
		Profile:              profileName,
		ConfigPath:           discoveredConfigPath,
		Airgap:               airgap,
		AllowDirectNet:       allowDirectNet,
		AntiLoopback:         antiLoopback,
		AllowedUnixSockets:   allowedUnixSockets,
		AllowedLoopbackPorts: allowedLoopbackPorts,
		AllowedDomains:       extraDomains,
		AllowEgressHosts:     egressHosts,
		KeylessProxyAddr:     validatedKeylessProxy,
		KeepEnv:              keptEnvVars,
		DenyEnv:              deniedEnvVars,
		ExtraAllowRead:       extraAllowRead,
		ExtraAllowWrite:      extraAllowWrite,
		ExtraDenyRead:        extraDenyRead,
		ExtraDenyWrite:       extraDenyWrite,
		StrictHome:           strictHome,
		NonInteractive:       nonInteractive,
		ScratchBase:          scratchBase,
		EnableHoneytokens:    enableHoneytokens,
		SessionID:            os.Getenv("FABRIAL_SESSION_ID"),
		AuditLogger:          effectiveLogger,
		VetEnabled:           vetEnabled,
		VetStrict:            vetStrict,
		VetTool:              vetTool,
		IgnoredVetRules:      ignoredVetRules,
		PromptHandler:        promptHandler,
		LeasedSecrets:        secretsToLease,
		SessionTicket:        sessionTicket,
		Debug:                debug,
		Stdout:               redactingStdout,
		Stderr:               redactingStderr,
		Stdin:                os.Stdin,
	}

	ctx := context.Background()
	start := time.Now()
	var exitCode int
	var err error

	if microvm {
		exitCode, err = bridge.ExecuteMicroVM(ctx, opts, cmdArgs)
	} else {
		var engine sandbox.Engine
		engine, err = sandbox.NewEngine(opts)
		if err != nil {
			code := ux.ExitError
			if errors.Is(err, errors.ErrUnsupported) {
				code = ux.ExitSandboxDenied
			}
			fmt.Fprintf(stderr, "airlock: initialization error: %v\n", err)
			return code
		}
		exitCode, err = engine.Execute(ctx, cmdArgs)
	}

	_ = effectiveLogger.LogExecution(audit.ExecutionRecord{
		Command:        cmdArgs[0],
		Args:           cmdArgs[1:],
		WorkspaceRoot:  resolvedWorkspace,
		Airgap:         airgap,
		AllowDirectNet: allowDirectNet,
		AllowedDomains: extraDomains,
		DurationMs:     time.Since(start).Milliseconds(),
		ExitCode:       exitCode,
		Error: func() string {
			if err != nil {
				return err.Error()
			}
			return ""
		}(),
	})

	if err != nil {
		lowerErr := strings.ToLower(err.Error())
		if errors.Is(err, exec.ErrNotFound) {
			exitCode = ux.ExitCommandNotFound
		} else if strings.Contains(lowerErr, "argus static analysis") {
			exitCode = ux.ExitPolicyBlocked
		} else if strings.Contains(lowerErr, "permission denied") || strings.Contains(lowerErr, "operation not permitted") {
			if exitCode == 0 || exitCode == 1 {
				exitCode = ux.ExitSandboxDenied
			}
		}

		if effectiveJSON || showWhy || strings.Contains(lowerErr, "permission denied") || strings.Contains(lowerErr, "operation not permitted") {
			ffe := ux.FormatSandboxDenial(cmdArgs[0], resolvedWorkspace, err.Error())
			ffe.ExitCode = exitCode
			_ = ffe.Render(stderr, effectiveJSON, showWhy)
		} else {
			fmt.Fprintf(stderr, "airlock: execution failed: %v\n", err)
		}
		return exitCode
	}

	return exitCode
}

func runShim(args []string, stdout, stderr io.Writer) int {
	usage := `Airlock Shim — Transparent $PATH Package-Manager Confinement Shims

Usage:
  airlock shim install [--target <dir>] [--json] [-q|--quiet]
  airlock shim uninstall [--target <dir>] [--json] [-q|--quiet]
  airlock shim list [--target <dir>] [--json] [-q|--quiet]
  airlock shim status [--target <dir>] [--json] [-q|--quiet]

Subcommands:
  install    Install transparent shims into ~/.airlock/bin (or --target)
  uninstall  Remove Airlock shims from ~/.airlock/bin (or --target)
  list       List supported tools and shim install status
  status     Show shim activation summary, $PATH ordering, and shadowing checks`

	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, _ = fmt.Fprintln(stdout, usage)
		return ux.ExitSuccess
	}

	action := args[0]
	fs := flag.NewFlagSet("airlock shim "+action, flag.ContinueOnError)
	targetDir := fs.String("target", "", "Override shim directory (default: ~/.airlock/bin)")
	asJSON := fs.Bool("json", false, "Output shim result as structured JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	switch action {
	case "install", "uninstall", "list", "status":
		subUsage := fmt.Sprintf("Usage: airlock shim %s [--target <dir>] [--json] [-q|--quiet]", action)
		if handled, code := parseFlagSet(fs, args[1:], stdout, stderr, subUsage, "airlock shim --help"); handled {
			return code
		}
	default:
		if strings.HasPrefix(action, "-") {
			ffe := ux.FormatUnknownFlagError("airlock shim", fmt.Sprintf("flag provided but not defined: %s", action), "airlock shim --help")
			_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
			return ux.ExitUsage
		}
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_CLI_USAGE_ERROR",
			Summary:        fmt.Sprintf("Unknown shim action %q (supported: install, uninstall, list, status)", action),
			RemediationCmd: "airlock shim --help",
			WhyOneLiner:    "Use `airlock shim status` to inspect shim installation or `airlock shim install` to activate them.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}

	effectiveJSON := isJSONOutput(*asJSON)
	mgr := shim.NewManager()
	effectiveDir := *targetDir
	if effectiveDir == "" {
		if def, err := mgr.DefaultShimDir(); err == nil {
			effectiveDir = def
		}
	}

	switch action {
	case "install":
		installed, err := mgr.Install(*targetDir)
		if err != nil {
			fmt.Fprintf(stderr, "airlock: failed to install shims: %v\n", err)
			return ux.ExitError
		}
		if effectiveJSON {
			payload := struct {
				ShimDir   string   `json:"shim_dir"`
				Installed []string `json:"installed"`
				Count     int      `json:"count"`
			}{
				ShimDir:   effectiveDir,
				Installed: installed,
				Count:     len(installed),
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(payload)
			return ux.ExitSuccess
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "Airlock: successfully installed %d transparent shims in %s\n", len(installed), effectiveDir)
			for _, tool := range installed {
				_, _ = fmt.Fprintf(stdout, "  -> %s\n", tool)
			}
			_, _ = fmt.Fprintln(stdout, "\nTo activate, ensure the shim directory is at the front of your $PATH:")
			_, _ = fmt.Fprintf(stdout, "  export PATH=\"%s:$PATH\"\n", effectiveDir)
		}
		return ux.ExitSuccess

	case "uninstall":
		if err := mgr.Uninstall(*targetDir); err != nil {
			fmt.Fprintf(stderr, "airlock: failed to uninstall shims: %v\n", err)
			return ux.ExitError
		}
		if effectiveJSON {
			payload := struct {
				ShimDir string `json:"shim_dir"`
				Removed bool   `json:"removed"`
			}{
				ShimDir: effectiveDir,
				Removed: true,
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(payload)
			return ux.ExitSuccess
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "Airlock: successfully removed shims from %s\n", effectiveDir)
		}
		return ux.ExitSuccess

	case "list":
		shims, err := mgr.List(*targetDir)
		if err != nil {
			fmt.Fprintf(stderr, "airlock: failed to list shims: %v\n", err)
			return ux.ExitError
		}
		if effectiveJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(shims)
			return ux.ExitSuccess
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "Airlock Shims (%s):\n", effectiveDir)
		}
		for _, s := range shims {
			if *quiet {
				if s.Installed {
					_, _ = fmt.Fprintln(stdout, s.Tool)
				}
				continue
			}
			status := "[not installed]"
			if s.Installed {
				status = "[active]"
			}
			_, _ = fmt.Fprintf(stdout, "  • %-10s %s\n", s.Tool, status)
		}
		return ux.ExitSuccess

	case "status":
		shims, err := mgr.List(*targetDir)
		if err != nil {
			fmt.Fprintf(stderr, "airlock: failed to inspect shims: %v\n", err)
			return ux.ExitError
		}
		pathEnv := os.Getenv("PATH")
		cleanShimDir := filepath.Clean(effectiveDir)
		inPath := false
		inPathFront := false
		for i, entry := range filepath.SplitList(pathEnv) {
			if filepath.Clean(entry) == cleanShimDir {
				inPath = true
				if i == 0 {
					inPathFront = true
				}
				break
			}
		}

		activeCount := 0
		var missingHost []string
		for _, s := range shims {
			if s.Installed {
				activeCount++
				if s.TargetHostBinary == "" {
					missingHost = append(missingHost, s.Tool)
				}
			}
		}
		if missingHost == nil {
			missingHost = []string{}
		}

		airlockShadow := false
		binName := "airlock"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		if info, statErr := os.Stat(filepath.Join(effectiveDir, binName)); statErr == nil && !info.IsDir() {
			airlockShadow = true
		}

		report := struct {
			ShimDir          string            `json:"shim_dir"`
			InPath           bool              `json:"in_path"`
			InPathFront      bool              `json:"in_path_front"`
			SupportedCount   int               `json:"supported_count"`
			InstalledCount   int               `json:"installed_count"`
			MissingHostTools []string          `json:"missing_host_tools"`
			AirlockShadowed  bool              `json:"airlock_shadowed"`
			Shims            []shim.ShimStatus `json:"shims"`
		}{
			ShimDir:          effectiveDir,
			InPath:           inPath,
			InPathFront:      inPathFront,
			SupportedCount:   len(shims),
			InstalledCount:   activeCount,
			MissingHostTools: missingHost,
			AirlockShadowed:  airlockShadow,
			Shims:            shims,
		}

		if effectiveJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(report)
			return ux.ExitSuccess
		}

		if *quiet {
			_, _ = fmt.Fprintf(stdout, "installed=%d/%d in_path=%v\n", activeCount, len(shims), inPath)
			return ux.ExitSuccess
		}

		_, _ = fmt.Fprintf(stdout, "Airlock Shim Status (%s)\n", effectiveDir)
		_, _ = fmt.Fprintf(stdout, "  Installed:      %d / %d supported tools\n", activeCount, len(shims))
		pathState := "no (add `export PATH=\"" + effectiveDir + ":$PATH\"`)"
		if inPath {
			if inPathFront {
				pathState = "yes (first in $PATH)"
			} else {
				pathState = "yes (in $PATH)"
			}
		}
		_, _ = fmt.Fprintf(stdout, "  Active in PATH: %s\n", pathState)
		if airlockShadow {
			_, _ = fmt.Fprintf(stdout, "  Warning:        found %s inside shim dir (shadows package-manager upgrades)\n", binName)
		}
		if len(missingHost) > 0 {
			_, _ = fmt.Fprintf(stdout, "  Missing host:   %s\n", strings.Join(missingHost, ", "))
		}
		return ux.ExitSuccess
	}
	return ux.ExitSuccess
}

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

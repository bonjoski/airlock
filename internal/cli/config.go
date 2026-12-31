package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/ux"
	"gopkg.in/yaml.v3"
)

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
	if err := os.WriteFile(*outPath, []byte(content), 0644); err != nil { //nolint:gosec // airlock.yaml is a non-secret workspace policy file
		_, _ = fmt.Fprintf(stderr, "airlock: failed to write %s: %v\n", *outPath, err)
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
		_, _ = fmt.Fprintf(stderr, "airlock config: failed to format YAML: %v\n", marshalErr)
		return ux.ExitError
	}
	_, _ = fmt.Fprint(stdout, string(raw))
	return ux.ExitSuccess
}

func detectProjectType(dir string) string {
	return config.DetectProjectType(dir)
}

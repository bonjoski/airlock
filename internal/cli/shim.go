package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/airlock/pkg/shim"
	"github.com/bonjoski/airlock/pkg/ux"
)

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
		return runShimInstall(mgr, *targetDir, effectiveDir, effectiveJSON, *quiet, stdout, stderr)
	case "uninstall":
		return runShimUninstall(mgr, *targetDir, effectiveDir, effectiveJSON, *quiet, stdout, stderr)
	case "list":
		return runShimList(mgr, *targetDir, effectiveDir, effectiveJSON, *quiet, stdout, stderr)
	case "status":
		return runShimStatus(mgr, *targetDir, effectiveDir, effectiveJSON, *quiet, stdout, stderr)
	}
	return ux.ExitSuccess
}

func runShimInstall(mgr shim.Manager, targetDir, effectiveDir string, effectiveJSON, quiet bool, stdout, stderr io.Writer) int {
	installed, err := mgr.Install(targetDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock: failed to install shims: %v\n", err)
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
	if !quiet {
		_, _ = fmt.Fprintf(stdout, "Airlock: successfully installed %d transparent shims in %s\n", len(installed), effectiveDir)
		for _, tool := range installed {
			_, _ = fmt.Fprintf(stdout, "  -> %s\n", tool)
		}
		_, _ = fmt.Fprintln(stdout, "\nTo activate, ensure the shim directory is at the front of your $PATH:")
		_, _ = fmt.Fprintf(stdout, "  export PATH=\"%s:$PATH\"\n", effectiveDir)
	}
	return ux.ExitSuccess
}

func runShimUninstall(mgr shim.Manager, targetDir, effectiveDir string, effectiveJSON, quiet bool, stdout, stderr io.Writer) int {
	if err := mgr.Uninstall(targetDir); err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock: failed to uninstall shims: %v\n", err)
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
	if !quiet {
		_, _ = fmt.Fprintf(stdout, "Airlock: successfully removed shims from %s\n", effectiveDir)
	}
	return ux.ExitSuccess
}

func runShimList(mgr shim.Manager, targetDir, effectiveDir string, effectiveJSON, quiet bool, stdout, stderr io.Writer) int {
	shims, err := mgr.List(targetDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock: failed to list shims: %v\n", err)
		return ux.ExitError
	}
	if effectiveJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(shims)
		return ux.ExitSuccess
	}
	if !quiet {
		_, _ = fmt.Fprintf(stdout, "Airlock Shims (%s):\n", effectiveDir)
	}
	for _, s := range shims {
		if quiet {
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
}

func runShimStatus(mgr shim.Manager, targetDir, effectiveDir string, effectiveJSON, quiet bool, stdout, stderr io.Writer) int {
	shims, err := mgr.List(targetDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock: failed to inspect shims: %v\n", err)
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

	if quiet {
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

package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/shim"
)

// CheckToolchainShims evaluates toolchain shim installation and PATH presence.
func CheckToolchainShims(_ context.Context, opts Options) []CheckResult {
	shimDir := opts.ShimDir
	if shimDir == "" && opts.HomeDir != "" {
		shimDir = filepath.Join(opts.HomeDir, ".airlock", "bin")
	}
	if strings.TrimSpace(shimDir) == "" {
		return []CheckResult{
			{
				ID: "shims-path-configured", Category: "Toolchain Shims", Status: StatusWarn,
				Title: "Toolchain shims in $PATH", Details: "Unable to determine shim directory ($HOME is unset)",
				Recommendation: "Set HOME or pass --target to inspect toolchain shims.",
			},
			{
				ID: "shims-inventory", Category: "Toolchain Shims", Status: StatusWarn,
				Title: "Active shim inventory", Details: "Unable to inspect shims because $HOME is unset",
				Recommendation: "Set HOME and run 'airlock shim install' if you want transparent shims.",
			},
		}
	}

	pathVar := opts.PathEnv
	if pathVar == "" {
		pathVar = os.Getenv("PATH")
	}

	shims, err := shim.NewManager().ListWithPath(shimDir, pathVar)
	var activeTools, missingHostTools []string
	if err == nil {
		for _, s := range shims {
			if s.Installed {
				activeTools = append(activeTools, s.Tool)
				if s.TargetHostBinary == "" {
					missingHostTools = append(missingHostTools, s.Tool)
				}
			}
		}
	}

	cleanShimDir := filepath.Clean(shimDir)
	safeQuotedShim := "'" + strings.ReplaceAll(cleanShimDir, "'", `'\''`) + "'"

	results := []CheckResult{
		checkShimPathPresence(shimDir, opts.HomeDir, pathVar, safeQuotedShim, activeTools, err),
		checkShimInventory(shimDir, safeQuotedShim, activeTools, missingHostTools, err),
	}
	results = append(results, checkShimShadowing(shimDir, pathVar)...)
	return results
}

func checkShimPathPresence(shimDir, homeDir, pathVar, safeQuotedShim string, activeTools []string, listErr error) CheckResult {
	cleanShimDir := filepath.Clean(shimDir)
	altShimDir := ""
	if homeDir != "" {
		altShimDir = filepath.Clean(filepath.Join(homeDir, ".airlock", "shims"))
	}

	foundInPath := false
	for _, entry := range filepath.SplitList(pathVar) {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		cleanEntry := filepath.Clean(entry)
		if cleanEntry == cleanShimDir || (altShimDir != "" && cleanEntry == altShimDir) {
			foundInPath = true
			break
		}
	}

	if foundInPath {
		return CheckResult{
			ID: "shims-path-configured", Category: "Toolchain Shims", Status: StatusPass,
			Title: "Toolchain shims in $PATH", Details: fmt.Sprintf("Shim directory (%s) is active in $PATH", shimDir),
		}
	}
	if listErr == nil && len(activeTools) == 0 {
		return CheckResult{
			ID: "shims-path-configured", Category: "Toolchain Shims", Status: StatusSkipped,
			Title: "Toolchain shims in $PATH", Details: "No toolchain shims installed; $PATH wiring is optional when using direct 'airlock run'",
		}
	}
	if listErr != nil {
		return CheckResult{
			ID: "shims-path-configured", Category: "Toolchain Shims", Status: StatusWarn,
			Title: "Toolchain shims in $PATH", Details: fmt.Sprintf("Unable to verify shim inventory in %s (%v); directory is not in $PATH", shimDir, listErr),
			Recommendation: fmt.Sprintf("Inspect permissions on %s or run 'airlock shim status'.", shimDir),
		}
	}
	return CheckResult{
		ID: "shims-path-configured", Category: "Toolchain Shims", Status: StatusWarn,
		Title: "Toolchain shims in $PATH", Details: fmt.Sprintf("Shim directory (%s) is not in $PATH (%d active shim(s) shadowed)", shimDir, len(activeTools)),
		Recommendation: fmt.Sprintf("Add 'export PATH=%s:$PATH' to your shell profile (~/.zshrc or ~/.bashrc) for transparent CLI interception.", safeQuotedShim),
		FixCommand:     fmt.Sprintf("export PATH=%s:\"$PATH\"", safeQuotedShim),
	}
}

func checkShimInventory(shimDir, safeQuotedShim string, activeTools, missingHostTools []string, listErr error) CheckResult {
	if listErr != nil {
		return CheckResult{
			ID: "shims-inventory", Category: "Toolchain Shims", Status: StatusWarn,
			Title: "Active shim inventory", Details: fmt.Sprintf("Unable to inspect shims in %s: %v", shimDir, listErr),
			Recommendation: fmt.Sprintf("Run 'airlock shim install --target %s' to install transparent shims.", safeQuotedShim),
			FixCommand:     fmt.Sprintf("airlock shim install --target %s", safeQuotedShim),
		}
	}
	if len(activeTools) == 0 {
		return CheckResult{
			ID: "shims-inventory", Category: "Toolchain Shims", Status: StatusPass,
			Title: "Active shim inventory", Details: fmt.Sprintf("0 shims currently installed in %s", shimDir),
			Recommendation: "Run 'airlock shim install' if you wish to enable transparent interception for npm/pip/cargo.",
			FixCommand:     "airlock shim install",
		}
	}
	if len(missingHostTools) > 0 {
		return CheckResult{
			ID: "shims-inventory", Category: "Toolchain Shims", Status: StatusWarn,
			Title: "Active shim inventory", Details: fmt.Sprintf("%d shims active (%s), but %d host binaries are missing: %s", len(activeTools), strings.Join(activeTools, ", "), len(missingHostTools), strings.Join(missingHostTools, ", ")),
			Recommendation: "Install the missing host tools or run 'airlock shim uninstall' if not needed.",
			FixCommand:     "airlock shim uninstall",
		}
	}
	return CheckResult{
		ID: "shims-inventory", Category: "Toolchain Shims", Status: StatusPass,
		Title: "Active shim inventory", Details: fmt.Sprintf("%d transparent shims active: %s", len(activeTools), strings.Join(activeTools, ", ")),
	}
}

func checkShimShadowing(shimDir, pathVar string) []CheckResult {
	var results []CheckResult
	binName := "airlock"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	airlockInShimDir := filepath.Join(shimDir, binName)
	if info, err := os.Stat(airlockInShimDir); err == nil && !info.IsDir() {
		results = append(results, CheckResult{
			ID: "shims-shadowing-airlock", Category: "Toolchain Shims", Status: StatusWarn,
			Title:          "Airlock executable inside shim directory",
			Details:        fmt.Sprintf("Found '%s' inside the shim directory. When the shim directory is prepended to $PATH, this copy permanently shadows Homebrew or package manager upgrades.", airlockInShimDir),
			Recommendation: fmt.Sprintf("Remove '%s' so that Homebrew/package manager managed airlock is invoked.", airlockInShimDir),
		})
	}

	var foundBinaries []string
	seen := make(map[string]bool)
	for _, entry := range filepath.SplitList(pathVar) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		candidate := filepath.Join(entry, binName)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() { //nolint:gosec // inspects PATH entries for airlock shadowing
			cleanPath := filepath.Clean(candidate)
			if !seen[cleanPath] {
				seen[cleanPath] = true
				foundBinaries = append(foundBinaries, cleanPath)
			}
		}
	}
	if len(foundBinaries) > 1 {
		results = append(results, CheckResult{
			ID: "shims-path-shadowing", Category: "Toolchain Shims", Status: StatusWarn,
			Title:          "Airlock binary shadowing in $PATH",
			Details:        fmt.Sprintf("Multiple airlock binaries detected in $PATH. Active binary: %s (shadows: %s)", foundBinaries[0], strings.Join(foundBinaries[1:], ", ")),
			Recommendation: fmt.Sprintf("Remove stale airlock binaries (%s) so package manager upgrades take effect.", strings.Join(foundBinaries[1:], ", ")),
		})
	}
	return results
}

// CheckDeclarativeConfig inspects airlock.yaml configuration and schema validity.
func CheckDeclarativeConfig(_ context.Context, opts Options) []CheckResult {
	var results []CheckResult
	wsRoot := opts.WorkspaceRoot

	var discoveredPath string
	if wsRoot != "" {
		for _, name := range config.ConfigFileNames {
			p := filepath.Join(wsRoot, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				discoveredPath = p
				break
			}
		}
	}
	if discoveredPath == "" && opts.HomeDir != "" {
		p := filepath.Join(opts.HomeDir, ".airlock", "config.yaml")
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			discoveredPath = p
		}
	}

	if discoveredPath == "" {
		return []CheckResult{{
			ID: "config-airlock-yaml", Category: "Declarative Configuration", Status: StatusWarn,
			Title: "Workspace declarative policy (airlock.yaml)", Details: "No airlock.yaml or .airlockrc found in workspace root (using baseline hardened defaults)",
			Recommendation: "Run 'airlock init' to generate a project-tailored airlock.yaml declarative policy.",
		}}
	}

	cfg, issues, loadErr := config.LoadFromFileWithIssues(discoveredPath)
	if loadErr != nil {
		return []CheckResult{{
			ID: "config-airlock-yaml", Category: "Declarative Configuration", Status: StatusFail,
			Title: fmt.Sprintf("Workspace policy (%s)", filepath.Base(discoveredPath)), Details: fmt.Sprintf("Failed to parse configuration %s: %v", filepath.Base(discoveredPath), loadErr),
			Recommendation: "Fix YAML/JSON syntax or schema errors in your airlock configuration file.",
		}}
	}

	if len(issues) > 0 {
		var msgs []string
		for _, issue := range issues {
			msgs = append(msgs, fmt.Sprintf("  [%s] %s: %s", issue.Severity, issue.Field, issue.Message))
		}
		results = append(results, CheckResult{
			ID: "config-airlock-yaml", Category: "Declarative Configuration", Status: StatusWarn,
			Title: fmt.Sprintf("Workspace policy (%s)", filepath.Base(discoveredPath)), Details: fmt.Sprintf("%s loaded with %d security guardrail notices:\n%s", filepath.Base(discoveredPath), len(issues), strings.Join(msgs, "\n")),
			Recommendation: "Review and remove restricted path or environment overrides to satisfy security invariants.",
		})
	} else {
		results = append(results, CheckResult{
			ID: "config-airlock-yaml", Category: "Declarative Configuration", Status: StatusPass,
			Title:   fmt.Sprintf("Workspace policy (%s)", filepath.Base(discoveredPath)),
			Details: fmt.Sprintf("%s is valid (mode: %s, allow_domains: %d, allow_read: %d, allow_write: %d)", filepath.Base(discoveredPath), cfg.Mode, len(cfg.Network.AllowDomains), len(cfg.Filesystem.AllowRead), len(cfg.Filesystem.AllowWrite)),
		})
	}
	return results
}

// JSONOptions controls report JSON compactness and filtering.
type JSONOptions struct {
	Compact    bool // Collapse SKIPPED checks into skipped_ids and omit verbose why_details unless IncludeWhy is true
	IncludeWhy bool // Include why_details on each check
	OnlyIssues bool // Retain only WARN and FAIL checks in results
}

// ToJSON serializes the diagnostic report into formatted JSON.
func (r *Report) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// ToJSONWithOptions serializes the diagnostic report according to JSONOptions.
func (r *Report) ToJSONWithOptions(opts JSONOptions) ([]byte, error) {
	if !opts.Compact && opts.IncludeWhy && !opts.OnlyIssues {
		return r.ToJSON()
	}
	cp := *r
	cp.Results = make([]CheckResult, 0, len(r.Results))
	var skippedIDs []string
	for _, res := range r.Results {
		if opts.OnlyIssues && res.Status != StatusWarn && res.Status != StatusFail {
			if res.Status == StatusSkipped {
				skippedIDs = append(skippedIDs, res.ID)
			}
			continue
		}
		if opts.Compact && res.Status == StatusSkipped {
			skippedIDs = append(skippedIDs, res.ID)
			continue
		}
		item := res
		if !opts.IncludeWhy {
			item.WhyDetails = ""
		}
		if opts.Compact && item.Status == StatusPass {
			item.Recommendation = ""
		}
		cp.Results = append(cp.Results, item)
	}
	if len(skippedIDs) > 0 {
		cp.SkippedIDs = skippedIDs
	}
	if opts.Compact {
		return json.Marshal(&cp)
	}
	return json.MarshalIndent(&cp, "", "  ")
}

// FormatTerminal generates an ANSI styled text summary suitable for CLI terminal output.
func (r *Report) FormatTerminal(useColor bool) string {
	return r.FormatTerminalWithOptions(useColor, false)
}

// FormatTerminalWithOptions renders the diagnostic report with optional progressive disclosure (--why).
func (r *Report) FormatTerminalWithOptions(useColor bool, showWhy bool) string {
	var sb strings.Builder
	sb.WriteString("Airlock Doctor — System Diagnostics & Health Report\n")
	sb.WriteString("==================================================\n")
	fmt.Fprintf(&sb, "Platform:       %s\n", r.Platform)
	fmt.Fprintf(&sb, "Workspace Root: %s\n", r.WorkspaceRoot)
	if r.NestedSandbox {
		sb.WriteString("Environment:    Nested sandbox detected (CONFINED checks are informational)\n")
	}
	fmt.Fprintf(&sb, "Timestamp:      %s\n\n", r.Timestamp.Format(time.RFC3339))

	categories := []string{
		"Platform Sandbox Primitives",
		"Storage & Permissions",
		"Network & Proxy",
		"Toolchain Shims",
		"Declarative Configuration",
	}
	for _, cat := range categories {
		formatCategoryResults(&sb, cat, r.Results, useColor, showWhy)
	}
	formatPostureSummary(&sb, r.PostureSummary)

	healthStatus := "HEALTHY"
	if !r.Healthy {
		healthStatus = "UNHEALTHY"
	}
	if useColor {
		if r.Healthy {
			healthStatus = "\033[32mHEALTHY\033[0m"
		} else {
			healthStatus = "\033[31mUNHEALTHY\033[0m"
		}
	}
	sb.WriteString("--------------------------------------------------\n")
	fmt.Fprintf(&sb, "Summary: %d passed, %d confined, %d skipped, %d warnings, %d failures (System %s)\n",
		r.Passed, r.Confined, r.Skipped, r.Warnings, r.Failures, healthStatus)
	return sb.String()
}

func formatCategoryResults(sb *strings.Builder, cat string, results []CheckResult, useColor, showWhy bool) {
	var catResults []CheckResult
	for _, res := range results {
		if res.Category == cat {
			catResults = append(catResults, res)
		}
	}
	if len(catResults) == 0 {
		return
	}

	symbols := map[Status]string{
		StatusPass:     "✓ PASS",
		StatusConfined: "◈ CONFINED",
		StatusSkipped:  "○ SKIPPED",
		StatusWarn:     "⚠ WARN",
		StatusFail:     "✗ FAIL",
	}
	if useColor {
		symbols[StatusPass] = "\033[32m✓ PASS\033[0m"
		symbols[StatusConfined] = "\033[36m◈ CONFINED\033[0m"
		symbols[StatusSkipped] = "\033[90m○ SKIPPED\033[0m"
		symbols[StatusWarn] = "\033[33m⚠ WARN\033[0m"
		symbols[StatusFail] = "\033[31m✗ FAIL\033[0m"
	}

	fmt.Fprintf(sb, "[%s]\n", cat)
	for _, res := range catResults {
		fmt.Fprintf(sb, "  %s %s: %s\n", symbols[res.Status], res.ID, res.Title)
		if res.Details != "" {
			for _, line := range strings.Split(res.Details, "\n") {
				fmt.Fprintf(sb, "         %s\n", line)
			}
		}
		if showWhy && res.WhyDetails != "" {
			fmt.Fprintf(sb, "         Why: %s\n", res.WhyDetails)
		}
		if res.Recommendation != "" && res.Status != StatusPass && res.Status != StatusConfined && res.Status != StatusSkipped {
			fmt.Fprintf(sb, "         -> Recommendation: %s\n", res.Recommendation)
		}
	}
	sb.WriteString("\n")
}

func formatPostureSummary(sb *strings.Builder, ps *PostureSummary) {
	if ps == nil {
		return
	}
	sb.WriteString("[Posture Summary]\n")
	fmt.Fprintf(sb, "  Kernel Backend:  %s\n", ps.KernelBackend)
	fmt.Fprintf(sb, "  $HOME Posture:   %s\n", ps.HomeMode)
	fmt.Fprintf(sb, "  Protected:       %s\n", strings.Join(ps.ProtectedPaths, ", "))
	fmt.Fprintf(sb, "  Unprotected:     %s\n", ps.UnprotectedNotice)
	shimDesc := "none installed"
	if len(ps.ActiveShims) > 0 {
		pathNote := "not in $PATH"
		if ps.ShimsInPath {
			pathNote = "active in $PATH"
		}
		shimDesc = fmt.Sprintf("%d installed (%s) — %s", len(ps.ActiveShims), strings.Join(ps.ActiveShims, ", "), pathNote)
	}
	fmt.Fprintf(sb, "  Toolchain Shims: %s\n\n", shimDesc)
}

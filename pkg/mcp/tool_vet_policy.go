package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/vet"
)

// VetArgs represents input arguments for airlock_vet.
type VetArgs struct {
	Command     string `json:"command,omitempty"`
	Workspace   string `json:"workspace,omitempty"`
	Strict      bool   `json:"strict,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	EmitReceipt *bool  `json:"emit_receipt,omitempty"`
}

// VetResult represents structured supply-chain vetting output.
type VetResult struct {
	Passed       bool         `json:"passed"`
	Strict       bool         `json:"strict"`
	TotalIssues  int          `json:"total_issues"`
	HighCritical int          `json:"high_critical_issues"`
	Findings     []VetFinding `json:"findings"`
	Summary      string       `json:"summary"`
}

// VetFinding represents a single Argus threat finding.
type VetFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Target      string `json:"target,omitempty"`
}

func (h *DefaultToolHandler) HandleVet(ctx context.Context, rawArgs json.RawMessage) (*CallToolResult, error) {
	var args VetArgs
	if len(rawArgs) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, fmt.Errorf("failed to parse airlock_vet arguments: %w", err)
		}
	}

	var cmdTokens []string
	if strings.TrimSpace(args.Command) != "" {
		cmdTokens = strings.Fields(args.Command)
	}
	targetWorkspace := args.Workspace
	if targetWorkspace == "" && len(cmdTokens) == 0 {
		if cwd, err := os.Getwd(); err == nil {
			targetWorkspace = sandbox.FindWorkspaceRoot(cwd)
		}
	}

	sessionID := resolveSessionID(args.SessionID)
	emitReceipt := shouldEmitReceipt(args.EmitReceipt, sessionID)
	receiptDir := strings.TrimSpace(os.Getenv("FABRIAL_RECEIPT_DIR"))
	if emitReceipt && receiptDir != "" {
		if err := ValidateReceiptDir(receiptDir, targetWorkspace); err != nil {
			return NewUBMCPErrorResult(&UBMCPError{
				Code:           "AIRLOCK_RECEIPT_POLICY_DENIED",
				ExitCode:       ExitPolicyDeny,
				Retryable:      false,
				Summary:        "Refused receipt persistence because FABRIAL_RECEIPT_DIR failed non-symlink security verification.",
				RemediationCmd: "fabrial doctor --fix",
				Why:            "Receipt directories must be real user-owned directories (O_NOFOLLOW) to prevent symlink traversal attacks.",
				DeepWhy:        err.Error(),
				References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
			}), nil
		}
	}

	report, err := vet.NewEngine(vet.Config{StrictMode: args.Strict}).Inspect(ctx, cmdTokens, targetWorkspace)
	if err != nil {
		return nil, fmt.Errorf("argus inspection failed: %w", err)
	}

	findingsList, highCriticalCount := collectVetFindings(report)
	passed := !report.BlockExecution || (!args.Strict && len(findingsList) > 0)
	summary := formatVetSummary(passed, len(findingsList), highCriticalCount)

	rcptID, errRes := emitVetReceiptIfEnabled(ctx, emitReceipt, receiptDir, targetWorkspace, sessionID, args.Command, cmdTokens, args.Strict, passed, len(findingsList), highCriticalCount)
	if errRes != nil {
		return errRes, nil
	}

	if !passed {
		var detailLines []string
		for _, f := range findingsList {
			detailLines = append(detailLines, fmt.Sprintf("[%s] %s: %s", f.Severity, f.RuleID, f.Description))
		}
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_VET_BLOCKED",
			ExitCode:       ExitSupplyChainBlock,
			Retryable:      true,
			Summary:        summary,
			RemediationCmd: "airlock vet --strict",
			Why:            "Pre-execution static analysis blocks typosquatted packages and malicious install hooks before execution.",
			DeepWhy:        strings.Join(detailLines, "\n"),
			SelfHeal: &SelfHealHint{
				SuggestedTool:         "airlock_vet",
				SuggestedArgs:         map[string]any{"strict": true},
				RequiresHumanApproval: true,
			},
			ReceiptID:  rcptID,
			References: []string{"https://github.com/bonjoski/airlock/blob/main/docs/use-cases/03-preflight-policy-vetting.md"},
		}), nil
	}

	resBytes, err := json.MarshalIndent(VetResult{
		Passed:       passed,
		Strict:       args.Strict,
		TotalIssues:  len(findingsList),
		HighCritical: highCriticalCount,
		Findings:     findingsList,
		Summary:      summary,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to format vet result: %w", err)
	}
	return &CallToolResult{Content: []ContentItem{{Type: "text", Text: string(resBytes)}}, IsError: false}, nil
}

func collectVetFindings(report *vet.Report) ([]VetFinding, int) {
	var findingsList []VetFinding
	highCriticalCount := 0
	for _, f := range report.Findings {
		findingsList = append(findingsList, VetFinding{
			RuleID:      f.RuleID,
			Severity:    string(f.Severity),
			Description: f.Description,
			Target:      f.Target,
		})
		if f.Severity == vet.RiskHigh || f.Severity == vet.RiskCritical {
			highCriticalCount++
		}
	}
	return findingsList, highCriticalCount
}

func formatVetSummary(passed bool, total, highCritical int) string {
	if !passed {
		return fmt.Sprintf("Argus detected %d High/Critical security violations (strict mode blocked execution).", highCritical)
	}
	if total > 0 {
		return fmt.Sprintf("Argus detected %d informational/low issues.", total)
	}
	return "Argus static analysis passed with no blocking issues."
}

func emitVetReceiptIfEnabled(ctx context.Context, emitReceipt bool, receiptDir, targetWorkspace, sessionID, rawCmd string, cmdTokens []string, strict, passed bool, total, highCritical int) (string, *CallToolResult) {
	if !emitReceipt || receiptDir == "" {
		return "", nil
	}
	verdict := VerdictAllow
	ffCode := ""
	if !passed {
		verdict = VerdictDeny
		ffCode = "AIRLOCK_VET_BLOCKED"
	}
	subjName := targetWorkspace
	if len(cmdTokens) > 0 {
		subjName = cmdTokens[0]
	}
	if subjName == "" {
		subjName = "airlock-vet"
	}
	id, _, rcptErr := EmitReceipt(ctx, ReceiptParams{
		ReceiptDir:    receiptDir,
		WorkspaceRoot: targetWorkspace,
		SessionID:     sessionID,
		SubjectName:   subjName,
		SubjectData:   []byte(rawCmd + "\x00" + targetWorkspace),
		Verdict:       verdict,
		Claims: map[string]any{
			"tool_action":          "airlock_vet",
			"strict":               strict,
			"total_issues":         total,
			"high_critical_issues": highCritical,
		},
		FixForwardCode: ffCode,
	})
	if rcptErr != nil {
		return "", receiptErrorResult(rcptErr)
	}
	return id, nil
}

// PolicyCheckArgs represents input arguments for airlock_policy_check.
type PolicyCheckArgs struct {
	Workspace  string `json:"workspace,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Path       string `json:"path,omitempty"`
	EnvVar     string `json:"env_var,omitempty"`
}

// PolicyCheckResult represents structured policy evaluation output.
type PolicyCheckResult struct {
	ConfigFound     bool                   `json:"config_found"`
	ConfigPath      string                 `json:"config_path,omitempty"`
	Mode            string                 `json:"mode"`
	Airgap          bool                   `json:"airgap"`
	DomainCheck     map[string]interface{} `json:"domain_check,omitempty"`
	PathCheck       map[string]interface{} `json:"path_check,omitempty"`
	EnvCheck        map[string]interface{} `json:"env_check,omitempty"`
	GuardrailAlerts []string               `json:"guardrail_alerts,omitempty"`
}

func (h *DefaultToolHandler) HandlePolicyCheck(ctx context.Context, rawArgs json.RawMessage) (*CallToolResult, error) {
	var args PolicyCheckArgs
	if len(rawArgs) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, fmt.Errorf("failed to parse airlock_policy_check arguments: %w", err)
		}
	}

	workspaceRoot := args.Workspace
	if workspaceRoot == "" {
		if cwd, err := os.Getwd(); err == nil {
			workspaceRoot = sandbox.FindWorkspaceRoot(cwd)
		}
	}

	loadedCfg, configPath := discoverPolicyCheckConfig(args.ConfigPath, workspaceRoot)
	epvpPol, epvpActive, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_POLICY_INVALID",
			ExitCode:       ExitPolicyDeny,
			Retryable:      false,
			Summary:        "BONJOSKI_POLICY_AIRLOCK failed fail-closed PPMS v1 schema validation.",
			RemediationCmd: "airlock policy validate --stdin",
			Why:            "Airlock refuses policy checks when BONJOSKI_POLICY_AIRLOCK is invalid.",
			DeepWhy:        pErr.Error(),
			References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
		}), nil
	}

	var alertStrings []string
	for _, issue := range config.SanitizeAndEnforceGuardrails(loadedCfg) {
		alertStrings = append(alertStrings, fmt.Sprintf("[%s] %s: %s", issue.Severity, issue.Field, issue.Message))
	}

	effMode := string(loadedCfg.Mode)
	effAirgap := loadedCfg.Network.Airgap
	if epvpActive {
		effMode = epvpPol.ProfileMode
		if epvpPol.DenyNetworkEgress {
			effAirgap = true
		}
		alertStrings = append(alertStrings, fmt.Sprintf("[POLICY] BONJOSKI_POLICY_AIRLOCK active (profile_mode=%s, deny_network_egress=%t)", epvpPol.ProfileMode, epvpPol.DenyNetworkEgress))
	}

	res := PolicyCheckResult{
		ConfigFound:     configPath != "",
		ConfigPath:      configPath,
		Mode:            effMode,
		Airgap:          effAirgap,
		GuardrailAlerts: alertStrings,
	}
	if strings.TrimSpace(args.Domain) != "" {
		res.DomainCheck = evaluatePolicyDomain(strings.TrimSpace(args.Domain), effAirgap, loadedCfg.Network.AllowDomains)
	}
	if strings.TrimSpace(args.Path) != "" {
		res.PathCheck = evaluatePolicyPath(strings.TrimSpace(args.Path), epvpActive, epvpPol)
	}
	if strings.TrimSpace(args.EnvVar) != "" {
		res.EnvCheck = evaluatePolicyEnv(strings.TrimSpace(args.EnvVar), epvpActive, epvpPol)
	}

	resBytes, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to format policy check result: %w", err)
	}
	return &CallToolResult{Content: []ContentItem{{Type: "text", Text: string(resBytes)}}, IsError: false}, nil
}

func discoverPolicyCheckConfig(explicitPath, workspaceRoot string) (*config.Config, string) {
	if explicitPath != "" {
		if cfg, err := config.LoadFromFile(explicitPath); err == nil {
			return cfg, explicitPath
		}
	} else if p, cfg, err := config.DiscoverConfig(workspaceRoot); err == nil && cfg != nil {
		return cfg, p
	}
	return config.DefaultConfig(), explicitPath
}

func evaluatePolicyDomain(targetDomain string, effAirgap bool, allowDomains []string) map[string]interface{} {
	allowed := false
	reason := "Blocked: not present in allowed domains or airgap mode active"
	if !effAirgap {
		baselineDomains := []string{
			"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org",
			"files.pythonhosted.org", "crates.io", "static.crates.io",
			"index.crates.io", "proxy.golang.org", "sum.golang.org",
		}
		if config.MatchAnyDomain(baselineDomains, targetDomain) {
			allowed = true
			reason = "Permitted: matches baseline standard package registry"
		} else if config.MatchAnyDomain(allowDomains, targetDomain) {
			allowed = true
			reason = "Permitted: matches declarative policy allow_domains rule"
		}
	}
	return map[string]interface{}{"domain": targetDomain, "allowed": allowed, "reason": reason}
}

func evaluatePolicyPath(targetPath string, epvpActive bool, epvpPol epvp.Policy) map[string]interface{} {
	isForbidden := config.IsForbiddenPath(targetPath)
	forbiddenReason := ""
	if isForbidden {
		forbiddenReason = "Strictly blocked by Airlock Guardrail: sensitive secret or restricted system path."
	} else if epvpActive {
		homeDir, _ := os.UserHomeDir()
		expandHome := func(p string) string {
			t := strings.TrimSpace(p)
			if t == "~" && homeDir != "" {
				return filepath.Clean(homeDir)
			}
			if strings.HasPrefix(t, "~/") && homeDir != "" {
				return filepath.Clean(filepath.Join(homeDir, t[2:]))
			}
			return filepath.Clean(t)
		}
		normTarget := expandHome(targetPath)
		for _, rp := range epvpPol.RestrictedPaths {
			normRP := expandHome(rp)
			if normRP == "" {
				continue
			}
			if strings.EqualFold(normRP, normTarget) || strings.HasPrefix(strings.ToLower(normTarget), strings.ToLower(strings.TrimSuffix(normRP, string(filepath.Separator)))+string(filepath.Separator)) {
				isForbidden = true
				forbiddenReason = "Strictly blocked by BONJOSKI_POLICY_AIRLOCK restricted_paths."
				break
			}
		}
	}
	status := "PERMITTED_IN_SANDBOX"
	if isForbidden {
		status = "DENIED"
	}
	return map[string]interface{}{"path": targetPath, "guardrail_restricted": isForbidden, "status": status, "reason": forbiddenReason}
}

func evaluatePolicyEnv(envVar string, epvpActive bool, epvpPol epvp.Policy) map[string]interface{} {
	forbidden := config.IsForbiddenEnv(envVar) || envVar == "DYLD_LIBRARY_PATH"
	reason := "Permitted if present in allowlist"
	if forbidden {
		reason = "Strictly stripped by Airlock Guardrail: Dynamic linker injection variable."
	} else if epvpActive {
		for _, sv := range epvpPol.StripEnvVars {
			if strings.EqualFold(strings.TrimSpace(sv), envVar) {
				forbidden = true
				reason = "Strictly stripped by BONJOSKI_POLICY_AIRLOCK strip_env_vars."
				break
			}
		}
	}
	return map[string]interface{}{"variable": envVar, "guardrail_restricted": forbidden, "reason": reason}
}

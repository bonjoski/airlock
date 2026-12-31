package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/env"
	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/redact"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/secrets"
)

type execToolState struct {
	args                 ExecArgs
	cmdTokens            []string
	workspaceRoot        string
	sessionID            string
	emitReceipt          bool
	receiptDir           string
	loadedCfg            *config.Config
	discoveredConfigPath string
	airgap               bool
	antiLoopback         bool
	strictHome           bool
	extraDomains         []string
	keptEnvVars          []string
	deniedEnvVars        []string
	extraAllowRead       []string
	extraAllowWrite      []string
	extraDenyRead        []string
	extraDenyWrite       []string
	ignoredVetRules      []string
	allowedUnixSockets   []string
	allowedLoopbackPorts []int
	vetEnabled           bool
	vetStrict            bool
}

func (s *execToolState) emitExecReceipt(ctx context.Context, verdict Verdict, ffCode string, exitCode, leaseCount int) (string, error) {
	if !s.emitReceipt || s.receiptDir == "" {
		return "", nil
	}
	egressMode := "proxy_allowlist"
	if s.airgap {
		egressMode = "airgap"
	} else if s.args.AllowNetwork {
		egressMode = "direct_network"
	}
	rcptID, _, err := EmitReceipt(ctx, ReceiptParams{
		ReceiptDir:    s.receiptDir,
		WorkspaceRoot: s.workspaceRoot,
		SessionID:     s.sessionID,
		SubjectName:   s.cmdTokens[0],
		SubjectData:   []byte(strings.Join(s.cmdTokens, "\x00")),
		Verdict:       verdict,
		Claims: map[string]any{
			"tool_action":    "airlock_exec",
			"profile_mode":   config.ProfileAgent,
			"kernel_backend": kernelBackendName(),
			"egress_mode":    egressMode,
			"airgap":         s.airgap,
			"exit_code":      exitCode,
			"leases_count":   leaseCount,
		},
		FixForwardCode: ffCode,
	})
	return rcptID, err
}

func (h *DefaultToolHandler) HandleExec(ctx context.Context, rawArgs json.RawMessage) (*CallToolResult, error) {
	st, errRes, err := parseExecState(rawArgs)
	if err != nil {
		return nil, err
	}
	if errRes != nil {
		return errRes, nil
	}

	loadExecConfig(st)
	if pErr := applyExecEPVPPolicy(ctx, st); pErr != nil {
		return pErr, nil
	}

	redeemed, injectedEnv, cleanups, errRes := redeemExecLeases(ctx, st)
	for _, fn := range cleanups {
		defer fn()
	}
	if errRes != nil {
		return errRes, nil
	}

	return executeAndFormatExec(ctx, st, redeemed, injectedEnv)
}

func parseExecState(rawArgs json.RawMessage) (*execToolState, *CallToolResult, error) {
	var args ExecArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, nil, fmt.Errorf("failed to parse airlock_exec arguments: %w", err)
	}
	if strings.TrimSpace(args.Command) == "" {
		return nil, NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_INVALID_ARGS",
			ExitCode:       ExitRuntimeErr,
			Retryable:      true,
			Summary:        "Missing required 'command' argument for airlock_exec.",
			RemediationCmd: "airlock run -- <command>",
			Why:            "Airlock requires an explicit command to execute inside the sandbox boundary.",
		}), nil
	}

	var cmdTokens []string
	if len(args.Args) > 0 {
		cmdTokens = append([]string{args.Command}, args.Args...)
	} else {
		cmdTokens = strings.Fields(args.Command)
	}
	if len(cmdTokens) == 0 {
		return nil, NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_INVALID_ARGS",
			ExitCode:       ExitRuntimeErr,
			Retryable:      true,
			Summary:        "Command for airlock_exec must contain at least one executable token.",
			RemediationCmd: "airlock run -- <command>",
			Why:            "Airlock requires an explicit executable token to confine inside the sandbox.",
		}), nil
	}

	workspaceRoot := args.Workspace
	if workspaceRoot == "" {
		if cwd, err := os.Getwd(); err == nil {
			workspaceRoot = sandbox.FindWorkspaceRoot(cwd)
		}
	}

	sessionID := resolveSessionID(args.SessionID)
	emitReceipt := shouldEmitReceipt(args.EmitReceipt, sessionID)
	receiptDir := strings.TrimSpace(os.Getenv("FABRIAL_RECEIPT_DIR"))
	if emitReceipt && receiptDir != "" {
		if err := ValidateReceiptDir(receiptDir, workspaceRoot); err != nil {
			return nil, NewUBMCPErrorResult(&UBMCPError{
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

	return &execToolState{
		args:          args,
		cmdTokens:     cmdTokens,
		workspaceRoot: workspaceRoot,
		sessionID:     sessionID,
		emitReceipt:   emitReceipt,
		receiptDir:    receiptDir,
		airgap:        args.Airgap,
		antiLoopback:  true,
		extraDomains:  append([]string(nil), args.AllowDomains...),
		keptEnvVars:   append([]string(nil), args.KeepEnv...),
		vetEnabled:    true,
		vetStrict:     true,
	}, nil, nil
}

func loadExecConfig(st *execToolState) {
	loadedCfg, _ := config.GetBuiltinProfile(config.ProfileAgent)
	discoveredConfigPath := st.args.ConfigPath
	if discoveredConfigPath != "" {
		if cfg, err := config.LoadFromFile(discoveredConfigPath); err == nil {
			if config.IsUntrustedWorkspaceConfigPath(discoveredConfigPath, st.workspaceRoot) {
				loadedCfg, _ = config.AttenuateWorkspaceConfig(loadedCfg, cfg, st.workspaceRoot)
			} else {
				loadedCfg = config.MergeProfiles(loadedCfg, cfg)
			}
		}
	} else if p, cfg, _, err := config.DiscoverAndMergeConfig(loadedCfg, st.workspaceRoot); err == nil && cfg != nil {
		loadedCfg = cfg
		discoveredConfigPath = p
	}

	st.loadedCfg = loadedCfg
	st.discoveredConfigPath = discoveredConfigPath
	if loadedCfg == nil {
		return
	}

	config.SanitizeAndEnforceGuardrails(loadedCfg)
	if loadedCfg.Network.Airgap && !st.args.AllowNetwork {
		st.airgap = true
	}
	if loadedCfg.Network.AntiLoopback {
		st.antiLoopback = true
	}
	st.allowedUnixSockets = append(st.allowedUnixSockets, loadedCfg.Network.AllowedUnixSockets...)
	st.allowedLoopbackPorts = append(st.allowedLoopbackPorts, loadedCfg.Network.AllowedLoopbackPorts...)
	st.extraDomains = append(st.extraDomains, loadedCfg.Network.AllowDomains...)
	st.keptEnvVars = append(st.keptEnvVars, loadedCfg.Env.Allow...)
	st.deniedEnvVars = append(st.deniedEnvVars, loadedCfg.Env.Deny...)
	st.extraAllowRead = append(st.extraAllowRead, loadedCfg.Filesystem.AllowRead...)
	st.extraAllowWrite = append(st.extraAllowWrite, loadedCfg.Filesystem.AllowWrite...)
	st.extraDenyRead = append(st.extraDenyRead, loadedCfg.Filesystem.DenyRead...)
	st.extraDenyWrite = append(st.extraDenyWrite, loadedCfg.Filesystem.DenyWrite...)
	if loadedCfg.Vetting.Enable {
		st.vetEnabled = true
	}
	if loadedCfg.Vetting.Strict {
		st.vetStrict = true
	}
	st.ignoredVetRules = append(st.ignoredVetRules, loadedCfg.Vetting.IgnoredRules...)
}

func applyExecEPVPPolicy(ctx context.Context, st *execToolState) *CallToolResult {
	activePolicy, policyActive, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_POLICY_INVALID", ExitPolicyDeny, 0)
		if rcptErr != nil {
			return receiptErrorResult(rcptErr)
		}
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_POLICY_INVALID",
			ExitCode:       ExitPolicyDeny,
			Retryable:      false,
			Summary:        "BONJOSKI_POLICY_AIRLOCK failed fail-closed PPMS v1 schema validation.",
			RemediationCmd: "airlock policy validate --stdin",
			Why:            "Airlock refuses execution when BONJOSKI_POLICY_AIRLOCK is invalid.",
			DeepWhy:        pErr.Error(),
			ReceiptID:      rcptID,
			References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
		})
	}
	if !policyActive {
		return nil
	}

	cfgMode := ""
	if st.loadedCfg != nil {
		cfgMode = string(st.loadedCfg.Mode)
	}
	if pErr := activePolicy.CheckRun(epvp.RunCheckRequest{
		ProfileName:       string(config.ProfileAgent),
		ConfigMode:        cfgMode,
		AllowDirectNet:    st.args.AllowNetwork,
		HasAllowEgress:    len(st.args.AllowDomains) > 0,
		HasLoopbackAllows: len(st.allowedLoopbackPorts) > 0 || len(st.allowedUnixSockets) > 0,
		KeepEnv:           st.keptEnvVars,
		WorkspaceRoot:     st.workspaceRoot,
		ExplicitWorkspace: st.args.Workspace != "",
	}); pErr != nil {
		rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_POLICY_BLOCK", ExitPolicyDeny, 0)
		if rcptErr != nil {
			return receiptErrorResult(rcptErr)
		}
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_POLICY_BLOCK",
			ExitCode:       ExitPolicyDeny,
			Retryable:      false,
			Summary:        pErr.Error(),
			RemediationCmd: "airlock policy manifest",
			Why:            "BONJOSKI_POLICY_AIRLOCK enforces fail-closed sandbox profile, egress, and environment boundaries.",
			ReceiptID:      rcptID,
			References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
		})
	}
	if activePolicy.BlockLoopbackNet {
		st.antiLoopback = true
		st.allowedLoopbackPorts = nil
		st.allowedUnixSockets = nil
	}
	if activePolicy.DenyNetworkEgress {
		st.airgap = true
		st.args.AllowNetwork = false
		st.extraDomains = nil
		st.allowedLoopbackPorts = nil
		st.allowedUnixSockets = nil
	}
	if activePolicy.StrictHome {
		st.strictHome = true
	}
	if len(activePolicy.RestrictedPaths) > 0 {
		st.extraDenyRead = append(st.extraDenyRead, activePolicy.RestrictedPaths...)
		st.extraDenyWrite = append(st.extraDenyWrite, activePolicy.RestrictedPaths...)
	}
	if len(activePolicy.StripEnvVars) > 0 {
		st.deniedEnvVars = append(st.deniedEnvVars, activePolicy.StripEnvVars...)
	}
	if activePolicy.ProfileMode == "read-only" && st.workspaceRoot != "" {
		canonWS := st.workspaceRoot
		if resWS, rErr := filepath.EvalSymlinks(st.workspaceRoot); rErr == nil && resWS != "" {
			canonWS = resWS
		}
		st.extraDenyWrite = append(st.extraDenyWrite, canonWS)
		st.extraAllowWrite = nil
	}
	return nil
}

func redeemExecLeases(ctx context.Context, st *execToolState) ([]redeemedLease, []string, []func(), *CallToolResult) {
	if len(st.args.SecretLeases) == 0 {
		return nil, nil, nil, nil
	}
	var redeemed []redeemedLease
	var injectedEnv []string
	var cleanups []func()
	lsClient := secrets.NewLocksmithClient("")
	for _, leaseID := range st.args.SecretLeases {
		envVar, secretBytes, cleanup, err := lsClient.RedeemOpaqueLease(ctx, leaseID, st.sessionID)
		if err != nil {
			rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_LEASE_DENIED", ExitSecretGuardBlock, len(st.args.SecretLeases))
			if rcptErr != nil {
				return nil, nil, cleanups, receiptErrorResult(rcptErr)
			}
			return nil, nil, cleanups, NewUBMCPErrorResult(&UBMCPError{
				Code:           "AIRLOCK_LEASE_DENIED",
				ExitCode:       ExitSecretGuardBlock,
				Retryable:      false,
				Summary:        "Unable to redeem opaque secret lease from local Locksmith daemon.",
				RemediationCmd: "fabrial session begin",
				Why:            "Opaque secret leases are session-bound and single-use to prevent unauthorized credential replay.",
				DeepWhy:        err.Error(),
				ReceiptID:      rcptID,
				References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
			})
		}
		cleanups = append(cleanups, cleanup)
		if env.IsDenied(envVar, st.deniedEnvVars) {
			clear(secretBytes)
			rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_POLICY_BLOCK", ExitPolicyDeny, 0)
			if rcptErr != nil {
				return nil, nil, cleanups, receiptErrorResult(rcptErr)
			}
			return nil, nil, cleanups, NewUBMCPErrorResult(&UBMCPError{
				Code:           "AIRLOCK_POLICY_BLOCK",
				ExitCode:       ExitPolicyDeny,
				Retryable:      false,
				Summary:        "Secret lease blocked by BONJOSKI_POLICY_AIRLOCK strip_env_vars.",
				RemediationCmd: "airlock policy manifest",
				Why:            "Active BONJOSKI_POLICY_AIRLOCK strips this environment variable fail-closed.",
				ReceiptID:      rcptID,
				References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
			})
		}
		redeemed = append(redeemed, redeemedLease{envVar: envVar, secret: secretBytes})
		injectedEnv = append(injectedEnv, envVar+"="+string(secretBytes))
	}
	return redeemed, injectedEnv, cleanups, nil
}

func executeAndFormatExec(ctx context.Context, st *execToolState, redeemed []redeemedLease, injectedEnv []string) (*CallToolResult, error) {
	var stdoutBuf, stderrBuf bytes.Buffer
	auditLogger, _ := audit.NewDefaultLogger()
	var effectiveLogger audit.Logger = &audit.NopLogger{}
	if auditLogger != nil {
		defer func() { _ = auditLogger.Close() }()
		effectiveLogger = auditLogger
	}

	eng, err := sandbox.NewEngine(sandbox.Options{ //nolint:contextcheck // NewEngine API does not accept context
		WorkspaceRoot:        st.workspaceRoot,
		Profile:              config.ProfileAgent,
		ConfigPath:           st.discoveredConfigPath,
		Airgap:               st.airgap,
		AllowDirectNet:       st.args.AllowNetwork,
		AntiLoopback:         st.antiLoopback,
		AllowedUnixSockets:   st.allowedUnixSockets,
		AllowedLoopbackPorts: st.allowedLoopbackPorts,
		AllowedDomains:       st.extraDomains,
		ExtraEnv:             injectedEnv,
		KeepEnv:              st.keptEnvVars,
		DenyEnv:              st.deniedEnvVars,
		ExtraAllowRead:       st.extraAllowRead,
		ExtraAllowWrite:      st.extraAllowWrite,
		ExtraDenyRead:        st.extraDenyRead,
		ExtraDenyWrite:       st.extraDenyWrite,
		StrictHome:           st.strictHome,
		NonInteractive:       true,
		AuditLogger:          effectiveLogger,
		VetEnabled:           st.vetEnabled,
		VetStrict:            st.vetStrict,
		IgnoredVetRules:      st.ignoredVetRules,
		Stdout:               &stdoutBuf,
		Stderr:               &stderrBuf,
	})
	if err != nil {
		clear(injectedEnv)
		rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_SANDBOX_DENIED", ExitSandboxViolation, len(redeemed))
		if rcptErr != nil {
			return receiptErrorResult(rcptErr), nil
		}
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_SANDBOX_DENIED",
			ExitCode:       ExitSandboxViolation,
			Retryable:      false,
			Summary:        "Failed to initialize kernel sandbox confinement engine.",
			RemediationCmd: "airlock doctor",
			Why:            "Airlock fails closed whenever OS sandbox primitives cannot be initialized.",
			DeepWhy:        err.Error(),
			ReceiptID:      rcptID,
			References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
		}), nil
	}

	timeoutSec := st.args.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 120
	}
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	start := time.Now()
	exitCode, execErr := eng.Execute(execCtx, st.cmdTokens)
	duration := time.Since(start)
	clear(injectedEnv)

	rawOut := stdoutBuf.Bytes()
	rawErr := stderrBuf.Bytes()
	if len(redeemed) > 0 {
		defer func() {
			clear(rawOut)
			clear(rawErr)
		}()
		if leakedVar, leaked := detectLeasedSecretLeak(rawOut, rawErr, redeemed); leaked {
			clear(rawOut)
			clear(rawErr)
			rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_SECRET_LEAK_BLOCKED", ExitSecretGuardBlock, len(redeemed))
			if rcptErr != nil {
				return receiptErrorResult(rcptErr), nil
			}
			return NewUBMCPErrorResult(&UBMCPError{
				Code:           "AIRLOCK_SECRET_LEAK_BLOCKED",
				ExitCode:       ExitSecretGuardBlock,
				Retryable:      false,
				Summary:        fmt.Sprintf("Blocked output from leaking leased secret for %s.", leakedVar),
				RemediationCmd: "airlock explain sandbox --why",
				Why:            "Airlock scrubs and blocks output containing leased credentials so raw secrets never enter the LLM context window.",
				ReceiptID:      rcptID,
				References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
			}), nil
		}
	}

	return buildExecToolResponse(ctx, st, redeemed, exitCode, execErr, duration, redact.RedactString(string(rawOut)), redact.RedactString(string(rawErr)))
}

func buildExecToolResponse(ctx context.Context, st *execToolState, redeemed []redeemedLease, exitCode int, execErr error, duration time.Duration, redactedStdout, redactedStderr string) (*CallToolResult, error) {
	if execErr != nil && strings.Contains(execErr.Error(), "Argus static analysis") {
		rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_VET_BLOCKED", ExitSupplyChainBlock, len(redeemed))
		if rcptErr != nil {
			return receiptErrorResult(rcptErr), nil
		}
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_VET_BLOCKED",
			ExitCode:       ExitSupplyChainBlock,
			Retryable:      true,
			Summary:        "Paused execution after Argus static analysis detected high-risk supply-chain or shell patterns.",
			RemediationCmd: "airlock vet --strict",
			Why:            "Pre-execution vetting blocks typosquatted packages and malicious install scripts before code runs.",
			DeepWhy:        redactedStderr,
			ReceiptID:      rcptID,
			References:     []string{"https://github.com/bonjoski/airlock/blob/main/docs/use-cases/03-preflight-policy-vetting.md"},
		}), nil
	}

	if (exitCode != 0 || execErr != nil) && isSandboxDenial(execErr, redactedStderr, redactedStdout) {
		rcptID, rcptErr := st.emitExecReceipt(ctx, VerdictDeny, "AIRLOCK_SANDBOX_DENIED", ExitSandboxViolation, len(redeemed))
		if rcptErr != nil {
			return receiptErrorResult(rcptErr), nil
		}
		detail := strings.TrimSpace(redactedStderr)
		if detail == "" && execErr != nil {
			detail = execErr.Error()
		}
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_SANDBOX_DENIED",
			ExitCode:       ExitSandboxViolation,
			Retryable:      true,
			Summary:        fmt.Sprintf("Airlock sandbox denied command '%s' due to confinement policy.", st.cmdTokens[0]),
			RemediationCmd: "airlock explain sandbox --why",
			Why:            "Airlock confines processes to the active workspace and allowlisted egress domains to protect host credentials.",
			DeepWhy:        detail,
			ReceiptID:      rcptID,
			References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
		}), nil
	}

	verdict := VerdictAllow
	ffCode := ""
	if exitCode != 0 || execErr != nil {
		verdict = VerdictDeny
		ffCode = "AIRLOCK_COMMAND_FAILED"
	}
	rcptID, rcptErr := st.emitExecReceipt(ctx, verdict, ffCode, exitCode, len(redeemed))
	if rcptErr != nil {
		return receiptErrorResult(rcptErr), nil
	}

	res := ExecResult{
		ExitCode:       exitCode,
		Stdout:         redactedStdout,
		Stderr:         redactedStderr,
		DurationMs:     duration.Milliseconds(),
		Airgap:         st.airgap,
		AllowedDomains: st.extraDomains,
	}
	if execErr != nil {
		res.Error = execErr.Error()
	}
	resBytes, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to format execution result: %w", err)
	}

	callRes := &CallToolResult{
		Content: []ContentItem{{Type: "text", Text: string(resBytes)}},
		IsError: exitCode != 0 || execErr != nil,
	}
	if callRes.IsError {
		callRes.StructuredContent = SanitizeUBMCPError(&UBMCPError{
			Code:           "AIRLOCK_COMMAND_FAILED",
			ExitCode:       ExitRuntimeErr,
			Retryable:      true,
			Summary:        fmt.Sprintf("Sandboxed command '%s' exited with code %d.", st.cmdTokens[0], exitCode),
			RemediationCmd: "airlock doctor",
			Why:            "The confined command returned a non-zero exit status; inspect stdout/stderr for command diagnostics.",
			DeepWhy:        redactedStderr,
			ReceiptID:      rcptID,
			References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
		})
	}
	return callRes, nil
}

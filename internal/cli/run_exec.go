package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/bridge"
	"github.com/bonjoski/airlock/pkg/interactive"
	"github.com/bonjoski/airlock/pkg/pty"
	"github.com/bonjoski/airlock/pkg/redact"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/ux"
)

func executeDryRun(state *runState, cmdArgs []string, stdout, stderr io.Writer) int {
	rep, repErr := buildDryRunReport(state.toSandboxOptions(), cmdArgs, os.Environ(), state.dryRunWarnings)
	if repErr != nil {
		_, _ = fmt.Fprintf(stderr, "airlock: %v\n", repErr)
		return ux.ExitError
	}
	if state.effectiveJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return ux.ExitSuccess
	}
	if !state.fopts.quiet {
		renderDryRunText(stdout, rep)
	}
	return ux.ExitSuccess
}

func executeSandboxed(ctx context.Context, state *runState, cmdArgs []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fopts := state.fopts
	auditLogger, auditErr := audit.NewDefaultLogger()
	if auditErr != nil && !fopts.quiet {
		_, _ = fmt.Fprintf(stderr, "airlock: warning: failed to open audit log: %v\n", auditErr)
		auditLogger = nil
	}
	if auditLogger != nil {
		defer func() { _ = auditLogger.Close() }()
	}

	argusLogger := audit.NewArgusStreamLogger("")
	defer func() { _ = argusLogger.Close() }()

	var effectiveLogger audit.Logger = argusLogger
	if auditLogger != nil {
		effectiveLogger = audit.NewMultiLogger(auditLogger, argusLogger)
	}

	detector := pty.NewDetector()
	stdinFile, stdinIsFile := stdin.(*os.File)
	isTTY := stdinIsFile && detector.IsTerminal(stdinFile) && !fopts.nonInteractive
	var promptHandler func(domain string) interactive.Grant
	if isTTY && (state.loadedCfg == nil || state.loadedCfg.Interactive.PromptOnUnknownDomain) {
		prompter := interactive.NewTerminalPrompter(state.discoveredConfigPath, time.Duration(state.promptTimeout)*time.Second)
		promptHandler = prompter.PromptDomain
	}

	redactingStdout := redact.NewWriter(stdout)
	defer func() { _ = redactingStdout.Close() }()
	redactingStderr := redact.NewWriter(stderr)
	defer func() { _ = redactingStderr.Close() }()

	opts := state.toSandboxOptions()
	opts.NonInteractive = fopts.nonInteractive
	opts.ScratchBase = fopts.scratchBase
	opts.EnableHoneytokens = fopts.enableHoneytokens
	opts.SessionID = os.Getenv("FABRIAL_SESSION_ID")
	opts.AuditLogger = effectiveLogger
	opts.VetTool = fopts.vetTool
	opts.IgnoredVetRules = state.ignoredVetRules
	opts.PromptHandler = promptHandler
	opts.SessionTicket = fopts.sessionTicket
	opts.Debug = fopts.debug
	opts.Stdout = redactingStdout
	opts.Stderr = redactingStderr
	opts.Stdin = stdin
	start := time.Now()
	var exitCode int
	var err error

	if fopts.microvm {
		exitCode, err = bridge.ExecuteMicroVM(ctx, opts, cmdArgs)
	} else {
		var engine sandbox.Engine
		engine, err = sandbox.NewEngine(opts) //nolint:contextcheck // NewEngine API does not accept context
		if err != nil {
			code := ux.ExitError
			if errors.Is(err, errors.ErrUnsupported) {
				code = ux.ExitSandboxDenied
			}
			_, _ = fmt.Fprintf(stderr, "airlock: initialization error: %v\n", err)
			return code
		}
		exitCode, err = engine.Execute(ctx, cmdArgs)
	}

	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	_ = effectiveLogger.LogExecution(audit.ExecutionRecord{
		Command:        cmdArgs[0],
		Args:           cmdArgs[1:],
		WorkspaceRoot:  state.resolvedWorkspace,
		Airgap:         state.airgap,
		AllowDirectNet: state.allowDirectNet,
		AllowedDomains: state.extraDomains,
		DurationMs:     time.Since(start).Milliseconds(),
		ExitCode:       exitCode,
		Error:          errMsg,
	})

	if err != nil {
		return handleExecError(err, exitCode, cmdArgs[0], state.resolvedWorkspace, state.effectiveJSON, fopts.showWhy, stderr)
	}
	return exitCode
}

func handleExecError(err error, exitCode int, cmdName, workspace string, effectiveJSON, showWhy bool, stderr io.Writer) int {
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
		ffe := ux.FormatSandboxDenial(cmdName, workspace, err.Error())
		ffe.ExitCode = exitCode
		_ = ffe.Render(stderr, effectiveJSON, showWhy)
	} else {
		_, _ = fmt.Fprintf(stderr, "airlock: execution failed: %v\n", err)
	}
	return exitCode
}

// Command airlock is the entrypoint for the Airlock workstation sandbox.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/bridge"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/interactive"
	"github.com/bonjoski/airlock/pkg/mcp"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/pty"
	"github.com/bonjoski/airlock/pkg/redact"
	"github.com/bonjoski/airlock/pkg/sandbox"
	"github.com/bonjoski/airlock/pkg/shim"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	firstArg := os.Args[1]

	switch firstArg {
	case "help", "-h", "--help":
		printUsage()
		os.Exit(0)
	case "version", "-v", "--version":
		if version.Commit != "unknown" && version.Commit != "" {
			fmt.Printf("Airlock version %s (%s, built %s)\n", version.Version, version.Commit, version.BuildTime)
		} else {
			fmt.Printf("Airlock version %s\n", version.Version)
		}
		os.Exit(0)
	case "init":
		handleInit(os.Args[2:])
		os.Exit(0)
	case "config":
		handleConfig(os.Args[2:])
		os.Exit(0)
	case "shim":
		handleShim(os.Args[2:])
		os.Exit(0)
	case "doctor":
		handleDoctor(os.Args[2:])
		os.Exit(0)
	case "vet":
		os.Exit(runVet(os.Args[2:], os.Stdout, os.Stderr))
	case "audit":
		handleAudit(os.Args[2:])
		os.Exit(0)
	case "mcp":
		handleMCP(os.Args[2:])
		os.Exit(0)
	case "profile", "profiles":
		handleProfile(os.Args[2:])
		os.Exit(0)
	case "explain":
		os.Exit(runExplain(os.Args[2:], os.Stdout, os.Stderr))
	case "run", "exec":
		handleRun(os.Args[2:])
	default:
		// Direct shorthand: airlock npm install, airlock pip install, etc.
		if strings.HasPrefix(firstArg, "-") {
			// User passed top-level flags, e.g. airlock --airgap npm install
			handleRun(os.Args[1:])
		} else {
			// Direct command without flags: airlock npm install
			handleRun(os.Args[1:])
		}
	}
}

func printUsage() {
	fmt.Println(`Airlock — Minimalist Workstation Sandbox for Untrusted Package Installs & Agentic Loops

Usage:
  airlock run [flags] -- <command> [args...]
  airlock exec [flags] -- <command> [args...]
  airlock <command> [args...]
  airlock vet [--strict] [--dir <path>] [--workspace <path>] [--profile <name>] [--config <path>] [--sbpl <path>] [--json] [--why] [-- <command>]
  airlock init [--type <node|python|rust|go>]
  airlock config validate [--config <path>]
  airlock shim install [--target <dir>]
  airlock shim uninstall [--target <dir>]
  airlock doctor [--json] [--ai] [--workspace <path>] [--fix]
  airlock audit [list|tail|stats|export] [flags]
  airlock profile [list]
  airlock explain [sandbox|shims|seatbelt|landlock|ssh|worktree] [--why] [--json]
  airlock mcp
  airlock mcp wrap [--lockfile <path>] [--cache-dir <dir>] [--allow-network <host:port>] -- <command> [args...]
  airlock version

Flags:
  --why                 Progressive disclosure: expand confinement rationale and references on errors
  --json                Emit structured UB-CLI-v2 FixForwardError JSON on confinement/CLI errors
  --profile <name>      Execution profile (standard, agent, dev-agent, untrusted-agent, mcp-gateway, web-worker, strict, airgap, default)
  --allow-egress <doms> Comma-separated declared API hostnames for untrusted-agent egress (rejects wildcards/RFC1918/IMDS)
  --keyless-proxy <ip>  Strict loopback proxy ip:port (127.0.0.1:<port> or [::1]:<port>) for keyless credential swapping
  --microvm             Tier 2 Confinement via Aegisbox hypervisor MicroVM
  --lease-secret <keys> Comma-separated secrets to lease dynamically via Locksmith
  --session-ticket <tk> Session ticket for autonomous agent batch loops
  --debug               Verbose diagnostics (e.g. static ELF capability pre-pass)
  --config <path>       Path to custom airlock.yaml declarative policy file
  --airgap              Total offline isolation (denies all outbound network traffic)
  --net                 Permit direct external outbound networking (development mode)
  --allow-domain <dom>  Comma-separated list of additional permitted registry domains
  --keep-env <var>      Comma-separated list of environment variables to preserve
  --vet                 Enable Argus pre-execution static analysis inspection
  --vet-strict          Fail closed / block execution on High or Critical security findings
  --vetpkg <path>       Path to external vetpkg / argus binary analyzer
  --non-interactive     Headless non-interactive pipe execution (for autonomous agent loops)
  --workspace <path>    Override the detected workspace root directory
  --scratch-base <dir>  Base directory for ephemeral scratch space allocation
  --strict-home         Flip macOS Seatbelt $HOME from denylist to default-deny allowlist
  --honeytokens         Plant profile-safe opt-in canary decoys in virtual HOME with proxy/DNS tripwires`)
}

func handleInit(args []string) {
	fs := flag.NewFlagSet("airlock init", flag.ExitOnError)
	projectType := fs.String("type", "", "Project profile: node, python, rust, go, or general")
	force := fs.Bool("force", false, "Overwrite existing policy file if present")
	outPath := fs.String("output", "airlock.yaml", "Destination configuration file path")
	_ = fs.Parse(args)

	if _, err := os.Stat(*outPath); err == nil && !*force {
		fmt.Fprintf(os.Stderr, "airlock: %s already exists (use --force to overwrite)\n", *outPath)
		os.Exit(1)
	}

	typ := *projectType
	if typ == "" {
		typ = detectProjectType(".")
	}

	content := config.GenerateTemplate(typ)
	if err := os.WriteFile(*outPath, []byte(content), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "airlock: failed to write %s: %v\n", *outPath, err)
		os.Exit(1)
	}

	fmt.Printf("Airlock: initialized %s declarative policy (%s profile)\n", *outPath, typ)
}

func handleConfig(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: airlock config validate [--config <path>]")
		os.Exit(1)
	}
	if args[0] == "validate" {
		fs := flag.NewFlagSet("airlock config validate", flag.ExitOnError)
		configPath := fs.String("config", "", "Path to configuration file")
		_ = fs.Parse(args[1:])

		path := *configPath
		var cfg *config.Config
		var issues []config.ValidationIssue
		var err error
		if path != "" {
			cfg, issues, err = config.LoadFromFileWithIssues(path)
		} else {
			path, _, _ = config.DiscoverConfig(".")
			if path != "" {
				cfg, issues, err = config.LoadFromFileWithIssues(path)
			}
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock config: invalid configuration: %v\n", err)
			os.Exit(1)
		}

		if cfg == nil {
			fmt.Println("airlock config: no airlock.yaml or .airlockrc found (using baseline hardened defaults)")
			os.Exit(0)
		}

		if len(issues) > 0 {
			fmt.Printf("airlock config: %s validated with security guardrail alerts:\n", path)
			for _, issue := range issues {
				fmt.Printf("  [%s] %s: %s\n", issue.Severity, issue.Field, issue.Message)
			}
		} else {
			fmt.Printf("airlock config: %s is valid (mode: %s, allow_domains: %d, allow_read: %d, allow_write: %d)\n",
				path, cfg.Mode, len(cfg.Network.AllowDomains), len(cfg.Filesystem.AllowRead), len(cfg.Filesystem.AllowWrite))
		}
	} else {
		fmt.Printf("airlock config: unknown subcommand %q\n", args[0])
		os.Exit(1)
	}
}

func detectProjectType(dir string) string {
	return config.DetectProjectType(dir)
}

func handleRun(args []string) {
	fs := flag.NewFlagSet("airlock run", flag.ContinueOnError)

	var (
		configPath     string
		airgap         bool
		allowDirectNet bool
		allowDomains   string
		allowEgress    string
		keylessProxy   string
		keepEnv        string
		vetEnabled     bool
		vetStrict      bool
		vetTool        string
		nonInteractive    bool
		workspace         string
		scratchBase       string
		strictHome        bool
		enableHoneytokens bool
		profileName       string
		microvm        bool
		leaseSecrets   string
		sessionTicket  string
		debug          bool
		showWhy        bool
		asJSON         bool
	)

	fs.StringVar(&configPath, "config", "", "Path to declarative policy file")
	fs.StringVar(&profileName, "profile", "", "Execution profile: standard, agent, dev-agent, untrusted-agent, mcp-gateway, web-worker, strict, airgap, default")
	fs.BoolVar(&microvm, "microvm", false, "Tier 2 hypervisor MicroVM isolation via Aegisbox")
	fs.StringVar(&leaseSecrets, "lease-secret", "", "Comma-separated secrets to lease via Locksmith")
	fs.StringVar(&sessionTicket, "session-ticket", "", "Session ticket for batch agent sub-commands")
	fs.BoolVar(&debug, "debug", false, "Enable verbose diagnostics (e.g. ELF pre-pass)")
	fs.BoolVar(&showWhy, "why", false, "Progressive disclosure of sandbox confinement details on errors")
	fs.BoolVar(&asJSON, "json", false, "Emit structured UB-CLI-v2 FixForwardError JSON on errors")
	fs.BoolVar(&airgap, "airgap", false, "Offline isolation")
	fs.BoolVar(&allowDirectNet, "net", false, "Permit direct external network")
	fs.StringVar(&allowDomains, "allow-domain", "", "Additional registry domains")
	fs.StringVar(&allowEgress, "allow-egress", "", "Comma-separated declared API hostnames for untrusted-agent egress")
	fs.StringVar(&keylessProxy, "keyless-proxy", "", "Strict loopback proxy ip:port (127.0.0.1:<port> or [::1]:<port>)")
	fs.StringVar(&keepEnv, "keep-env", "", "Preserve environment variables")
	fs.BoolVar(&vetEnabled, "vet", false, "Enable Argus static analysis inspection")
	fs.BoolVar(&vetStrict, "vet-strict", false, "Fail closed on high/critical findings")
	fs.StringVar(&vetTool, "vetpkg", "", "Path to external vetpkg/argus analyzer (deprecated)")
	fs.StringVar(&vetTool, "argus", "", "Path to external argus analyzer")
	fs.BoolVar(&nonInteractive, "non-interactive", false, "Force headless non-interactive pipe")
	fs.StringVar(&workspace, "workspace", "", "Override workspace root")
	fs.StringVar(&scratchBase, "scratch-base", "", "Scratch directory base")
	fs.BoolVar(&strictHome, "strict-home", false, "Flip macOS Seatbelt $HOME from denylist to default-deny allowlist")
	fs.BoolVar(&enableHoneytokens, "honeytokens", false, "Plant profile-safe opt-in canary decoys in virtual HOME with proxy/DNS tripwires")

	// Split flags from command at "--" if present
	cmdIndex := -1
	for i, arg := range args {
		if arg == "--" {
			cmdIndex = i
			break
		}
	}

	var flagArgs []string
	var cmdArgs []string

	if cmdIndex != -1 {
		flagArgs = args[:cmdIndex]
		cmdArgs = args[cmdIndex+1:]
	} else {
		var nonFlagStart = -1
		for i, arg := range args {
			if !strings.HasPrefix(arg, "-") {
				nonFlagStart = i
				break
			}
		}
		if nonFlagStart != -1 {
			flagArgs = args[:nonFlagStart]
			cmdArgs = args[nonFlagStart:]
		} else {
			flagArgs = args
		}
	}

	_ = fs.Parse(flagArgs)

	if len(cmdArgs) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_MISSING_COMMAND",
			Summary:        "No command specified for sandboxed execution",
			RemediationCmd: "airlock run -- npm test",
			WhyOneLiner:    "Pass the command to confine after `--` or directly after `airlock`.",
			DeepWhy:        "Airlock wraps any package manager, test runner, or coding agent inside sub-15ms kernel confinement without requiring YAML configuration.",
			ExitCode:       1,
		}
		_ = ffe.Render(os.Stderr, asJSON, showWhy)
		os.Exit(1)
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

	if profileName != "" {
		prof, err := config.GetBuiltinProfile(profileName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock: %v\n", err)
			os.Exit(1)
		}
		loadedCfg = prof
		// If profile is agent and no secrets explicitly specified, auto-lease common agent credentials
		if strings.EqualFold(profileName, config.ProfileAgent) && leaseSecrets == "" {
			leaseSecrets = strings.Join(config.AgentDefaultSecrets, ",")
		}
	}

	if configPath != "" {
		cfg, err := config.LoadFromFile(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock: error loading config %q: %v\n", configPath, err)
			os.Exit(1)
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
				WhyOneLiner:    "Untrusted-agent egress allowlists only accept declared public FQDNs; wildcards, RFC1918, and IMDS addresses are blocked fail-closed.",
				DeepWhy:        "To prevent data exfiltration and SSRF to local services or cloud metadata (169.254.169.254), --allow-egress strictly rejects wildcards (*), shell metacharacters, private IPv4/IPv6 ranges, and local hostnames.",
				References:     []string{"RFC-2026-11-27-70", "CWE-918", "OWASP-LLM06"},
				ExitCode:       1,
			}
			_ = ffe.Render(os.Stderr, asJSON, showWhy)
			os.Exit(1)
		}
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
				ExitCode:       1,
			}
			_ = ffe.Render(os.Stderr, asJSON, showWhy)
			os.Exit(1)
		}
		validatedKeylessProxy = ap.String()
		allowedLoopbackPorts = append(allowedLoopbackPorts, int(ap.Port()))
	}

	isUntrustedAgent := strings.EqualFold(profileName, config.ProfileUntrustedAgent) || strings.EqualFold(profileName, "untrusted_agent")
	if isUntrustedAgent {
		if allowDirectNet {
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_UNTRUSTED_DIRECT_NET_FORBIDDEN",
				Summary:        "Direct unrestricted networking (--net) is forbidden under --profile untrusted-agent",
				RemediationCmd: "airlock run --profile untrusted-agent --allow-egress api.anthropic.com -- <cmd>",
				WhyOneLiner:    "Untrusted agent frameworks must declare explicit API egress hosts or a loopback keyless proxy.",
				DeepWhy:        "The untrusted-agent profile enforces WAN=DENY by default and prohibits raw unrestricted outbound sockets so third-party frameworks cannot exfiltrate workspace code or credentials.",
				References:     []string{"RFC-2026-11-27-70", "OWASP-LLM06"},
				ExitCode:       1,
			}
			_ = ffe.Render(os.Stderr, asJSON, showWhy)
			os.Exit(1)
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

	// 3. Open structured audit logger (~/.airlock/audit.log)
	auditLogger, auditErr := audit.NewDefaultLogger()
	if auditErr != nil {
		fmt.Fprintf(os.Stderr, "airlock: warning: failed to open audit log: %v\n", auditErr)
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

	redactingStdout := redact.NewWriter(os.Stdout)
	defer func() { _ = redactingStdout.Close() }()
	redactingStderr := redact.NewWriter(os.Stderr)
	defer func() { _ = redactingStderr.Close() }()

	var secretsToLease []string
	if leaseSecrets != "" {
		for _, s := range strings.Split(leaseSecrets, ",") {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				secretsToLease = append(secretsToLease, trimmed)
			}
		}
	}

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
			fmt.Fprintf(os.Stderr, "airlock: initialization error: %v\n", err)
			os.Exit(1)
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
		if asJSON || showWhy || strings.Contains(strings.ToLower(err.Error()), "permission denied") || strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			ffe := ux.FormatSandboxDenial(cmdArgs[0], resolvedWorkspace, err.Error())
			ffe.ExitCode = exitCode
			_ = ffe.Render(os.Stderr, asJSON, showWhy)
		} else {
			fmt.Fprintf(os.Stderr, "airlock: execution failed: %v\n", err)
		}
		os.Exit(exitCode)
	}

	os.Exit(exitCode)
}

func handleShim(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: airlock shim [install|uninstall|list] [--target <dir>]")
		return
	}

	action := args[0]
	targetDir := ""

	for i := 1; i < len(args); i++ {
		if args[i] == "--target" && i+1 < len(args) {
			targetDir = args[i+1]
			i++
		}
	}

	mgr := shim.NewManager()
	effectiveDir := targetDir
	if effectiveDir == "" {
		if def, err := mgr.DefaultShimDir(); err == nil {
			effectiveDir = def
		}
	}

	switch action {
	case "install":
		installed, err := mgr.Install(targetDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock: failed to install shims: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Airlock: successfully installed %d transparent shims in %s\n", len(installed), effectiveDir)
		for _, tool := range installed {
			fmt.Printf("  -> %s\n", tool)
		}
		fmt.Println("\nTo activate, ensure the shim directory is at the front of your $PATH:")
		fmt.Printf("  export PATH=\"%s:$PATH\"\n", effectiveDir)
	case "uninstall":
		err := mgr.Uninstall(targetDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock: failed to uninstall shims: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Airlock: successfully removed shims from %s\n", effectiveDir)
	case "list":
		shims, err := mgr.List(targetDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock: failed to list shims: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Airlock Shims (%s):\n", effectiveDir)
		for _, s := range shims {
			status := "[not installed]"
			if s.Installed {
				status = "[active]"
			}
			fmt.Printf("  • %-10s %s\n", s.Tool, status)
		}
	default:
		fmt.Fprintf(os.Stderr, "airlock: unknown shim action %q\n", action)
		os.Exit(1)
	}
}

func handleMCP(args []string) {
	if len(args) > 0 && args[0] == "wrap" {
		handleMCPWrap(args[1:])
		return
	}
	server := mcp.NewServer(os.Stdin, os.Stdout, mcp.WithVersion(version.Version))
	if err := server.Serve(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "airlock mcp: server error: %v\n", err)
		os.Exit(1)
	}
}

func handleProfile(args []string) {
	if len(args) > 0 && args[0] != "list" && !strings.HasPrefix(args[0], "-") {
		fmt.Fprintf(os.Stderr, "airlock: unknown profile action %q (supported: list)\n", args[0])
		os.Exit(1)
	}

	fmt.Println("Airlock Execution Profiles:")
	fmt.Println("  standard     Baseline hardened sandbox for modern language runtimes (Go, Rust, Node, Python)")
	fmt.Println("  agent        Autonomous coding assistants with anti-loopback and model API egress")
	fmt.Println("  dev-agent       Autonomous coding agents with host credential masking (SSH, AWS, GPG, GitHub CLI)")
	fmt.Println("  untrusted-agent Strict confinement for third-party agent frameworks (immutable PATH, SSH/rc lock, WAN=DENY)")
	fmt.Println("  mcp-gateway  Model Context Protocol gateways with anti-loopback and credential isolation")
	fmt.Println("  web-worker   Web application runtimes defended against webshell execution (AntiFox defense)")
	fmt.Println("  strict       Strict pre-execution vetting and minimal filesystem mutations")
	fmt.Println("  airgap       Total offline isolation (denies all outbound network traffic)")
	fmt.Println("  anti-loopback Hardened anti-loopback confinement blocking host localhost probing (CVE-2026-25253)")
	fmt.Println("  default      Default Airlock workstation sandbox")
}

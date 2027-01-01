package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/mcp"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
	"github.com/bonjoski/kit/logging"
)

const mcpUsageText = `Airlock MCP — Model Context Protocol Stdio Server & Offline Server Wrapper

Usage:
  airlock mcp [--log-format json|text] [--log-level debug|info|warn|error]
  airlock mcp wrap [--lockfile <path>] [--cache-dir <dir>] [--allow-network <host:port>] [--workspace <path>] -- <command> [args...]

Subcommands:
  (default)  Start the Airlock stdio MCP server exposing airlock_exec and airlock_vet
  wrap       Confine an external stdio MCP server inside an offline kernel sandbox`

func runMCPWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "wrap":
			return runMCPWrap(ctx, args[1:], stdin, stdout, stderr)
		case "help", "-h", "--help":
			_, _ = fmt.Fprintln(stdout, mcpUsageText)
			return ux.ExitSuccess
		}
	}

	fs := flag.NewFlagSet("airlock mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	logFormat := fs.String("log-format", "json", "Structured log format on stderr (json|text)")
	logLevel := fs.String("log-level", "info", "Structured log level on stderr (debug|info|warn|error)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(stdout, mcpUsageText)
			return ux.ExitSuccess
		}
		ffe := ux.FormatUnknownFlagError("airlock mcp", err.Error(), "airlock mcp --help")
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}
	if fs.NArg() > 0 {
		ffe := ux.FormatUnknownFlagError("airlock mcp", fmt.Sprintf("unknown argument %q", fs.Arg(0)), "airlock mcp --help")
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}

	logger, err := ConfigureMCPLogger(*logFormat, *logLevel, stderr)
	if err != nil {
		ffe := ux.FormatUnknownFlagError("airlock mcp", err.Error(), "airlock mcp --help")
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}
	slog.SetDefault(logger)

	server := mcp.NewServer(stdin, stdout, mcp.WithVersion(version.Version), mcp.WithLogger(logger))
	if err := server.Serve(ctx); err != nil {
		logger.Error("airlock mcp server error", "error", err)
		return ux.ExitError
	}
	return ux.ExitSuccess
}

// ConfigureMCPLogger validates --log-format and --log-level and returns a stderr-bound logger.
func ConfigureMCPLogger(format, level string, w io.Writer) (*slog.Logger, error) {
	if w == os.Stdout {
		return nil, fmt.Errorf("stdio MCP logger must not write to stdout")
	}
	fmtNorm := strings.ToLower(strings.TrimSpace(format))
	switch fmtNorm {
	case "json", "text":
	default:
		return nil, fmt.Errorf("invalid --log-format %q (must be json or text)", format)
	}

	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q (must be debug, info, warn, or error)", level)
	}

	if fmtNorm == "json" && (w == nil || w == os.Stderr) {
		return logging.NewStdioMCPLogger(lvl), nil
	}
	if w == nil {
		w = os.Stderr
	}
	return logging.NewLogger(logging.Config{
		Format: fmtNorm,
		Level:  lvl,
		Writer: w,
	}), nil
}

func runMCPWrap(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock mcp wrap", flag.ContinueOnError)

	var (
		lockfilePath string
		cacheDir     string
		allowNetwork string
		workspace    string
	)

	fs.StringVar(&lockfilePath, "lockfile", "", "Optional path to verified lockfile")
	fs.StringVar(&cacheDir, "cache-dir", "", "Path to immutable offline wheelhouse / package cache (default: ~/.airlock/mcp-cache)")
	fs.StringVar(&allowNetwork, "allow-network", "", "Optional allowlisted endpoint (host:port); default zero WAN egress")
	fs.StringVar(&workspace, "workspace", "", "Override workspace root directory")

	flagArgs, cmdArgs := splitFlagAndCmdArgs(args, fs)
	usage := "Usage: airlock mcp wrap [flags] -- <command> [args...]\n\nWrap an external stdio MCP server inside an offline kernel sandbox."
	if handled, code := parseFlagSet(fs, flagArgs, stdout, stderr, usage, "airlock mcp wrap --help"); handled {
		return code
	}

	if len(cmdArgs) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_MISSING_COMMAND",
			Summary:        "No MCP server command specified for `airlock mcp wrap`",
			RemediationCmd: "airlock mcp wrap -- uvx mcp-server-sqlite",
			WhyOneLiner:    "Pass the MCP server command to confine after `--`.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
		return ux.ExitUsage
	}

	launcher := mcp.NewLauncher(mcp.LauncherConfig{
		Lockfile:     lockfilePath,
		CacheDir:     cacheDir,
		AllowNetwork: allowNetwork,
		Workspace:    workspace,
		Stdin:        stdin,
		Stdout:       stdout,
		Stderr:       stderr,
	})

	exitCode, err := launcher.Launch(ctx, cmdArgs)
	if err != nil {
		if exitCode == ux.ExitPolicyBlocked {
			field := "$"
			var pe *epvp.PolicyError
			if errors.As(err, &pe) && pe.Field != "" {
				field = pe.Field
			}
			ffe := &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_POLICY_BLOCK",
				EnvVar:         epvp.PolicyEnvVar,
				Field:          field,
				Summary:        ux.SanitizeSingleLine(err.Error()),
				RemediationCmd: "airlock policy validate --stdin",
				WhyOneLiner:    "BONJOSKI_POLICY_AIRLOCK enforces fail-closed sandbox boundaries for `airlock mcp wrap`.",
				ExitCode:       ux.ExitPolicyBlocked,
			}
			_ = ffe.Render(stderr, argsWantJSON(args), argsWantWhy(args))
			return ux.ExitPolicyBlocked
		}
		_, _ = fmt.Fprintf(stderr, "airlock mcp wrap: %v\n", err)
		return exitCode
	}

	return exitCode
}

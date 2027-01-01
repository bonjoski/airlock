// Command airlock-mcp provides a standalone Model Context Protocol (MCP) stdio server
// for AI coding assistants (Gemini CLI, Claude Desktop, Cursor, etc.).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/bonjoski/airlock/internal/cli"
	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/mcp"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runCLIWithArgs(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	return runCLIWithArgs(ctx, nil, stdin, stdout, stderr)
}

func runCLIWithArgs(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("airlock-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logFormat := fs.String("log-format", "json", "Structured log format on stderr (json|text)")
	logLevel := fs.String("log-level", "info", "Structured log level on stderr (debug|info|warn|error)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ux.ExitSuccess
		}
		return ux.ExitUsage
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "airlock-mcp: unexpected positional argument %q\n", fs.Arg(0))
		return ux.ExitUsage
	}

	logger, err := cli.ConfigureMCPLogger(*logFormat, *logLevel, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock-mcp: %v\n", err)
		return ux.ExitUsage
	}
	slog.SetDefault(logger)

	if _, _, err := epvp.LoadFromEnv(); err != nil {
		logger.Error("policy load failed", "error", ux.SanitizeSingleLine(err.Error()))
		return ux.ExitPolicyBlocked
	}
	server := mcp.NewServer(stdin, stdout, mcp.WithVersion(version.Version), mcp.WithLogger(logger))
	if err := server.Serve(ctx); err != nil {
		logger.Error("server error", "error", err)
		return 1
	}
	return 0
}

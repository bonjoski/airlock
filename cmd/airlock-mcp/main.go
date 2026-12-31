// Command airlock-mcp provides a standalone Model Context Protocol (MCP) stdio server
// for AI coding assistants (Gemini CLI, Claude Desktop, Cursor, etc.).
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/mcp"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runCLI(ctx, os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	if _, _, err := epvp.LoadFromEnv(); err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock-mcp: %s\n", ux.SanitizeSingleLine(err.Error()))
		return ux.ExitPolicyBlocked
	}
	server := mcp.NewServer(stdin, stdout, mcp.WithVersion(version.Version))
	if err := server.Serve(ctx); err != nil {
		_, _ = fmt.Fprintf(stderr, "airlock-mcp: server error: %v\n", err)
		return 1
	}
	return 0
}

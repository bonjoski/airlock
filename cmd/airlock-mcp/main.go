// Command airlock-mcp provides a standalone Model Context Protocol (MCP) stdio server
// for AI coding assistants (Gemini CLI, Claude Desktop, Cursor, etc.).
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/mcp"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
)

func main() {
	if _, _, err := epvp.LoadFromEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "airlock-mcp: %s\n", ux.SanitizeSingleLine(err.Error()))
		os.Exit(ux.ExitPolicyBlocked)
	}
	server := mcp.NewServer(os.Stdin, os.Stdout, mcp.WithVersion(version.Version))
	if err := server.Serve(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "airlock-mcp: server error: %v\n", err)
		os.Exit(1)
	}
}

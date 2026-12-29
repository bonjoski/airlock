package mcp

import (
	"context"
	"testing"
)

func TestResolveWorktreeHeadSHA_RespectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := resolveWorktreeHeadSHA(ctx, t.TempDir())
	if got != "0000000" {
		t.Fatalf("expected fallback SHA 0000000 on canceled context, got %q", got)
	}
}

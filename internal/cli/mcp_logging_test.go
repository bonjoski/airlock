package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/ux"
)

func TestRunMCPWithContext_UnknownFlagFixForwardAndStrictLevel(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runMCPWithContext(context.Background(), []string{"--bogus-flag"}, strings.NewReader(""), &stdout, &stderr)
	if code != ux.ExitUsage {
		t.Fatalf("unknown flag exit=%d, want %d", code, ux.ExitUsage)
	}
	if !strings.Contains(stderr.String(), "airlock mcp --help") {
		t.Fatalf("expected FixForwardError hint 'airlock mcp --help' in stderr, got %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runMCPWithContext(context.Background(), []string{"--log-level=info+2"}, strings.NewReader(""), &stdout, &stderr)
	if code != ux.ExitUsage {
		t.Fatalf("--log-level=info+2 exit=%d, want %d (stderr=%q)", code, ux.ExitUsage, stderr.String())
	}
}

func TestConfigureMCPLoggerRejectsStdout(t *testing.T) {
	if _, err := ConfigureMCPLogger("json", "info", os.Stdout); err == nil {
		t.Fatal("ConfigureMCPLogger accepted os.Stdout, want error")
	}
}

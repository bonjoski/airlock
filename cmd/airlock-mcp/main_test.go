package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/ux"
)

func TestRunCLIWithArgs_LogFlagsValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLIWithArgs(context.Background(), []string{"--log-format=xml"}, strings.NewReader(""), &out, &errBuf)
	if code != ux.ExitUsage {
		t.Fatalf("invalid --log-format exit=%d, want %d (stderr=%q)", code, ux.ExitUsage, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLIWithArgs(context.Background(), []string{"--log-level=trace"}, strings.NewReader(""), &out, &errBuf)
	if code != ux.ExitUsage {
		t.Fatalf("invalid --log-level exit=%d, want %d (stderr=%q)", code, ux.ExitUsage, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLIWithArgs(context.Background(), []string{"--log-level=info+2"}, strings.NewReader(""), &out, &errBuf)
	if code != ux.ExitUsage {
		t.Fatalf("offset --log-level=info+2 exit=%d, want %d (stderr=%q)", code, ux.ExitUsage, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCLIWithArgs(context.Background(), []string{"--log-format=json", "--log-level=debug"}, strings.NewReader(""), &out, &errBuf)
	if code != ux.ExitSuccess {
		t.Fatalf("valid log flags with EOF stdin exit=%d, want %d (stderr=%q)", code, ux.ExitSuccess, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected zero stdout bytes on EOF, got %q", out.String())
	}
}

func TestAirlockMCPRejectsPositionalArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLIWithArgs(context.Background(), []string{"extra-arg"}, strings.NewReader(""), &out, &errBuf)
	if code != ux.ExitUsage {
		t.Fatalf("positional arg exit=%d, want %d (stderr=%q)", code, ux.ExitUsage, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "unexpected positional argument") {
		t.Fatalf("expected positional argument error in stderr, got %q", errBuf.String())
	}
}

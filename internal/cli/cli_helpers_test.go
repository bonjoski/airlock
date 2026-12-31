package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/ux"
)

func TestSplitFlagAndCmdArgs_PreservesWrappedDoubleDash(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantFlag []string
		wantCmd  []string
	}{
		{
			name:     "bare command with wrapped double dash",
			args:     []string{"go", "list", "--", "unsafe"},
			wantFlag: []string{},
			wantCmd:  []string{"go", "list", "--", "unsafe"},
		},
		{
			name:     "go packages shape with flags and double dash",
			args:     []string{"go", "list", "-json", "-compiled", "-deps", "-find=false", "--", "unsafe"},
			wantFlag: []string{},
			wantCmd:  []string{"go", "list", "-json", "-compiled", "-deps", "-find=false", "--", "unsafe"},
		},
		{
			name:     "leading bool flag then command with double dash",
			args:     []string{"--airgap", "go", "list", "--", "unsafe"},
			wantFlag: []string{"--airgap"},
			wantCmd:  []string{"go", "list", "--", "unsafe"},
		},
		{
			name:     "leading value flag then command with double dash",
			args:     []string{"--profile", "standard", "go", "list", "--", "unsafe"},
			wantFlag: []string{"--profile", "standard"},
			wantCmd:  []string{"go", "list", "--", "unsafe"},
		},
		{
			name:     "leading bool flag with explicit separator and wrapped separator",
			args:     []string{"--airgap", "--", "go", "list", "--", "unsafe"},
			wantFlag: []string{"--airgap"},
			wantCmd:  []string{"go", "list", "--", "unsafe"},
		},
		{
			name:     "explicit leading separator and wrapped separator",
			args:     []string{"--", "go", "list", "--", "unsafe"},
			wantFlag: []string{},
			wantCmd:  []string{"go", "list", "--", "unsafe"},
		},
		{
			name:     "value flag does not swallow double dash",
			args:     []string{"--profile", "--", "go", "list"},
			wantFlag: []string{"--profile"},
			wantCmd:  []string{"go", "list"},
		},
		{
			name:     "unknown flag before separator stays in flag args",
			args:     []string{"--unknown-flag", "--", "go"},
			wantFlag: []string{"--unknown-flag"},
			wantCmd:  []string{"go"},
		},
		{
			name:     "dry-run json separator",
			args:     []string{"--dry-run", "--json", "--", "true"},
			wantFlag: []string{"--dry-run", "--json"},
			wantCmd:  []string{"true"},
		},
		{
			name:     "bare double dash only",
			args:     []string{"--"},
			wantFlag: []string{},
			wantCmd:  []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs, _ := newRunFlagSet()
			gotFlag, gotCmd := splitFlagAndCmdArgs(tc.args, fs)
			if !reflect.DeepEqual(gotFlag, tc.wantFlag) {
				t.Errorf("flagArgs = %v, want %v", gotFlag, tc.wantFlag)
			}
			if !reflect.DeepEqual(gotCmd, tc.wantCmd) {
				t.Errorf("cmdArgs = %v, want %v", gotCmd, tc.wantCmd)
			}
		})
	}
}

func TestRunExec_PreservesWrappedDoubleDash(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cases := []struct {
		name    string
		args    []string
		wantCmd []string
	}{
		{
			name:    "shorthand dry-run preserves wrapped double dash",
			args:    []string{"--dry-run", "--json", "go", "list", "--", "unsafe"},
			wantCmd: []string{"go", "list", "--", "unsafe"},
		},
		{
			name:    "dispatch run subcommand with explicit and wrapped double dash",
			args:    []string{"run", "--dry-run", "--json", "--", "go", "list", "-json", "--", "unsafe"},
			wantCmd: []string{"go", "list", "-json", "--", "unsafe"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if rc := dispatch(tc.args, &out, &errBuf); rc != ux.ExitSuccess {
				t.Fatalf("dispatch(%v) rc=%d stderr=%s", tc.args, rc, errBuf.String())
			}
			var report DryRunReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatalf("unmarshal dry-run report failed: %v\noutput:\n%s", err, out.String())
			}
			if !reflect.DeepEqual(report.Command, tc.wantCmd) {
				t.Errorf("report.Command = %v, want %v", report.Command, tc.wantCmd)
			}
		})
	}

	// Value flag followed immediately by "--" must fail closed with ExitUsage.
	var out, errBuf bytes.Buffer
	if rc := runExec([]string{"--profile", "--", "go", "list"}, &out, &errBuf); rc != ux.ExitUsage {
		t.Errorf("runExec(--profile -- go list) rc=%d, want %d (stderr=%s)", rc, ux.ExitUsage, errBuf.String())
	}
}

func TestRunPropagatesContextAndStdin(t *testing.T) {
	// 1. Stdin propagation: `airlock policy validate --stdin` reads from the passed stdin reader.
	var out, errBuf bytes.Buffer
	rc := Run(context.Background(), []string{"policy", "validate", "--stdin"}, strings.NewReader(`{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","max_startup_ms":15}}`), &out, &errBuf)
	if rc != ux.ExitSuccess {
		t.Fatalf("Run(policy validate --stdin) rc=%d, want %d (stderr=%s)", rc, ux.ExitSuccess, errBuf.String())
	}

	// 2. Context cancellation propagation: cancelled ctx causes `airlock mcp` serve loop to exit cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out.Reset()
	errBuf.Reset()
	rc = Run(ctx, []string{"mcp"}, strings.NewReader(""), &out, &errBuf)
	if rc != ux.ExitSuccess && rc != ux.ExitError {
		t.Fatalf("Run(mcp with canceled ctx) unexpected rc=%d (stderr=%s)", rc, errBuf.String())
	}
}

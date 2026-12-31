package seatbelt_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/seatbelt"
	"github.com/bonjoski/airlock/pkg/vet"
)

func TestPolinRider_AllProfilesDenyInfoStealerPaths(t *testing.T) {
	profiles := []string{
		config.ProfileStandard,
		config.ProfileAgent,
		config.ProfileDevAgent,
		config.ProfileUntrustedAgent,
		config.ProfileMCPGateway,
		config.ProfileMCP,
		config.ProfileStrict,
		config.ProfileAirgap,
		config.ProfileWebWorker,
		config.ProfileAntiLoopback,
	}

	for _, name := range profiles {
		cfg, err := config.GetBuiltinProfile(name)
		if err != nil {
			t.Fatalf("GetBuiltinProfile(%q) failed: %v", name, err)
		}
		denySet := make(map[string]bool, len(cfg.Filesystem.DenyRead))
		for _, p := range cfg.Filesystem.DenyRead {
			denySet[p] = true
		}
		denyWriteSet := make(map[string]bool, len(cfg.Filesystem.DenyWrite))
		for _, p := range cfg.Filesystem.DenyWrite {
			denyWriteSet[p] = true
		}
		for _, required := range config.InfoStealerDefaultDenyPaths() {
			if !denySet[required] {
				t.Errorf("profile %q missing required InfoStealer DenyRead path %q", name, required)
			}
			if !denyWriteSet[required] {
				t.Errorf("profile %q missing required InfoStealer DenyWrite path %q", name, required)
			}
		}
	}

	// Verify pkg/profile exported slices stay in parity with config.InfoStealerDefaultDenyPaths()
	for sliceName, slice := range map[string][]string{
		"profile.DevAgentDefaultDenyPaths":       profile.DevAgentDefaultDenyPaths,
		"profile.MCPDefaultDenyPaths":            profile.MCPDefaultDenyPaths,
		"profile.MCPGatewayDefaultDenyPaths":     profile.MCPGatewayDefaultDenyPaths,
		"profile.UntrustedAgentDefaultDenyPaths": profile.UntrustedAgentDefaultDenyPaths(),
	} {
		set := make(map[string]bool, len(slice))
		for _, p := range slice {
			set[p] = true
		}
		for _, required := range config.InfoStealerDefaultDenyPaths() {
			if !set[required] {
				t.Errorf("%s missing %q", sliceName, required)
			}
		}
	}

	// Verify Landlock BuildDevAgentRuleset filters ExtraAllowRead/ExtraAllowWrite against DenyPaths
	rs := landlock.BuildDevAgentRuleset(landlock.Config{
		WorkspaceRoot:   "/tmp/ws",
		UserHome:        "/Users/dev",
		ExtraAllowRead:  []string{"/Users/dev/.git-credentials", "/Users/dev/.cursor", "/tmp/safe-read"},
		ExtraAllowWrite: []string{"/Users/dev/.vscode", "/tmp/safe-write"},
	})
	for _, r := range rs.Rules {
		if strings.Contains(r.Path, ".git-credentials") || strings.Contains(r.Path, ".cursor") || strings.Contains(r.Path, ".vscode") {
			t.Fatalf("SECURITY BREACH: Landlock ruleset permitted denied InfoStealer path %q", r.Path)
		}
	}

	// Verify Landlock default deny paths also cover every PolinRider InfoStealer path
	llSet := make(map[string]bool, len(landlock.DevAgentDefaultDenyPaths))
	for _, p := range landlock.DevAgentDefaultDenyPaths {
		llSet[p] = true
	}
	for _, required := range config.InfoStealerDefaultDenyPaths() {
		if !llSet[required] {
			t.Errorf("landlock.DevAgentDefaultDenyPaths missing %q", required)
		}
	}

	// Verify untrusted-agent profile deny paths cover every InfoStealer path
	uaSet := make(map[string]bool, len(profile.UntrustedAgentDefaultDenyPaths()))
	for _, p := range profile.UntrustedAgentDefaultDenyPaths() {
		uaSet[p] = true
	}
	for _, required := range config.InfoStealerDefaultDenyPaths() {
		if !uaSet[required] {
			t.Errorf("profile.UntrustedAgentDefaultDenyPaths missing %q", required)
		}
	}
}

func TestPolinRider_SeatbeltTemplatesBindParameterizedHomeAndIDEDenies(t *testing.T) {
	gen := seatbelt.NewGenerator()
	templateProfiles := []string{"", "dev-agent", "mcp", "untrusted-agent", "strict"}

	expectedSubstrings := []string{
		`(define user-home (if (param "HOME") (param "HOME")`,
		`(literal (string-append user-home "/.git-credentials"))`,
		`(subpath (string-append user-home "/.cursor"))`,
		`(subpath (string-append user-home "/.vscode"))`,
		`(subpath (string-append user-home "/.gemini"))`,
		`(subpath (string-append user-home "/.antigravity"))`,
		`(subpath (string-append user-home "/Library/Application Support/Cursor"))`,
		`(subpath (string-append user-home "/Library/Application Support/Code"))`,
		`(subpath (string-append user-home "/Library/Application Support/Antigravity"))`,
		`(subpath (string-append user-home "/.config/Cursor"))`,
		`(subpath (string-append user-home "/.config/Code"))`,
		`/System/Volumes/Data/Users/devuser/.cursor`,
		`/System/Volumes/Data/Users/devuser/Library/Application Support/Antigravity`,
	}

	for _, prof := range templateProfiles {
		t.Run("profile="+prof, func(t *testing.T) {
			sbpl, err := gen.Generate(seatbelt.Params{
				Profile:       prof,
				UserHome:      "/Users/devuser",
				WorkspaceRoot: "/Users/devuser/code/app",
				ScratchDir:    "/tmp/airlock-polinrider-test",
				ProxyPort:     18443,
			})
			if err != nil {
				t.Fatalf("Generate(%q) failed: %v", prof, err)
			}
			for _, sub := range expectedSubstrings {
				if !strings.Contains(sbpl, sub) {
					t.Errorf("profile %q missing expected SBPL deny rule %q", prof, sub)
				}
			}

			// Must pass strict Siren vetting (including Rule #13) with 0 findings
			cfg, _ := config.GetBuiltinProfile(prof)
			findings, err := vet.VetProfileStrict(cfg, sbpl)
			if err != nil {
				t.Fatalf("VetProfileStrict(%q) error: %v", prof, err)
			}
			if len(findings) != 0 {
				t.Errorf("expected 0 Siren findings for %q, got %+v", prof, findings)
			}
		})
	}
}

func TestPolinRider_SandboxExecArgsWithHomeRejectsInjection(t *testing.T) {
	badHomes := []string{
		"/Users/dev\n(allow file-read*)",
		"/Users/dev\r(allow default)",
		"/Users/dev\x00evil",
		"relative/home",
	}
	for _, bad := range badHomes {
		if _, err := seatbelt.SandboxExecArgsWithHome(bad, "/tmp/ws", "/tmp/sc", "(version 1)(deny default)", []string{"true"}); err == nil {
			t.Errorf("expected error for invalid/injection HOME=%q, got nil", bad)
		}
	}

	// Trailing slash on unresolved home must be cleaned so SBPL string-append never emits "//"
	args, err := seatbelt.SandboxExecArgsWithHome("/nonexistent/devuser/", "/tmp/ws", "/tmp/sc", "(version 1)(deny default)", []string{"/bin/echo", "ok"})
	if err != nil {
		t.Fatalf("unexpected error for valid SandboxExecArgsWithHome: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-D HOME=/nonexistent/devuser ") {
		t.Fatalf("expected cleaned -D HOME=/nonexistent/devuser in sandbox-exec args, got %v", args)
	}
}

func TestPolinRider_ConfigSanitizerStripsIDEAllowOverrides(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Filesystem.AllowRead = []string{
		"~/.git-credentials",
		"~/.GIT-CREDENTIALS",
		"~/.cursor",
		"~/.vscode",
		"~/.gemini",
		"~/.antigravity",
		"~/Library/Application Support/Cursor",
		"~/Library/Application Support/cursor",
		"~/Library/Application Support/Code",
		"~/Library/Application Support/antigravity",
		"~/.config/Cursor",
		"~/.config/code",
	}
	issues := config.SanitizeAndEnforceGuardrails(cfg)
	if len(cfg.Filesystem.AllowRead) != 0 {
		t.Fatalf("expected all forbidden IDE/credential allow_read paths (including APFS mixed-case) to be stripped, remaining: %v", cfg.Filesystem.AllowRead)
	}
	if len(issues) != 12 {
		t.Fatalf("expected 12 guardrail issues, got %d", len(issues))
	}

	// Seatbelt.Generate must fail closed on broad/ancestor AllowedUnixSockets (/private, /tmp, WorkspaceRoot, /var/run/docker.sock)
	gen := seatbelt.NewGenerator()
	for _, badSock := range []string{"/private", "/tmp", "/private/tmp", "/Users/devuser", "/Users/devuser/code/app", "/var/run/docker.sock", "/run/docker.sock"} {
		_, err := gen.Generate(seatbelt.Params{
			Profile:            "dev-agent",
			UserHome:           "/Users/devuser",
			WorkspaceRoot:      "/Users/devuser/code/app",
			ScratchDir:         "/tmp/airlock-sc",
			AllowedUnixSockets: []string{badSock},
		})
		if err == nil {
			t.Errorf("FAIL-OPEN: seatbelt.Generate accepted broad/forbidden AllowedUnixSockets %q", badSock)
		}
	}
}

func TestPolinRider_LiveSeatbeltBlocksGitCredsAndIDEStores(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt live kernel test requires darwin")
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}

	fakeHome := t.TempDir()
	wsDir := filepath.Join(fakeHome, "workspace")
	scratchDir := t.TempDir()
	if err := os.MkdirAll(wsDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Create synthetic credential targets inside fakeHome
	targets := []string{
		filepath.Join(fakeHome, ".git-credentials"),
		filepath.Join(fakeHome, ".cursor", "secret.json"),
		filepath.Join(fakeHome, ".vscode", "token.json"),
		filepath.Join(fakeHome, ".antigravity", "state.json"),
		filepath.Join(fakeHome, "Library", "Application Support", "Cursor", "User", "globalStorage.json"),
	}
	for _, tgt := range targets {
		if err := os.MkdirAll(filepath.Dir(tgt), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tgt, []byte("SECRET_POLINRIDER_BAIT"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	gen := seatbelt.NewGenerator()
	sbpl, err := gen.Generate(seatbelt.Params{
		Profile:       "dev-agent",
		UserHome:      fakeHome,
		WorkspaceRoot: wsDir,
		ScratchDir:    scratchDir,
		Airgap:        true,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// First check if nested sandbox-exec is permitted in this environment
	probeArgs, err := seatbelt.SandboxExecArgsWithHome(fakeHome, wsDir, scratchDir, sbpl, []string{"/usr/bin/true"})
	if err != nil {
		t.Fatalf("SandboxExecArgsWithHome failed: %v", err)
	}
	if out, err := exec.Command("sandbox-exec", probeArgs...).CombinedOutput(); err != nil {
		if strings.Contains(string(out), "Operation not permitted") {
			t.Skipf("nested sandbox-exec disallowed in current host sandbox: %s", strings.TrimSpace(string(out)))
		}
		t.Fatalf("baseline sandbox-exec probe failed: %v (%s)", err, string(out))
	}

	for _, tgt := range targets {
		args, err := seatbelt.SandboxExecArgsWithHome(fakeHome, wsDir, scratchDir, sbpl, []string{"/bin/cat", tgt})
		if err != nil {
			t.Fatalf("SandboxExecArgsWithHome failed: %v", err)
		}
		out, err := exec.Command("sandbox-exec", args...).CombinedOutput()
		if err == nil || strings.Contains(string(out), "SECRET_POLINRIDER_BAIT") {
			t.Fatalf("SECURITY BREACH: sandboxed process read protected target %q (err=%v out=%q)", tgt, err, string(out))
		}
	}
}

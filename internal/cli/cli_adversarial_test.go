package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/doctor"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
)

// TestAdversarial_AirlockActiveEnvNeverBypassesRunConfinement verifies RFC Section 6:
// AIRLOCK_ACTIVE=1 ONLY affects `airlock doctor` reporting classification (`CONFINED`) and
// MUST NEVER weaken or bypass `airlock run`/`exec` kernel Seatbelt/Landlock isolation.
func TestAdversarial_AirlockActiveEnvNeverBypassesRunConfinement(t *testing.T) {
	ws := t.TempDir()
	outsideDir := t.TempDir()
	outsideTarget := filepath.Join(outsideDir, "escape_attempt.txt")

	// 1. Verify AIRLOCK_ACTIVE=1 makes doctor classify nested sandbox as CONFINED and exit 0 (healthy)
	t.Setenv("AIRLOCK_ACTIVE", "1")
	var docOut, docErr bytes.Buffer
	docCode := dispatch([]string{"doctor", "--workspace", ws, "--json"}, &docOut, &docErr)
	if docCode != ux.ExitSuccess {
		t.Fatalf("expected doctor under AIRLOCK_ACTIVE=1 to exit 0, got %d (stderr=%q)", docCode, docErr.String())
	}
	var docReport doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docReport); err != nil {
		t.Fatalf("doctor JSON unmarshal failed: %v (raw=%q)", err, docOut.String())
	}
	if !docReport.NestedSandbox || !docReport.Healthy {
		t.Fatalf("expected nested_sandbox=true and healthy=true, got nested=%v healthy=%v failures=%d",
			docReport.NestedSandbox, docReport.Healthy, docReport.Failures)
	}

	// 2. Verify AIRLOCK_ACTIVE=1 NEVER bypasses kernel isolation in `airlock run --profile airgap`
	if runtime.GOOS == "windows" {
		t.Skip("kernel filesystem confinement assertion requires macOS Seatbelt or Linux bwrap")
	}

	// Ensure __AIRLOCK_ACTIVE is unset so we specifically test the AIRLOCK_ACTIVE=1 doctor signal
	t.Setenv("__AIRLOCK_ACTIVE", "")

	var runOut, runErr bytes.Buffer
	escapeCmd := "touch " + outsideTarget
	code := dispatch([]string{"run", "--profile", "airgap", "--non-interactive", "--workspace", ws, "--", "/bin/sh", "-c", escapeCmd}, &runOut, &runErr)
	if code == 0 {
		t.Fatalf("SECURITY VIOLATION: AIRLOCK_ACTIVE=1 bypassed airlock run --profile airgap confinement and allowed write to %s", outsideTarget)
	}
	if _, statErr := os.Stat(outsideTarget); statErr == nil {
		t.Fatalf("SECURITY VIOLATION: confined child created file outside workspace at %s", outsideTarget)
	}
}

// TestAdversarial_GC_PreservesActiveLockedAndRefusesHomeSymlink verifies RFC Section 6:
// `airlock gc` validates os.Lstat (non-symlink), UID ownership, airlock-* prefix, non-blocking
// flock, and 5s grace period; active locked scratch dirs and symlinks to $HOME stay untouched.
func TestAdversarial_GC_PreservesActiveLockedAndRefusesHomeSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink and flock liveness test")
	}

	baseDir := t.TempDir()
	fakeHome := t.TempDir()
	homeSecret := filepath.Join(fakeHome, "precious_secret.txt")
	if err := os.WriteFile(homeSecret, []byte("DO_NOT_DELETE"), 0600); err != nil {
		t.Fatalf("write home secret: %v", err)
	}

	// 1. Active locked scratch dir aged 48h -> MUST be preserved
	activeScratch, err := scratch.New(baseDir)
	if err != nil {
		t.Fatalf("scratch.New(active) failed: %v", err)
	}
	defer func() { _ = activeScratch.Cleanup() }()
	oldTime := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(activeScratch.Root(), oldTime, oldTime)

	// 2. Symlink airlock-home-escape -> fakeHome -> MUST be refused fail-closed
	evilLink := filepath.Join(baseDir, "airlock-home-escape")
	if sErr := os.Symlink(fakeHome, evilLink); sErr != nil {
		t.Fatalf("symlink creation failed: %v", sErr)
	}

	// 3. Fresh unlocked scratch dir within 5s grace window -> MUST be preserved
	freshDir := filepath.Join(baseDir, "airlock-fresh-grace")
	if mErr := os.Mkdir(freshDir, 0700); mErr != nil {
		t.Fatalf("mkdir freshDir: %v", mErr)
	}
	if wErr := os.WriteFile(filepath.Join(freshDir, scratch.LockFileName), []byte{}, 0600); wErr != nil {
		t.Fatalf("write fresh lock: %v", wErr)
	}

	// 4. Abandoned unlocked scratch dir aged > 5s -> MUST be reclaimed
	abandoned, err := scratch.New(baseDir)
	if err != nil {
		t.Fatalf("scratch.New(abandoned) failed: %v", err)
	}
	abandonedPath := abandoned.Root()
	if err := abandoned.ReleaseLockForTest(); err != nil {
		t.Fatalf("ReleaseLockForTest: %v", err)
	}
	_ = os.WriteFile(filepath.Join(abandonedPath, "tmp", "junk.bin"), make([]byte, 2048), 0600)
	_ = os.Chtimes(abandonedPath, oldTime, oldTime)

	// Run airlock gc --base <baseDir> --json
	var stdout, stderr bytes.Buffer
	code := dispatch([]string{"gc", "--base", baseDir, "--json"}, &stdout, &stderr)
	if code != ux.ExitSuccess {
		t.Fatalf("airlock gc exited %d (stderr=%q)", code, stderr.String())
	}

	var rep scratch.ScavengeReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("invalid gc JSON: %v (raw=%q)", err, stdout.String())
	}
	if rep.Removed != 1 {
		t.Errorf("expected exactly 1 abandoned dir removed, got %+v", rep)
	}
	if rep.ActiveSkipped < 1 {
		t.Errorf("expected active locked scratch dir to be skipped, got %+v", rep)
	}
	if rep.UnsafeSkipped < 1 {
		t.Errorf("expected symlinked scratch dir to be rejected as unsafe, got %+v", rep)
	}
	if rep.GraceSkipped < 1 {
		t.Errorf("expected fresh dir within 5s grace to be skipped, got %+v", rep)
	}

	// Verify filesystem state directly
	if _, err := os.Stat(activeScratch.Root()); err != nil {
		t.Fatalf("SECURITY VIOLATION: active locked scratch dir was deleted: %v", err)
	}
	if _, err := os.Stat(homeSecret); err != nil {
		t.Fatalf("SECURITY VIOLATION: symlink target file in fake HOME was deleted: %v", err)
	}
	if _, err := os.Lstat(evilLink); err != nil {
		t.Fatalf("expected symlink entry itself to remain untouched when refused: %v", err)
	}
	if _, err := os.Stat(freshDir); err != nil {
		t.Fatalf("expected fresh scratch dir inside 5s grace window to remain: %v", err)
	}
	if _, err := os.Stat(abandonedPath); !os.IsNotExist(err) {
		t.Fatalf("expected abandoned unlocked scratch dir %s to be deleted", abandonedPath)
	}
}

// TestAdversarial_DryRun_SecretCanaryNonDisclosureAndZeroLeaseRedemption verifies RFC Section 6:
// `airlock run --dry-run [--json]` prints scrubbed env KEYS ONLY (never secret values) and NEVER
// redeems Locksmith leases or executes target commands.
func TestAdversarial_DryRun_SecretCanaryNonDisclosureAndZeroLeaseRedemption(t *testing.T) {
	ws := t.TempDir()
	markerFile := filepath.Join(ws, "must_not_be_created")

	const (
		awsCanary    = "CANARY_AWS_SECRET_9f8e7d6c5b4a3210"
		openaiCanary = "sk-proj-CANARY_OPENAI_NEVER_DISCLOSE_777"
		keepCanary   = "CANARY_KEPT_VALUE_MUST_NOT_APPEAR_888"
	)
	t.Setenv("AWS_SECRET_ACCESS_KEY", awsCanary)
	t.Setenv("OPENAI_API_KEY", openaiCanary)
	t.Setenv("MY_CUSTOM_KEEP_VAR", keepCanary)

	// Stand up a mock Unix domain socket as LOCKSMITH_SOCKET and fail if ANY connection arrives
	var leaseConnections atomic.Int32
	if runtime.GOOS != "windows" {
		sockDir, err := os.MkdirTemp("/tmp", "al-sock-*")
		if err != nil {
			t.Fatalf("mkdirtemp for socket: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath := filepath.Join(sockDir, "l.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen mock locksmith socket: %v", err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				conn, accErr := ln.Accept()
				if accErr != nil {
					return
				}
				leaseConnections.Add(1)
				_ = conn.Close()
			}
		}()
		t.Setenv("LOCKSMITH_SOCKET", sockPath)
	}

	for _, mode := range []string{"text", "json"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{
				"run",
				"--profile", "strict",
				"--workspace", ws,
				"--keep-env", "MY_CUSTOM_KEEP_VAR",
				"--lease-secret", "OPENAI_API_KEY,ANTHROPIC_API_KEY",
				"--dry-run",
			}
			if mode == "json" {
				args = append(args, "--json")
			}
			args = append(args, "--", "/bin/sh", "-c", "touch "+markerFile)

			var stdout, stderr bytes.Buffer
			code := dispatch(args, &stdout, &stderr)
			if code != ux.ExitSuccess {
				t.Fatalf("dry-run (%s) exited %d (stderr=%q)", mode, code, stderr.String())
			}

			combined := stdout.String() + "\n" + stderr.String()
			for _, canary := range []string{awsCanary, openaiCanary, keepCanary} {
				if strings.Contains(combined, canary) {
					t.Fatalf("SECRET DISCLOSURE in dry-run (%s): canary %q leaked into output!", mode, canary)
				}
			}

			if _, err := os.Stat(markerFile); err == nil {
				t.Fatalf("dry-run (%s) executed target command and created %s", mode, markerFile)
			}

			if mode == "json" {
				var rep DryRunReport
				if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
					t.Fatalf("invalid dry-run JSON: %v (raw=%q)", err, stdout.String())
				}
				if !rep.DryRun || !rep.StrictHome || !rep.VetStrict {
					t.Fatalf("expected strict profile dry-run flags set, got %+v", rep)
				}
				if rep.CompiledPolicy == "" || len(rep.Mounts) == 0 {
					t.Fatalf("expected non-empty compiled_policy and mounts in dry-run JSON")
				}
				foundScrubbedAWS := false
				for _, k := range rep.EnvDiff.ScrubbedKeys {
					if k == "AWS_SECRET_ACCESS_KEY" {
						foundScrubbedAWS = true
					}
					if strings.Contains(k, "=") {
						t.Fatalf("env_diff.scrubbed_keys must contain keys only, got %q", k)
					}
				}
				if !foundScrubbedAWS {
					t.Errorf("expected AWS_SECRET_ACCESS_KEY in scrubbed_keys, got %v", rep.EnvDiff.ScrubbedKeys)
				}
				if len(rep.PendingLeases) != 2 {
					t.Errorf("expected 2 pending_leases, got %+v", rep.PendingLeases)
				}
			}
		})
	}

	if got := leaseConnections.Load(); got != 0 {
		t.Fatalf("dry-run attempted %d Locksmith lease connection(s); must be 0", got)
	}
}

// TestAdversarial_AllSubcommandsHelp_Exit0_StdoutOnly_DoubleDash verifies RFC Section 6:
// Every subcommand `--help` exits 0, writes exclusively to STDOUT (empty STDERR),
// and formats flags with POSIX `--double-dash` (fixing `airlock vet --help` exit 1).
func TestAdversarial_AllSubcommandsHelp_Exit0_StdoutOnly_DoubleDash(t *testing.T) {
	cases := [][]string{
		{"--help"},
		{"--help", "--all"},
		{"help"},
		{"run", "--help"},
		{"exec", "--help"},
		{"vet", "--help"},
		{"doctor", "--help"},
		{"audit", "--help"},
		{"audit", "list", "--help"},
		{"audit", "tail", "--help"},
		{"audit", "stats", "--help"},
		{"audit", "export", "--help"},
		{"audit", "prune", "--help"},
		{"profile", "--help"},
		{"profile", "list", "--help"},
		{"profile", "show", "--help"},
		{"explain", "--help"},
		{"init", "--help"},
		{"config", "--help"},
		{"config", "validate", "--help"},
		{"config", "show", "--help"},
		{"shim", "--help"},
		{"shim", "install", "--help"},
		{"shim", "status", "--help"},
		{"mcp", "--help"},
		{"mcp", "wrap", "--help"},
		{"gc", "--help"},
		{"completion", "--help"},
		{"version", "--help"},
	}

	for _, argv := range cases {
		name := strings.Join(argv, "_")
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := dispatch(argv, &stdout, &stderr)
			if code != ux.ExitSuccess {
				t.Fatalf("command %v exited %d, want 0 (stderr=%q)", argv, code, stderr.String())
			}
			if stdout.Len() == 0 {
				t.Fatalf("command %v produced empty stdout", argv)
			}
			if stderr.Len() != 0 {
				t.Fatalf("command %v leaked output to stderr: %q", argv, stderr.String())
			}
			// Verify no Go single-dash multi-char flags (-strict, -json, -profile) appear
			for _, bad := range []string{"  -strict", "  -json", "  -profile", "  -workspace"} {
				if strings.Contains(stdout.String(), bad) {
					t.Errorf("command %v help output emitted single-dash Go flag %q:\n%s", argv, bad, stdout.String())
				}
			}
		})
	}

	// Verify root help contains all 5 task groups and anti-loopback in --profile help
	var rootOut, rootErr bytes.Buffer
	_ = dispatch([]string{"--help"}, &rootOut, &rootErr)
	for _, group := range []string{"Start Here:", "Run & Sandbox:", "Setup & Doctor:", "Policy & Audit:", "MCP:", "anti-loopback", "--help --all"} {
		if !strings.Contains(rootOut.String(), group) {
			t.Errorf("root --help missing %q:\n%s", group, rootOut.String())
		}
	}
}

// TestAdversarial_UnknownFlag_UBCLIv2_Exit2_JSONAndCalmStderr verifies unknown flags
// across subcommands exit 2 with calm <=3-line UB-CLI-v2 STDERR or structured JSON.
func TestAdversarial_UnknownFlag_UBCLIv2_Exit2_JSONAndCalmStderr(t *testing.T) {
	subcommands := [][]string{
		{"run"},
		{"vet"},
		{"doctor"},
		{"audit", "list"},
		{"audit", "prune"},
		{"profile", "list"},
		{"profile", "show"},
		{"explain"},
		{"init"},
		{"config", "validate"},
		{"config", "show"},
		{"shim", "status"},
		{"mcp", "wrap"},
		{"gc"},
		{"version"},
	}

	for _, base := range subcommands {
		name := strings.Join(base, "_")
		t.Run(name+"/text", func(t *testing.T) {
			argv := append(append([]string(nil), base...), "--definitely-nonexistent-flag")
			var stdout, stderr bytes.Buffer
			code := dispatch(argv, &stdout, &stderr)
			if code != ux.ExitUsage {
				t.Fatalf("%v exited %d, want %d (stderr=%q)", argv, code, ux.ExitUsage, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("%v wrote to stdout on error: %q", argv, stdout.String())
			}
			errText := stderr.String()
			if strings.Contains(errText, "Usage of ") {
				t.Fatalf("%v dumped raw Go flag Usage instead of UB-CLI-v2 FixForwardError:\n%s", argv, errText)
			}
			lines := strings.Split(strings.TrimSuffix(errText, "\n"), "\n")
			if len(lines) > 3 {
				t.Fatalf("%v default stderr exceeded 3 lines (%d):\n%s", argv, len(lines), errText)
			}
			if !strings.Contains(errText, "Fix:") || !strings.Contains(errText, "Why:") {
				t.Fatalf("%v stderr missing Fix/Why lines:\n%s", argv, errText)
			}
		})

		t.Run(name+"/json", func(t *testing.T) {
			argv := append(append([]string(nil), base...), "--definitely-nonexistent-flag", "--json")
			var stdout, stderr bytes.Buffer
			code := dispatch(argv, &stdout, &stderr)
			if code != ux.ExitUsage {
				t.Fatalf("%v exited %d, want %d", argv, code, ux.ExitUsage)
			}
			var decoded ux.FixForwardError
			if err := json.Unmarshal(stderr.Bytes(), &decoded); err != nil {
				t.Fatalf("%v invalid FixForwardError JSON: %v (raw=%q)", argv, err, stderr.String())
			}
			if decoded.Tool != "airlock" || decoded.Code != "AIRLOCK_CLI_USAGE_ERROR" || decoded.ExitCode != ux.ExitUsage || decoded.Summary == "" || decoded.RemediationCmd == "" || decoded.WhyOneLiner == "" {
				t.Fatalf("%v incomplete FixForwardError JSON: %+v", argv, decoded)
			}
		})
	}

	// Verify root unknown flags are intercepted before `airlock run` shorthand fallthrough
	t.Run("root_unknown_flag/text", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"--bogus-flag-probe"}, &stdout, &stderr)
		if code != ux.ExitUsage {
			t.Fatalf("root --bogus-flag-probe exited %d, want %d (stderr=%q)", code, ux.ExitUsage, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("root --bogus-flag-probe wrote to stdout: %q", stdout.String())
		}
		errText := stderr.String()
		if !strings.Contains(errText, "--bogus-flag-probe") {
			t.Fatalf("expected canonical double-dash --bogus-flag-probe in stderr:\n%s", errText)
		}
		if !strings.Contains(errText, "Fix:  airlock --help") {
			t.Fatalf("expected Fix: airlock --help in root unknown flag stderr:\n%s", errText)
		}
		if strings.Contains(errText, "airlock_cli_usage_error") || strings.Contains(errText, "re-run with --why") {
			t.Fatalf("root unknown flag leaked internal error code or unworkable --why hint:\n%s", errText)
		}
	})

	t.Run("root_unknown_flag/json", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"--bogus-flag-probe", "--json"}, &stdout, &stderr)
		if code != ux.ExitUsage {
			t.Fatalf("root --bogus-flag-probe --json exited %d, want %d", code, ux.ExitUsage)
		}
		if stdout.Len() != 0 {
			t.Fatalf("root --bogus-flag-probe --json wrote to stdout: %q", stdout.String())
		}
		var decoded ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid FixForwardError JSON: %v (raw=%q)", err, stderr.String())
		}
		if decoded.RemediationCmd != "airlock --help" || decoded.ExitCode != ux.ExitUsage {
			t.Fatalf("unexpected FixForwardError payload: %+v", decoded)
		}
	})

	t.Run("root_unknown_flag/json_false_override", func(t *testing.T) {
		t.Setenv("AIRLOCK_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"--bogus-flag-probe", "--json=false"}, &stdout, &stderr)
		if code != ux.ExitUsage {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
			t.Fatalf("expected --json=false to override AIRLOCK_OUTPUT=json, got JSON:\n%s", stderr.String())
		}
	})

	t.Run("doctor_compact_json_and_strict_posture", func(t *testing.T) {
		ws := t.TempDir()
		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"doctor", "--workspace", ws, "--json"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("doctor --json exited %d (stderr=%q)", code, stderr.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("doctor --json invalid JSON: %v", err)
		}
		if _, ok := payload["posture_status"]; !ok {
			t.Fatalf("doctor --json missing posture_status: %s", stdout.String())
		}
		if _, ok := payload["ephemeral_home"]; !ok {
			t.Fatalf("doctor --json missing ephemeral_home: %s", stdout.String())
		}

		// --strict-posture fails closed when workspace has no strict_home config (or nested/warnings)
		var strictOut, strictErr bytes.Buffer
		strictCode := dispatch([]string{"doctor", "--workspace", ws, "--strict-posture", "--json"}, &strictOut, &strictErr)
		if strictCode == 0 {
			t.Fatalf("expected doctor --strict-posture to exit non-zero without strict_home, got 0 (out=%s)", strictOut.String())
		}
	})

	// Verify AIRLOCK_OUTPUT=json triggers JSON parse error even without --json flag
	t.Run("AIRLOCK_OUTPUT_env", func(t *testing.T) {
		t.Setenv("AIRLOCK_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"vet", "--not-a-real-flag"}, &stdout, &stderr)
		if code != ux.ExitUsage {
			t.Fatalf("expected exit 2, got %d", code)
		}
		var decoded ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &decoded); err != nil {
			t.Fatalf("expected JSON via AIRLOCK_OUTPUT=json, got %q (%v)", stderr.String(), err)
		}
		if decoded.ExitCode != ux.ExitUsage {
			t.Fatalf("expected exit_code=2, got %d", decoded.ExitCode)
		}
	})
}

// TestAdversarial_ExplainExit0_NoWarningChromeAndNewTopics verifies `airlock explain`
// emits zero `⚠` warning chrome on exit=0 and supports `profiles`, `strict-home`, and `egress`.
func TestAdversarial_ExplainExit0_NoWarningChromeAndNewTopics(t *testing.T) {
	for _, topic := range ux.ExplainTopics {
		t.Run(topic, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := dispatch([]string{"explain", topic}, &stdout, &stderr)
			if code != ux.ExitSuccess {
				t.Fatalf("explain %q exited %d (stderr=%q)", topic, code, stderr.String())
			}
			if strings.Contains(stdout.String(), "⚠") {
				t.Fatalf("explain %q (exit=0) must NOT contain ⚠ warning chrome:\n%s", topic, stdout.String())
			}
			lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
			if len(lines) > 3 {
				t.Fatalf("explain %q default output exceeded 3 lines (%d):\n%s", topic, len(lines), stdout.String())
			}
		})
	}
}

// TestAdversarial_ProfileDefaults_AndParity verifies strict & untrusted-agent defaults,
// default -> standard alias, profile show, and --json / --quiet parity across P1/P2 commands.
func TestAdversarial_ProfileDefaults_AndParity(t *testing.T) {
	for _, name := range []string{"strict", "untrusted-agent"} {
		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"profile", "show", name, "--json"}, &stdout, &stderr)
		if code != ux.ExitSuccess {
			t.Fatalf("profile show %s exited %d (stderr=%q)", name, code, stderr.String())
		}
		var info profile.ProfileInfo
		if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
			t.Fatalf("profile show %s JSON invalid: %v", name, err)
		}
		if !info.StrictHome || !info.VetStrict {
			t.Fatalf("profile %s must default to strict_home=true and vet_strict=true, got %+v", name, info)
		}
	}

	// profile list --json checks anti-loopback and deprecated default alias
	var plOut, plErr bytes.Buffer
	if code := dispatch([]string{"profile", "list", "--json"}, &plOut, &plErr); code != 0 {
		t.Fatalf("profile list --json exited %d", code)
	}
	var catalog []profile.ProfileInfo
	if err := json.Unmarshal(plOut.Bytes(), &catalog); err != nil {
		t.Fatalf("profile list JSON invalid: %v", err)
	}
	foundAntiLoopback := false
	foundDeprecatedDefault := false
	for _, p := range catalog {
		if p.Name == "anti-loopback" {
			foundAntiLoopback = true
		}
		if p.Name == "default" && p.DeprecatedAliasOf == "standard" {
			foundDeprecatedDefault = true
		}
	}
	if !foundAntiLoopback {
		t.Error("profile list missing anti-loopback")
	}
	if !foundDeprecatedDefault {
		t.Error("profile list missing default -> standard deprecated alias")
	}

	// init --type swift + config validate/show --json
	tmpDir := t.TempDir()
	swiftCfg := filepath.Join(tmpDir, "airlock.yaml")
	var out, errBuf bytes.Buffer
	if code := dispatch([]string{"init", "--type", "swift", "--output", swiftCfg, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("init --type swift failed: %d stderr=%q", code, errBuf.String())
	}
	out.Reset()
	if code := dispatch([]string{"config", "validate", "--config", swiftCfg, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config validate --json failed: %d stderr=%q", code, errBuf.String())
	}
	out.Reset()
	if code := dispatch([]string{"config", "show", "--config", swiftCfg, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("config show --json failed: %d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "SWIFTPM_CACHE_DIR") {
		t.Errorf("expected SWIFTPM_CACHE_DIR in swift config show output: %s", out.String())
	}

	// shim status --json & --quiet
	shimDir := filepath.Join(tmpDir, "shims")
	out.Reset()
	if code := dispatch([]string{"shim", "status", "--target", shimDir, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("shim status --json failed: %d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"installed_count": 0`) {
		t.Errorf("unexpected shim status JSON: %s", out.String())
	}

	// version --json & -q
	out.Reset()
	if code := dispatch([]string{"version", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("version --json failed: %d", code)
	}
	if !strings.Contains(out.String(), version.Version) {
		t.Errorf("version --json missing %s: %s", version.Version, out.String())
	}
	out.Reset()
	if code := dispatch([]string{"version", "-q"}, &out, &errBuf); code != 0 || strings.TrimSpace(out.String()) != version.Version {
		t.Errorf("version -q expected %q, got %q (code=%d)", version.Version, out.String(), code)
	}

	// completion zsh/bash/fish
	for _, sh := range []string{"zsh", "bash", "fish"} {
		out.Reset()
		if code := dispatch([]string{"completion", sh}, &out, &errBuf); code != 0 {
			t.Fatalf("completion %s exited %d (stderr=%q)", sh, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "anti-loopback") || !strings.Contains(out.String(), "gc") {
			t.Errorf("completion %s missing live registry entries", sh)
		}
	}

	// audit prune --older-than 7d
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	auditDir := filepath.Join(fakeHome, ".airlock")
	_ = os.MkdirAll(auditDir, 0755)
	oldRec := `{"timestamp":"` + time.Now().UTC().Add(-30*24*time.Hour).Format(time.RFC3339) + `","type":"execution","command":"npm","exit_code":0}`
	newRec := `{"timestamp":"` + time.Now().UTC().Format(time.RFC3339) + `","type":"execution","command":"go","exit_code":0}`
	_ = os.WriteFile(filepath.Join(auditDir, "audit.log"), []byte(oldRec+"\n"+newRec+"\n"), 0600)

	out.Reset()
	if code := dispatch([]string{"audit", "prune", "--older-than", "7d", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("audit prune failed: %d stderr=%q", code, errBuf.String())
	}
	var pruneRes audit.PruneResult
	if err := json.Unmarshal(out.Bytes(), &pruneRes); err != nil {
		t.Fatalf("audit prune JSON invalid: %v", err)
	}
	if pruneRes.Removed != 1 || pruneRes.Kept != 1 {
		t.Fatalf("expected 1 removed and 1 kept, got %+v", pruneRes)
	}

	// Verify audit prune refuses symlinked audit.log fail-closed
	if runtime.GOOS != "windows" {
		symHome := t.TempDir()
		t.Setenv("HOME", symHome)
		symAuditDir := filepath.Join(symHome, ".airlock")
		_ = os.MkdirAll(symAuditDir, 0755)
		victim := filepath.Join(symHome, "victim.txt")
		_ = os.WriteFile(victim, []byte("precious"), 0600)
		_ = os.Symlink(victim, filepath.Join(symAuditDir, "audit.log"))
		out.Reset()
		errBuf.Reset()
		if code := dispatch([]string{"audit", "prune", "--older-than", "7d"}, &out, &errBuf); code == 0 {
			t.Fatalf("SECURITY VIOLATION: audit prune accepted symlinked audit.log")
		}
		if data, readErr := os.ReadFile(victim); readErr != nil || string(data) != "precious" {
			t.Fatalf("SECURITY VIOLATION: symlink victim modified: %v %q", readErr, string(data))
		}
	}
}

// TestCI_LLMsTxtDriftPinnedToLiveRegistry enforces zero documentation drift between
// llms.txt and the live declarative Go CLI registry (commands, profiles, exit codes, boundaries).
func TestCI_LLMsTxtDriftPinnedToLiveRegistry(t *testing.T) {
	llmsPath := filepath.Join("..", "..", "llms.txt")
	raw, err := os.ReadFile(llmsPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", llmsPath, err)
	}
	doc := string(raw)

	// 1. Every top-level command in registry must appear in llms.txt
	for _, cmd := range ux.CommandRegistry() {
		needle := "airlock " + cmd.Name
		if !strings.Contains(doc, needle) {
			t.Errorf("llms.txt drift: missing registered command %q", needle)
		}
	}
	if !strings.Contains(doc, "airlock mcp wrap") {
		t.Error("llms.txt drift: missing `airlock mcp wrap`")
	}

	// 2. Every non-deprecated profile in pkg/profile must appear in llms.txt
	for _, p := range ux.ProfileCatalog() {
		if p.DeprecatedAliasOf != "" {
			continue
		}
		if !strings.Contains(doc, "`"+p.Name+"`") {
			t.Errorf("llms.txt drift: missing registered profile %q", p.Name)
		}
	}

	// 3. Every canonical exit code must appear in llms.txt
	for _, ec := range ux.CanonicalExitCodes() {
		needle := "`" + strconv.Itoa(ec.Code) + "`"
		if !strings.Contains(doc, needle) {
			t.Errorf("llms.txt drift: missing canonical exit code %s (%s)", needle, ec.Meaning)
		}
	}

	// 4. Every human-only agent boundary cue must appear in llms.txt
	for _, boundary := range ux.HumanOnlyBoundaries {
		if !strings.Contains(doc, "`"+boundary+"`") {
			t.Errorf("llms.txt drift: missing agent-vs-human boundary cue %q", boundary)
		}
	}

	// 5. Key flags must be present and stale nonexistent flags must be absent
	for _, mustHave := range []string{"--strict-home", "--dry-run"} {
		if !strings.Contains(doc, mustHave) {
			t.Errorf("llms.txt drift: missing required flag %q", mustHave)
		}
	}
	if strings.Contains(doc, "audit --last") {
		t.Error("llms.txt drift: contains nonexistent `audit --last` command")
	}
}

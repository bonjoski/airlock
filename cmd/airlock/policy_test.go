package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/env"
	"github.com/bonjoski/airlock/pkg/epvp"
	"github.com/bonjoski/airlock/pkg/mcp"
	"github.com/bonjoski/airlock/pkg/seatbelt"
	"github.com/bonjoski/airlock/pkg/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runPolicyWithStdin([]string{"manifest", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitSuccess {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "airlock" || doc["manifest_version"] != "1.0" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","max_startup_ms":15}}`)
		code := runPolicyWithStdin([]string{"validate", "--stdin"}, in, &stdout, &stderr)
		if code != ux.ExitSuccess {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"invalid"}}`)
		code := runPolicyWithStdin([]string{"validate", "--stdin"}, in, &stdout, &stderr)
		if code != ux.ExitError {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runPolicyWithStdin([]string{"validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != ux.ExitUsage {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedRedactedAndEnforcement(t *testing.T) {
	const rawSentinel = "SECRET_UNTRUSTED_AIRLOCK_VALUE_9911!"

	t.Run("malformed BONJOSKI_POLICY_AIRLOCK fails closed with redacted UB-CLI-v2 JSON", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"`+rawSentinel+`","evil":1}`)
		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"run", "--dry-run", "--json", "--", "echo", "hi"}, &stdout, &stderr)
		if code != ux.ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d), got %d (stderr=%q)", ux.ExitPolicyBlocked, code, stderr.String())
		}
		if strings.Contains(stderr.String(), rawSentinel) || strings.Contains(stdout.String(), rawSentinel) {
			t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "AIRLOCK_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_AIRLOCK" || ff.Field == "" || ff.RemediationCmd == "" {
			t.Fatalf("expected redacted UB-CLI-v2 FixForwardError JSON, got err=%v body=%q ff=%+v", err, stderr.String(), ff)
		}
	})

	t.Run("oversized, trailing, and duplicate BONJOSKI_POLICY_AIRLOCK fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{"oversized", `{"profile_mode":"` + strings.Repeat("Z", epvp.MaxEnvPolicyBytes+16) + `"}`},
			{"trailing", `{"profile_mode":"strict"}{"extra":1}`},
			{"duplicate", `{"profile_mode":"permissive","profile_mode":"strict"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("BONJOSKI_POLICY_AIRLOCK", tc.val)
				var stdout, stderr bytes.Buffer
				code := dispatch([]string{"run", "--dry-run", "--json", "--", "echo", "hi"}, &stdout, &stderr)
				if code != ux.ExitPolicyBlocked {
					t.Fatalf("expected ExitPolicyBlocked (%d) for %s, got %d (stderr=%q)", ux.ExitPolicyBlocked, tc.name, code, stderr.String())
				}
				if strings.Contains(stderr.String(), strings.Repeat("Z", 32)) {
					t.Fatalf("RAW_LEAK: oversized policy payload leaked to stderr")
				}
			})
		}
	})

	t.Run("exemptions stay operational even when BONJOSKI_POLICY_AIRLOCK is invalid", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"invalid_evil"}`)
		exemptCmds := [][]string{
			{"--help"},
			{"version", "--json"},
			{"policy", "manifest", "--json"},
		}
		for _, args := range exemptCmds {
			var stdout, stderr bytes.Buffer
			code := dispatch(args, &stdout, &stderr)
			if code != ux.ExitSuccess {
				t.Fatalf("exempt command %v failed under invalid BONJOSKI_POLICY_AIRLOCK: code=%d stderr=%q", args, code, stderr.String())
			}
		}
		if !isPolicyExemptCommand([]string{"doctor", "--json"}) || !isPolicyExemptCommand([]string{"policy", "validate", "--stdin"}) {
			t.Fatalf("expected doctor and policy validate to be policy-exempt")
		}
	})

	t.Run("behavioral enforcement of profile_mode, block_loopback_net, deny_network_egress, strict_home, and strip_env_vars", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"strict","block_loopback_net":true,"deny_network_egress":true,"strict_home":true,"strip_env_vars":["LD_PRELOAD","CUSTOM_SECRET"]}`)

		var stdout, stderr bytes.Buffer
		code := dispatch([]string{"run", "--dry-run", "--json", "--", "echo", "hi"}, &stdout, &stderr)
		if code != ux.ExitSuccess {
			t.Fatalf("expected exit 0 for compliant dry-run, got %d (stderr=%q)", code, stderr.String())
		}
		var rep struct {
			Airgap       bool `json:"airgap"`
			AntiLoopback bool `json:"anti_loopback"`
			StrictHome   bool `json:"strict_home"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode dry-run JSON: %v", err)
		}
		if !rep.Airgap || !rep.AntiLoopback || !rep.StrictHome {
			t.Fatalf("expected deny_network_egress, block_loopback_net, strict_home forced true, got %+v", rep)
		}

		for _, bad := range []struct {
			name string
			args []string
		}{
			{"direct net forbidden", []string{"run", "--dry-run", "--net", "--json", "--", "echo", "hi"}},
			{"allow-egress forbidden", []string{"run", "--dry-run", "--allow-egress", "example.com", "--json", "--", "echo", "hi"}},
			{"keep-env stripped forbidden", []string{"run", "--dry-run", "--keep-env", "LD_PRELOAD", "--json", "--", "echo", "hi"}},
		} {
			t.Run(bad.name, func(t *testing.T) {
				var out, errBuf bytes.Buffer
				c := dispatch(bad.args, &out, &errBuf)
				if c != ux.ExitPolicyBlocked {
					t.Fatalf("%s: expected ExitPolicyBlocked (%d), got %d (stderr=%q)", bad.name, ux.ExitPolicyBlocked, c, errBuf.String())
				}
				var ff ux.FixForwardError
				if err := json.Unmarshal(errBuf.Bytes(), &ff); err != nil || ff.Code != "AIRLOCK_POLICY_BLOCK" {
					t.Fatalf("%s: expected AIRLOCK_POLICY_BLOCK FixForwardError, got err=%v raw=%q", bad.name, err, errBuf.String())
				}
			})
		}
	})

	t.Run("round2 help bypass, keyless-proxy, workspace, no-vet, env strip, seatbelt, mcp", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"invalid_evil"}`)
		for _, disguised := range [][]string{
			{"run", "echo", "--help"},
			{"run", "--profile", "-h", "--", "echo", "hi"},
			{"echo", "--help"},
			{"vet", "evilpkg", "--help"},
			{"mcp"},
		} {
			var out, errBuf bytes.Buffer
			if code := dispatch(disguised, &out, &errBuf); code != ux.ExitPolicyBlocked {
				t.Fatalf("expected %v to fail closed under invalid policy, got %d (stderr=%q)", disguised, code, errBuf.String())
			}
		}
		if !isPolicyExemptCommand([]string{"run", "--help"}) {
			t.Fatalf("expected `run --help` to stay exempt")
		}

		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"strict","block_loopback_net":true,"deny_network_egress":true,"allowed_worktree_dirs":["."]}`)
		for _, bad := range [][]string{
			{"run", "--dry-run", "--no-vet", "--json", "--", "echo", "hi"},
			{"run", "--dry-run", "--keyless-proxy", "127.0.0.1:8080", "--json", "--", "echo", "hi"},
			{"run", "--dry-run", "--workspace", string(filepath.Separator), "--json", "--", "echo", "hi"},
		} {
			var out, errBuf bytes.Buffer
			if code := dispatch(bad, &out, &errBuf); code != ux.ExitPolicyBlocked {
				t.Fatalf("expected %v blocked with exit %d, got %d (stderr=%q)", bad, ux.ExitPolicyBlocked, code, errBuf.String())
			}
		}

		// Case-insensitive DenyEnv stripping.
		cleaned := env.BuildCleanEnvironment(env.Config{
			DenyEnv: []string{"Custom_Secret"},
			KeepEnv: []string{"CUSTOM_SECRET", "PATH"},
		}, []string{"CUSTOM_SECRET=leak", "PATH=/usr/bin"})
		for _, kv := range cleaned {
			if strings.HasPrefix(kv, "CUSTOM_SECRET=") {
				t.Fatalf("expected case-insensitive DenyEnv to strip CUSTOM_SECRET, got %v", cleaned)
			}
		}

		// Seatbelt generator resolves symlinked ExtraDenyRead/ExtraDenyWrite and honors Airgap in mcp profile.
		tmpDir := t.TempDir()
		realDir := filepath.Join(tmpDir, "real")
		linkDir := filepath.Join(tmpDir, "link")
		if err := os.MkdirAll(realDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		prof, err := (&seatbelt.ProfileGenerator{}).Generate(seatbelt.Params{
			Profile:        "mcp",
			WorkspaceRoot:  tmpDir,
			ScratchDir:     tmpDir,
			Airgap:         true,
			AntiLoopback:   true,
			ExtraDenyWrite: []string{linkDir},
		})
		if err != nil {
			t.Fatalf("Generate mcp seatbelt failed: %v", err)
		}
		if strings.Contains(prof, `(allow network-outbound (to ip "localhost:*"))`) {
			t.Fatalf("mcp seatbelt leaked localhost rule under Airgap+AntiLoopback")
		}
		expectedReal := realDir
		if resolved, evalErr := filepath.EvalSymlinks(realDir); evalErr == nil {
			expectedReal = resolved
		}
		escapedReal := strings.ReplaceAll(expectedReal, `\`, `\\`)
		if !strings.Contains(prof, expectedReal) && !strings.Contains(prof, escapedReal) {
			t.Fatalf("expected seatbelt ExtraDenyWrite to resolve symlink %q -> %q", linkDir, expectedReal)
		}

		// Single-dash long flag smuggling, shorthand echo --help bypass, and leased secret stripping.
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"strict","deny_network_egress":true,"block_loopback_net":true,"strip_env_vars":["OPENAI_API_KEY"]}`)
		for _, badArgs := range [][]string{
			{"run", "-keep-env", "--help", "--net", "--dry-run", "--json", "--", "echo", "hi"},
			{"run", "--lease-secret", "OPENAI_API_KEY", "--dry-run", "--json", "--", "echo", "hi"},
		} {
			var singleOut, singleErr bytes.Buffer
			if code := dispatch(badArgs, &singleOut, &singleErr); code != ux.ExitPolicyBlocked {
				t.Fatalf("expected %v blocked with exit %d, got %d (stderr=%q)", badArgs, ux.ExitPolicyBlocked, code, singleErr.String())
			}
		}

		// Launcher refuses loopback/unspecified/non-canonical --allow-network under block_loopback_net without mutating CacheDir.
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"strict","block_loopback_net":true,"deny_network_egress":false}`)
		for _, badEndpoint := range []string{
			"127.0.0.1:8080",
			"localhost.:8080",
			"[::ffff:127.0.0.1]:8080",
			"0.0.0.0:8080",
			"127.1:8080",
			"8080",
		} {
			cacheDir := filepath.Join(t.TempDir(), "mcp-cache")
			l := mcp.NewLauncher(mcp.LauncherConfig{
				CacheDir:     cacheDir,
				AllowNetwork: badEndpoint,
				Workspace:    tmpDir,
			})
			if exitCode, lErr := l.Launch(context.Background(), []string{"echo", "hi"}); exitCode != 30 || lErr == nil {
				t.Fatalf("expected Launcher %q allow-network to fail closed exit 30, got %d err=%v", badEndpoint, exitCode, lErr)
			}
			if _, statErr := os.Stat(cacheDir); !os.IsNotExist(statErr) {
				t.Fatalf("expected CacheDir %q not to be mutated when policy blocks Launcher", cacheDir)
			}
		}

		// runMCPWrap preserves FixForwardError.Field in JSON output on policy block.
		t.Run("mcp wrap preserves FixForwardError.Field on loopback block", func(t *testing.T) {
			t.Setenv("AIRLOCK_OUTPUT", "json")
			var wrapOut, wrapErr bytes.Buffer
			code := dispatch([]string{"mcp", "wrap", "--allow-network", "127.0.0.1:8080", "--", "echo", "hi"}, &wrapOut, &wrapErr)
			if code != ux.ExitPolicyBlocked {
				t.Fatalf("expected ExitPolicyBlocked (%d), got %d (stderr=%q)", ux.ExitPolicyBlocked, code, wrapErr.String())
			}
			var ff ux.FixForwardError
			if err := json.Unmarshal(wrapErr.Bytes(), &ff); err != nil {
				t.Fatalf("expected valid FixForwardError JSON on stderr, got err=%v body=%q", err, wrapErr.String())
			}
			if ff.Code != "AIRLOCK_POLICY_BLOCK" || ff.EnvVar != "BONJOSKI_POLICY_AIRLOCK" || ff.Field != "block_loopback_net" {
				t.Fatalf("unexpected FixForwardError fields: %+v", ff)
			}
		})

		// MCP HandlePolicyCheck reflects active BONJOSKI_POLICY_AIRLOCK including restricted_paths subpath matching.
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"read-only","deny_network_egress":true,"strip_env_vars":["CUSTOM_KEY"],"restricted_paths":["~/secrets"]}`)
		pcRes, pcErr := mcp.NewDefaultToolHandler().HandlePolicyCheck(context.Background(), json.RawMessage(`{"env_var":"CUSTOM_KEY","domain":"registry.npmjs.org","path":"~/secrets/token.txt"}`))
		if pcErr != nil || pcRes == nil || pcRes.IsError || len(pcRes.Content) == 0 || !strings.Contains(pcRes.Content[0].Text, `"airgap": true`) || !strings.Contains(pcRes.Content[0].Text, `"guardrail_restricted": true`) || !strings.Contains(pcRes.Content[0].Text, `"DENIED"`) {
			t.Fatalf("expected HandlePolicyCheck to reflect EPVP airgap, strip_env_vars, and restricted_paths, got err=%v res=%+v", pcErr, pcRes)
		}

		// MCP HandleExec fails closed when BONJOSKI_POLICY_AIRLOCK blocks allow_network,
		// and does NOT falsely reject zero-network commands due to ProfileAgent default domains.
		t.Setenv("BONJOSKI_POLICY_AIRLOCK", `{"profile_mode":"strict","deny_network_egress":true}`)
		res, err := mcp.NewDefaultToolHandler().HandleExec(context.Background(), json.RawMessage(`{"command":"echo","allow_network":true}`))
		if err != nil {
			t.Fatalf("unexpected protocol error from HandleExec: %v", err)
		}
		if res == nil || !res.IsError {
			t.Fatalf("expected HandleExec to return error tool result under deny_network_egress, got %+v", res)
		}
		okRes, okErr := mcp.NewDefaultToolHandler().HandleExec(context.Background(), json.RawMessage(`{"command":"echo","args":["hi"]}`))
		if okErr != nil {
			t.Fatalf("unexpected protocol error from zero-network HandleExec: %v", okErr)
		}
		if okRes != nil && okRes.IsError && len(okRes.Content) > 0 && strings.Contains(okRes.Content[0].Text, "AIRLOCK_POLICY_BLOCK") {
			t.Fatalf("expected zero-network HandleExec NOT to be falsely blocked by ProfileAgent defaults, got %+v", okRes)
		}
	})
}

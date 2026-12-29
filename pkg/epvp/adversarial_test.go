package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/airlock/pkg/version"
)

func TestManifest_ParityWithRepoRootAndVersion(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("failed reading repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded pkg/epvp/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if doc["manifest_version"] != "1.0" {
		t.Fatalf("expected manifest_version 1.0, got %v", doc["manifest_version"])
	}
	if doc["tool"] != "airlock" {
		t.Fatalf("expected tool airlock, got %v", doc["tool"])
	}
	if doc["version"] != version.Version {
		t.Fatalf("manifest version %q != pkg/version.Version %q", doc["version"], version.Version)
	}

	// Validate both baseline and hardened defaults against our own validator!
	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("missing defaults map in manifest")
	}
	for _, profileName := range []string{"baseline", "hardened"} {
		rawDef, err := json.Marshal(defaults[profileName])
		if err != nil {
			t.Fatalf("marshal default %s: %v", profileName, err)
		}
		errs, _ := ValidatePolicyBlock(rawDef)
		if len(errs) > 0 {
			t.Fatalf("default profile %q failed validation: %+v", profileName, errs)
		}
	}

	// Public hermeticity guard: manifest must stay self-contained without local file:// paths.
	rawText := string(embedded)
	if strings.Contains(rawText, "file://") || strings.Contains(rawText, "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_ValidBaselineAndHardened(t *testing.T) {
	req := `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","blocked_syscalls":["ptrace","mount"],"restricted_paths":["~/.ssh"],"allowed_worktree_dirs":["."],"block_loopback_net":true,"deny_network_egress":false,"strict_home":true,"max_startup_ms":15,"strip_env_vars":["LD_PRELOAD"]}}`
	resp := ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{
			name:     "empty input",
			payload:  "   ",
			wantCode: "EMPTY_INPUT",
		},
		{
			name:     "malformed json",
			payload:  `{"protocol_version":"1.0"`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "trailing json smuggling",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict"}}{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"permissive"}}`,
			wantCode: "TRAILING_DATA",
		},
		{
			name:     "unknown envelope field",
			payload:  `{"protocol_version":"1.0","tool":"airlock","evil":true,"policy":{"profile_mode":"strict"}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "wrong protocol version",
			payload:  `{"protocol_version":"2.0","tool":"airlock","policy":{"profile_mode":"strict"}}`,
			wantCode: "UNSUPPORTED_PROTOCOL",
		},
		{
			name:     "spoofed tool name",
			payload:  `{"protocol_version":"1.0","tool":"argus","policy":{"profile_mode":"strict"}}`,
			wantCode: "TOOL_MISMATCH",
		},
		{
			name:     "null policy",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":null}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "missing required profile_mode",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"block_loopback_net":true}}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "invalid profile_mode enum",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"unconfined"}}`,
			wantCode: "INVALID_ENUM",
		},
		{
			name:     "unknown policy property fail-closed",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","bypass_sandbox":true}}`,
			wantCode: "UNKNOWN_FIELD",
		},
		{
			name:     "syscall command injection",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","blocked_syscalls":["ptrace; rm -rf /"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "env var injection",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","strip_env_vars":["LD_PRELOAD=evil.so"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "restricted path control char injection",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","restricted_paths":["~/.ssh\n(allow default)"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "worktree parent traversal",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","allowed_worktree_dirs":["../../etc"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "max_startup_ms type confusion string",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","max_startup_ms":"15"}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_startup_ms float rejection",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","max_startup_ms":15.5}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_startup_ms below min",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","max_startup_ms":4}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_startup_ms above max",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","max_startup_ms":501}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "boolean type confusion",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","block_loopback_net":"true"}}`,
			wantCode: "INVALID_TYPE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected invalid response for %q, got valid", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestValidate_PayloadTooLargeDoS(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+128)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}
}

func TestValidate_ConcurrentStressN16(t *testing.T) {
	payload := `{"protocol_version":"1.0","tool":"airlock","policy":{"profile_mode":"strict","max_startup_ms":15}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp := ValidateReader(strings.NewReader(payload))
				if !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadFromEnvValue_FailClosedAndRedacted(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active || pol.ProfileMode != "strict" || !pol.BlockLoopbackNet {
		t.Fatalf("unexpected unset result: pol=%+v active=%v err=%v", pol, active, err)
	}

	pol, active, err = LoadFromEnvValue(`{"profile_mode":"read-only","deny_network_egress":true,"max_startup_ms":10}`, true)
	if err != nil || !active || pol.ProfileMode != "read-only" || !pol.DenyNetworkEgress || pol.MaxStartupMs != 10 {
		t.Fatalf("unexpected valid partial policy: pol=%+v active=%v err=%v", pol, active, err)
	}

	const sentinel = "RAW_AIRLOCK_SECRET_VALUE_9911"
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"oversized", `{"profile_mode":"` + strings.Repeat("Z", MaxEnvPolicyBytes+16) + `"}`},
		{"unknown field", `{"profile_mode":"strict","evil":"` + sentinel + `"}`},
		{"duplicate key", `{"profile_mode":"permissive","profile_mode":"strict"}`},
		{"trailing token", `{"profile_mode":"strict"}{"extra":1}`},
		{"invalid enum redacted", `{"profile_mode":"` + sentinel + `"}`},
		{"missing required", `{"block_loopback_net":true}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isSet, err := LoadFromEnvValue(tc.raw, true)
			if !isSet || err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid unwrap, got %v", err)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), strings.Repeat("Z", 16)) {
				t.Fatalf("RAW_LEAK: error echoed raw policy payload: %q", err.Error())
			}
		})
	}
}

func TestPolicy_CheckRunConstraints(t *testing.T) {
	pol := Policy{
		ProfileMode:       "strict",
		BlockLoopbackNet:  true,
		DenyNetworkEgress: true,
		StripEnvVars:      []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES"},
	}
	if err := pol.CheckRun(RunCheckRequest{ProfileName: "strict", ConfigMode: "strict"}); err != nil {
		t.Fatalf("expected compliant run to pass, got %v", err)
	}
	for _, bad := range []struct {
		name string
		req  RunCheckRequest
	}{
		{"permissive profile", RunCheckRequest{ProfileName: "permissive"}},
		{"permissive mode", RunCheckRequest{ConfigMode: "permissive"}},
		{"allow direct net", RunCheckRequest{AllowDirectNet: true}},
		{"allow egress", RunCheckRequest{HasAllowEgress: true}},
		{"keep stripped env", RunCheckRequest{KeepEnv: []string{"LD_PRELOAD"}}},
		{"audit mode under strict", RunCheckRequest{ConfigMode: "audit"}},
		{"no-vet under strict", RunCheckRequest{NoVet: true}},
		{"keyless proxy under deny egress", RunCheckRequest{HasKeylessProxy: true}},
		{"loopback allows under block loopback", RunCheckRequest{HasLoopbackAllows: true}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if err := pol.CheckRun(bad.req); err == nil {
				t.Fatalf("expected policy block for %s", bad.name)
			}
		})
	}
}

func TestPolicy_Round2Hardening(t *testing.T) {
	// Unknown field name must not be echoed in Field or Error().
	const unknownField = "UNRECOGNIZED_FIELD_PROBE_888"
	_, _, err := LoadFromEnvValue(`{"profile_mode":"strict","`+unknownField+`":true}`, true)
	if err == nil {
		t.Fatalf("expected unknown field error")
	}
	var pe *PolicyError
	if !errors.As(err, &pe) || pe.Field != "$" {
		t.Fatalf("expected redacted Field=$, got %#v", pe)
	}
	if strings.Contains(err.Error(), unknownField) {
		t.Fatalf("RAW_LEAK: unknown field key leaked into error: %q", err.Error())
	}

	// Whitespace-padded raw policy exceeding MaxEnvPolicyBytes must fail closed in ValidatePolicyBlock.
	padded := []byte(strings.Repeat(" ", MaxEnvPolicyBytes) + `{"profile_mode":"strict"}`)
	if errs, _ := ValidatePolicyBlock(padded); len(errs) == 0 || errs[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE for whitespace-padded block, got %+v", errs)
	}

	// Traversal & bidi control chars in restricted_paths rejected.
	for _, badPath := range []string{"../etc/shadow", "~/good/\u202Eevil"} {
		b := `{"profile_mode":"strict","restricted_paths":["` + badPath + `"]}`
		if _, _, err := LoadFromEnvValue(b, true); err == nil {
			t.Fatalf("expected restricted_paths entry %q to be rejected", badPath)
		}
	}

	// allowed_worktree_dirs "." blocks explicit "/" or empty workspace root, and explicit [] fails closed.
	pol := Policy{ProfileMode: "strict", AllowedWorktreeDirs: []string{"."}}
	if err := pol.CheckRun(RunCheckRequest{WorkspaceRoot: "/", ExplicitWorkspace: true}); err == nil {
		t.Fatalf("expected explicit root '/' workspace to be blocked")
	}
	if err := pol.CheckRun(RunCheckRequest{WorkspaceRoot: ""}); err == nil {
		t.Fatalf("expected empty workspace root to fail closed under allowed_worktree_dirs")
	}
	emptyDirPol := Policy{ProfileMode: "strict", AllowedWorktreeDirs: []string{}}
	if err := emptyDirPol.CheckRun(RunCheckRequest{WorkspaceRoot: "."}); err == nil {
		t.Fatalf("expected empty allowed_worktree_dirs [] to fail closed")
	}

	// LeasedSecrets matching strip_env_vars fail closed, and permissive profile message cites permissive.
	stripPol := Policy{ProfileMode: "strict", StripEnvVars: []string{"OPENAI_API_KEY"}}
	if err := stripPol.CheckRun(RunCheckRequest{LeasedSecrets: []string{"openai_api_key"}}); err == nil {
		t.Fatalf("expected leased secret in strip_env_vars to be rejected")
	}
	if err := stripPol.CheckRun(RunCheckRequest{ProfileName: "permissive", ConfigMode: "strict"}); err == nil || !strings.Contains(err.Error(), "permissive") {
		t.Fatalf("expected permissive error to mention permissive, got %v", err)
	}
}

func FuzzLoadFromEnvValue(f *testing.F) {
	f.Add(`{"profile_mode":"strict","max_startup_ms":15}`, true)
	f.Add(`{"profile_mode":"strict","evil":"SECRET_SENTINEL"}`, true)
	f.Add(`{"profile_mode":"permissive","profile_mode":"strict"}`, true)
	f.Add(`{"profile_mode":"strict"}{"extra":1}`, true)
	f.Fuzz(func(t *testing.T, raw string, isSet bool) {
		pol, active, err := LoadFromEnvValue(raw, isSet)
		if !isSet {
			if active || err != nil {
				t.Fatalf("unset policy must return active=false err=nil")
			}
			return
		}
		if err == nil && pol.ProfileMode == "" {
			t.Fatalf("valid policy missing required profile_mode")
		}
	})
}

func TestValidateAirlockSemantics_FailClosedOnMalformedJSON(t *testing.T) {
	// Zero-width space and BOM must be rejected in restricted_paths and allowed_worktree_dirs.
	for _, raw := range []string{
		`{"profile_mode":"strict","restricted_paths":["~/.ssh\u200b"]}`,
		`{"profile_mode":"strict","restricted_paths":["\ufeff~/.aws"]}`,
		`{"profile_mode":"strict","allowed_worktree_dirs":["foo\u200bbar"]}`,
	} {
		errs, _ := ValidatePolicyBlock([]byte(raw))
		if len(errs) == 0 {
			t.Errorf("expected invisible control char rejection for %s", raw)
		}
	}
	errs, _ := validateAirlockSemantics([]byte(`{invalid`))
	if len(errs) == 0 || errs[0].Code != "MALFORMED_JSON" {
		t.Fatalf("expected MALFORMED_JSON from validateAirlockSemantics, got %+v", errs)
	}
}

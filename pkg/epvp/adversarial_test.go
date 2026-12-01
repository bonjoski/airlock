package epvp

import (
	"bytes"
	"encoding/json"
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

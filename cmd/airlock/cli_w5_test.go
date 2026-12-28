package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/ux"
	"github.com/bonjoski/airlock/pkg/version"
)

func TestW5_VersionProfileListDiffAndPresets(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := runVersion([]string{"--json"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("version --json rc=%d stderr=%s", rc, errBuf.String())
	}
	var vp struct {
		Version   string `json:"version"`
		GoVersion string `json:"go_version"`
	}
	if err := json.Unmarshal(out.Bytes(), &vp); err != nil {
		t.Fatalf("bad version json: %v", err)
	}
	if vp.Version != version.Version || !strings.HasPrefix(vp.GoVersion, "go") {
		t.Fatalf("unexpected version payload: %+v", vp)
	}

	// Grouped profile list + standard (default)
	out.Reset()
	errBuf.Reset()
	if rc := runProfile([]string{"list"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("profile list rc=%d stderr=%s", rc, errBuf.String())
	}
	for _, want := range []string{profile.CategoryBuildsAndPackages, profile.CategoryCodingAgents, profile.CategoryRuntimesAndMCP, "standard (default)", "EGRESS", "LOOPBACK", "VET-STRICT"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("grouped profile list missing %q:\n%s", want, out.String())
		}
	}

	// profile diff --json
	out.Reset()
	errBuf.Reset()
	if rc := runProfile([]string{"diff", "standard", "strict", "--json"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("profile diff rc=%d stderr=%s", rc, errBuf.String())
	}
	var diff profile.ProfileDiff
	if err := json.Unmarshal(out.Bytes(), &diff); err != nil || diff.Identical {
		t.Fatalf("unexpected profile diff: err=%v diff=%+v", err, diff)
	}

	// Unknown profile diff fails closed exit 2
	out.Reset()
	errBuf.Reset()
	if rc := runProfile([]string{"diff", "standard", "nope", "--json"}, &out, &errBuf); rc != ux.ExitUsage {
		t.Fatalf("unknown profile diff rc=%d, want %d", rc, ux.ExitUsage)
	}

	// Default `airlock run` without --profile loads ProfileStandard (vet_enabled=true, vet_strict=true)
	t.Setenv("HOME", t.TempDir())
	out.Reset()
	errBuf.Reset()
	if rc := runExec([]string{"--dry-run", "--json", "--", "true"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("default run --dry-run failed rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), `"vet_strict": true`) {
		t.Errorf("expected default airlock run to enable vet_strict:\n%s", out.String())
	}

	// --no-vet refuses untrusted-agent, skill-install & strict fail-closed (exit 2)
	for _, lockedProf := range []string{"untrusted-agent", "skill-install", "strict"} {
		out.Reset()
		errBuf.Reset()
		if rc := runExec([]string{"--profile", lockedProf, "--no-vet", "--dry-run", "--", "true"}, &out, &errBuf); rc != ux.ExitUsage {
			t.Errorf("--no-vet on %s rc=%d, want %d", lockedProf, rc, ux.ExitUsage)
		}
	}

	// skill-install defaults to airgap=true, strict_home=true, vet_strict=true, and refuses --net & --egress-preset fail-closed
	out.Reset()
	errBuf.Reset()
	if rc := runExec([]string{"--profile", "skill-install", "--dry-run", "--json", "--", "true"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("skill-install --dry-run failed rc=%d stderr=%s", rc, errBuf.String())
	}
	for _, want := range []string{`"profile": "skill-install"`, `"airgap": true`, `"strict_home": true`, `"vet_strict": true`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("skill-install dry-run JSON missing %s:\n%s", want, out.String())
		}
	}
	for _, badArgs := range [][]string{
		{"--profile", "skill-install", "--net", "--dry-run", "--", "true"},
		{"--profile", "skill-install", "--egress-preset", "node", "--dry-run", "--", "true"},
		{"--profile", "skill-install", "--allow-egress", "example.com", "--dry-run", "--", "true"},
		{"--profile", "skill-install", "--allow-domain", "example.com", "--dry-run", "--", "true"},
		{"--profile", "skill-install", "--keyless-proxy", "127.0.0.1:8443", "--dry-run", "--", "true"},
	} {
		out.Reset()
		errBuf.Reset()
		if rc := runExec(badArgs, &out, &errBuf); rc != ux.ExitUsage {
			t.Errorf("skill-install %v rc=%d, want %d", badArgs, rc, ux.ExitUsage)
		}
	}

	// --egress-preset works on untrusted-agent, clears airgap; fails closed on mcp & airgap
	out.Reset()
	errBuf.Reset()
	if rc := runExec([]string{"--profile", "untrusted-agent", "--egress-preset", "node", "--dry-run", "--json", "--", "true"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("untrusted-agent + egress-preset failed rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "registry.npmjs.org") {
		t.Errorf("expected untrusted-agent egress-preset to add registry.npmjs.org:\n%s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := runExec([]string{"--profile", "mcp", "--egress-preset", "node", "--dry-run", "--", "true"}, &out, &errBuf); rc != ux.ExitUsage {
		t.Errorf("mcp + egress-preset rc=%d, want %d", rc, ux.ExitUsage)
	}

	// --egress-preset + --no-vet + short flags on run --dry-run (standard profile)
	out.Reset()
	errBuf.Reset()
	if rc := runExec([]string{"-n", "-j", "--egress-preset", "node,go", "--no-vet", "--", "true"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("run --dry-run with preset+no-vet failed rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "registry.npmjs.org") || !strings.Contains(out.String(), "sum.golang.org") {
		t.Errorf("expected preset hosts in dry-run JSON:\n%s", out.String())
	}

	// Invalid preset & conflicting --airgap fail closed exit 2
	out.Reset()
	errBuf.Reset()
	if rc := runExec([]string{"--dry-run", "--egress-preset", "unknown-eco", "--", "true"}, &out, &errBuf); rc != ux.ExitUsage {
		t.Fatalf("invalid preset rc=%d, want %d", rc, ux.ExitUsage)
	}
	out.Reset()
	errBuf.Reset()
	if rc := runExec([]string{"--dry-run", "--airgap", "--egress-preset", "node", "--", "true"}, &out, &errBuf); rc != ux.ExitUsage {
		t.Fatalf("airgap + egress-preset rc=%d, want %d", rc, ux.ExitUsage)
	}
}

func TestW5_ExplainLastAuditLogAndSymlinkGuard(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	airlockDir := filepath.Join(home, ".airlock")
	if err := os.MkdirAll(airlockDir, 0700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(airlockDir, "audit.log")
	entry := `{"timestamp":"2026-12-14T00:00:00Z","type":"network_egress","protocol":"https","host":"api.example.com","port":443,"action":"DENY","reason":"not allowlisted"}` + "\n"
	if err := os.WriteFile(logPath, []byte(entry), 0600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if rc := runExplain([]string{"--last", "--json"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("explain --last --json failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "--allow-egress api.example.com") {
		t.Errorf("expected remediation command with api.example.com, got:\n%s", out.String())
	}

	// Crafted untrusted audit host payload with shell/flag injection must fall back to safe placeholder
	evilEntry := `{"timestamp":"2026-12-14T00:00:01Z","type":"dns_query","domain":"evil.com --net; rm -rf /","action":"DENY","reason":"poisoned"}` + "\n"
	if err := os.WriteFile(logPath, []byte(evilEntry), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := runExplain([]string{"--last", "--json"}, &out, &errBuf); rc != ux.ExitSuccess {
		t.Fatalf("explain --last --json on crafted log failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if strings.Contains(out.String(), `"remediation_cmd":"airlock run --allow-egress evil.com --net`) {
		t.Errorf("untokenized evil domain leaked into remediation_cmd:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "--allow-egress \\u003chost\\u003e") && !strings.Contains(out.String(), "--allow-egress <host>") {
		t.Errorf("expected safe <host> fallback in remediation_cmd:\n%s", out.String())
	}

	// Symlinked audit.log fails closed
	_ = os.Remove(logPath)
	outside := filepath.Join(t.TempDir(), "outside.log")
	_ = os.WriteFile(outside, []byte("{}\n"), 0600)
	if err := os.Symlink(outside, logPath); err == nil {
		out.Reset()
		errBuf.Reset()
		if rc := runExplain([]string{"--last", "--json"}, &out, &errBuf); rc != ux.ExitUsage {
			t.Errorf("symlinked audit.log rc=%d, want %d", rc, ux.ExitUsage)
		}
	}
}

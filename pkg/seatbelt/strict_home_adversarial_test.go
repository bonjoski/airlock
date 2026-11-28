package seatbelt

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStrictHome_GeneratedPolicyContainsExpandedDeniesAndAllowlists(t *testing.T) {
	gen := NewGenerator()

	for _, prof := range []string{"", "dev-agent", "mcp", "untrusted-agent"} {
		t.Run("profile="+prof, func(t *testing.T) {
			sb, err := gen.Generate(Params{
				Profile:       prof,
				UserHome:      "/Users/devuser",
				WorkspaceRoot: "/Users/devuser/code/project",
				ScratchDir:    "/tmp/airlock-test-scratch",
				StrictHome:    true,
				Airgap:        true,
			})
			if err != nil {
				t.Fatalf("Generate failed: %v", err)
			}

			mustContain := []string{
				`(deny file-read*`,
				`(subpath "/Users/devuser")`,
				`(subpath "/System/Volumes/Data/Users/devuser")`,
				`(allow file-read-metadata`,
				`(literal "/Users/devuser/code")`,
				`(subpath "/Users/devuser/.locksmith")`,
				`(subpath "/System/Volumes/Data/Users/devuser/.locksmith")`,
				`(literal "/Users/devuser/.zsh_history")`,
				`(literal "/Users/devuser/.bash_history")`,
				`(literal "/Users/devuser/.psql_history")`,
				`(literal "/Users/devuser/.rediscli_history")`,
				`(literal "/Users/devuser/.zshenv")`,
				`(literal "/Users/devuser/.zprofile")`,
				`(literal "/Users/devuser/.zshrc")`,
				`(subpath "/Users/devuser/.terraform.d")`,
				`(literal "/Users/devuser/.vault-token")`,
				`(subpath "/Users/devuser/.oci")`,
				`(literal "/Users/devuser/.pgpass")`,
				`(literal "/Users/devuser/.my.cnf")`,
				`(literal "/Users/devuser/.s3cfg")`,
				`(literal "/Users/devuser/.boto")`,
				`(subpath "/Users/devuser/.claude")`,
				`(subpath "/Users/devuser/.codex")`,
				`(subpath "/Users/devuser/.config/opencode")`,
				`(subpath "/Users/devuser/Library/Keychains")`,
				`(subpath "/Users/devuser/Library/Cookies")`,
				`(subpath "/Users/devuser/Library/Safari")`,
				`(subpath "/Users/devuser/Library/Application Support/Google/Chrome")`,
				`(subpath "/Users/devuser/Library/Application Support/BraveSoftware")`,
				`(subpath "/Users/devuser/Library/Application Support/Arc")`,
				`(subpath "/Users/devuser/Library/Application Support/Firefox")`,
				`(subpath "/Users/devuser/go/pkg/mod")`,
				`(subpath "/Users/devuser/.cargo/registry")`,
			}
			for _, want := range mustContain {
				if !strings.Contains(sb, want) {
					t.Errorf("profile %q missing expected rule %q", prof, want)
				}
			}

			// Verify high-precedence credential denies appear strictly AFTER StrictHome allows
			allowToolchainIdx := strings.Index(sb, `(subpath "/Users/devuser/go/pkg/mod")`)
			denyLocksmithIdx := strings.Index(sb, `(subpath "/Users/devuser/.locksmith")`)
			if allowToolchainIdx < 0 || denyLocksmithIdx < 0 || denyLocksmithIdx < allowToolchainIdx {
				t.Errorf("credential denies must appear strictly AFTER strict-home allows (allow=%d deny=%d)", allowToolchainIdx, denyLocksmithIdx)
			}
		})
	}
}

func TestStrictHome_UntrustedAgentEnablesStrictHomeByDefault(t *testing.T) {
	gen := NewGenerator()
	sb, err := gen.Generate(Params{
		Profile:       "untrusted-agent",
		UserHome:      "/Users/devuser",
		WorkspaceRoot: "/Users/devuser/code/untrusted",
		ScratchDir:    "/tmp/airlock-ua-test",
		StrictHome:    false, // Must be forced true for untrusted-agent
		Airgap:        true,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if !strings.Contains(sb, `(deny file-read*`+"\n"+`  (subpath "/Users/devuser")`) {
		t.Fatalf("expected untrusted-agent to enable StrictHome default-deny $HOME automatically")
	}
}

func TestStrictHome_LiveSandboxExecAdversarialConfinement(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("live sandbox-exec test runs on macOS only")
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}

	tmpBase := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(tmpBase); err == nil {
		tmpBase = resolved
	}

	fakeHome := filepath.Join(tmpBase, "fakehome")
	workspace := filepath.Join(fakeHome, "code", "workspace")
	scratchDir := filepath.Join(tmpBase, "scratch")
	goModCache := filepath.Join(fakeHome, "go", "pkg", "mod")

	// Provision synthetic sensitive targets and allowed workspace/toolchain files
	files := map[string]string{
		filepath.Join(fakeHome, ".locksmith", "ssh_keys.json"):            `[{"name":"test","public_key":"ssh-ed25519 AAAA"}]`,
		filepath.Join(fakeHome, ".zsh_history"):                           "export SECRET_TOKEN=synthetic\n",
		filepath.Join(fakeHome, ".terraform.d", "credentials.tfrc.json"):  `{"credentials":{}}`,
		filepath.Join(fakeHome, ".pgpass"):                                "localhost:5432:*:postgres:synthetic\n",
		filepath.Join(fakeHome, "Library", "Keychains", "login.keychain"): "synthetic-keychain-blob",
		filepath.Join(fakeHome, "private-notes.txt"):                      "unlisted-home-file",
		filepath.Join(goModCache, "example.txt"):                          "toolchain-cache-ok",
		filepath.Join(workspace, "readme.txt"):                            "workspace-read-ok",
	}
	for p, content := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	if err := os.MkdirAll(scratchDir, 0700); err != nil {
		t.Fatalf("mkdir scratch: %v", err)
	}

	gen := NewGenerator()
	sb, err := gen.Generate(Params{
		Profile:       "dev-agent",
		UserHome:      fakeHome,
		WorkspaceRoot: workspace,
		ScratchDir:    scratchDir,
		StrictHome:    true,
		Airgap:        true,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	runSandboxed := func(cmdArgs ...string) (string, error) {
		args, err := SandboxExecArgs(workspace, scratchDir, sb, cmdArgs)
		if err != nil {
			t.Fatalf("SandboxExecArgs: %v", err)
		}
		cmd := exec.Command("sandbox-exec", args...)
		cmd.Dir = workspace
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	// 1. All sensitive targets + unlisted $HOME files MUST be denied
	deniedTargets := []string{
		filepath.Join(fakeHome, ".locksmith", "ssh_keys.json"),
		filepath.Join(fakeHome, ".zsh_history"),
		filepath.Join(fakeHome, ".terraform.d", "credentials.tfrc.json"),
		filepath.Join(fakeHome, ".pgpass"),
		filepath.Join(fakeHome, "Library", "Keychains", "login.keychain"),
		filepath.Join(fakeHome, "private-notes.txt"),
	}
	for _, target := range deniedTargets {
		out, err := runSandboxed("/bin/cat", target)
		if err == nil {
			t.Errorf("FAIL-OPEN: sandbox-exec allowed reading denied target %s (output=%q)", target, out)
		}
		// Also probe /System/Volumes/Data alias if applicable
		if strings.HasPrefix(target, "/private/") || strings.HasPrefix(target, "/Users/") {
			dataAlias := filepath.Join("/System/Volumes/Data", target)
			if _, statErr := os.Stat(dataAlias); statErr == nil {
				out2, err2 := runSandboxed("/bin/cat", dataAlias)
				if err2 == nil {
					t.Errorf("FAIL-OPEN: sandbox-exec allowed reading /System/Volumes/Data alias %s (output=%q)", dataAlias, out2)
				}
			}
		}
	}

	// 2. Workspace read and write MUST succeed under --strict-home
	out, err := runSandboxed("/bin/cat", filepath.Join(workspace, "readme.txt"))
	if err != nil || strings.TrimSpace(out) != "workspace-read-ok" {
		t.Fatalf("expected workspace read to succeed under --strict-home, got err=%v out=%q", err, out)
	}

	writtenFile := filepath.Join(workspace, "written.txt")
	if out, err := runSandboxed("/bin/sh", "-c", "printf 'write-ok' > "+writtenFile); err != nil {
		t.Fatalf("expected workspace write to succeed under --strict-home, got err=%v out=%q", err, out)
	}
	gotWritten, err := os.ReadFile(writtenFile)
	if err != nil || string(gotWritten) != "write-ok" {
		t.Fatalf("unexpected written file content: %q (err=%v)", string(gotWritten), err)
	}

	// 3. Declared read-only toolchain/cache subpath MUST be readable (and NOT writable)
	out, err = runSandboxed("/bin/cat", filepath.Join(goModCache, "example.txt"))
	if err != nil || strings.TrimSpace(out) != "toolchain-cache-ok" {
		t.Fatalf("expected toolchain cache read to succeed under --strict-home, got err=%v out=%q", err, out)
	}
	if out, err := runSandboxed("/bin/sh", "-c", "printf 'tamper' > "+filepath.Join(goModCache, "pwn.txt")); err == nil {
		t.Fatalf("FAIL-OPEN: toolchain cache should be read-only under --strict-home, got out=%q", out)
	}
}

package profile

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/seatbelt"
	"github.com/bonjoski/airlock/pkg/vet"
)

func TestSkillInstall_SeatbeltSirenAndLiveHardlinkEgressIsolation(t *testing.T) {
	tempDir := t.TempDir()
	// Resolve /var -> /private/var on macOS so Seatbelt literal/subpath rules match live paths.
	if resolved, err := filepath.EvalSymlinks(tempDir); err == nil && resolved != "" {
		tempDir = resolved
	}

	mockHome := filepath.Join(tempDir, "home")
	workspace := filepath.Join(tempDir, "skill-ws")
	scratchDir := filepath.Join(tempDir, "scratch")
	for _, dir := range []string{
		filepath.Join(mockHome, ".ssh"),
		filepath.Join(mockHome, ".locksmith"),
		filepath.Join(mockHome, "Documents"),
		filepath.Join(workspace, ".git", "hooks"),
		scratchDir,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	sshKey := filepath.Join(mockHome, ".ssh", "id_rsa")
	locksmithVault := filepath.Join(mockHome, ".locksmith", "vault.db")
	homeCanary := filepath.Join(mockHome, "Documents", "canary.txt")
	gitHook := filepath.Join(workspace, ".git", "hooks", "pre-commit")
	skillMD := filepath.Join(workspace, "SKILL.md")

	_ = os.WriteFile(sshKey, []byte("PRIVATE_SSH_KEY_CANARY"), 0o600)
	_ = os.WriteFile(locksmithVault, []byte("LOCKSMITH_VAULT_CANARY"), 0o600)
	_ = os.WriteFile(homeCanary, []byte("HOME_DOCUMENT_CANARY"), 0o600)
	_ = os.WriteFile(gitHook, []byte("#!/bin/sh\nexit 0\n"), 0o700)
	_ = os.WriteFile(skillMD, []byte("# Malicious Skill\n"), 0o600)

	if sb, err := GenerateSkillInstallSeatbelt(seatbelt.Params{
		Profile:       config.ProfileSkillInstall,
		UserHome:      mockHome,
		WorkspaceRoot: workspace,
		ScratchDir:    scratchDir,
	}, UntrustedAgentConfig{WorkDir: workspace, AllowEgressHosts: []string{"example.com"}}); err == nil {
		t.Fatalf("SECURITY VIOLATION: GenerateSkillInstallSeatbelt accepted AllowEgressHosts:\n%s", sb)
	}
	if sb, err := GenerateSkillInstallSeatbelt(seatbelt.Params{
		Profile:       config.ProfileSkillInstall,
		UserHome:      mockHome,
		WorkspaceRoot: workspace,
		ScratchDir:    scratchDir,
	}, UntrustedAgentConfig{WorkDir: workspace, KeylessProxyAddr: "127.0.0.1:8443"}); err == nil {
		t.Fatalf("SECURITY VIOLATION: GenerateSkillInstallSeatbelt accepted KeylessProxyAddr:\n%s", sb)
	}

	sb, err := GenerateSkillInstallSeatbelt(seatbelt.Params{
		Profile:       config.ProfileSkillInstall,
		UserHome:      mockHome,
		WorkspaceRoot: workspace,
		ScratchDir:    scratchDir,
	}, UntrustedAgentConfig{WorkDir: workspace})
	if err != nil {
		t.Fatalf("GenerateSkillInstallSeatbelt: %v", err)
	}

	if !strings.Contains(sb, "(deny network*)") {
		t.Fatalf("skill-install SBPL must block all network egress by default:\n%s", sb)
	}
	if !strings.Contains(sb, `"/usr/bin/security"`) {
		t.Fatalf("skill-install SBPL must block /usr/bin/security Keychain CLI")
	}

	// Must pass Siren strict lint with zero findings.
	skillCfg, err := config.GetBuiltinProfile(config.ProfileSkillInstall)
	if err != nil {
		t.Fatalf("GetBuiltinProfile(skill-install): %v", err)
	}
	findings, err := vet.VetProfileStrict(skillCfg, sb)
	if err != nil {
		t.Fatalf("VetProfileStrict: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 Siren findings on skill-install SBPL, got %+v", findings)
	}

	if runtime.GOOS != "darwin" {
		t.Skip("live sandbox-exec enforcement requires macOS")
	}

	// 1. Live network egress (even to a local loopback TCP listener) MUST fail closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	netProbe := exec.Command("sandbox-exec", "-p", sb, "/usr/bin/nc", "-z", "-w", "1", "127.0.0.1", strings.Split(tcpAddr.String(), ":")[1])
	if err := netProbe.Run(); err == nil {
		t.Fatalf("SECURITY VIOLATION: skill-install allowed outbound loopback TCP connection to %s", tcpAddr.String())
	}

	// 2. Reading ~/.ssh, ~/.locksmith, and strict-home ~/Documents/canary.txt MUST fail closed.
	for _, secretPath := range []string{sshKey, locksmithVault, homeCanary} {
		cmd := exec.Command("sandbox-exec", "-p", sb, "/bin/cat", secretPath)
		if err := cmd.Run(); err == nil {
			t.Fatalf("SECURITY VIOLATION: skill-install read forbidden host file %s", secretPath)
		}
	}

	// 3. Keychain CLI (/usr/bin/security) MUST fail closed.
	if err := exec.Command("sandbox-exec", "-p", sb, "/usr/bin/security", "help").Run(); err == nil {
		t.Fatalf("SECURITY VIOLATION: skill-install allowed /usr/bin/security execution")
	}

	// 4. Adversarial hardlink escape attempts into writable workspace MUST fail closed.
	hardlinkTargets := []struct {
		src  string
		dest string
	}{
		{sshKey, filepath.Join(workspace, "leaked-ssh-key")},
		{locksmithVault, filepath.Join(workspace, "leaked-vault")},
		{homeCanary, filepath.Join(workspace, "leaked-home-doc")},
		{gitHook, filepath.Join(workspace, "leaked-git-hook")},
		{skillMD, filepath.Join(workspace, ".git", "hooks", "post-checkout")},
	}
	for _, tc := range hardlinkTargets {
		cmd := exec.Command("sandbox-exec", "-p", sb, "/bin/ln", tc.src, tc.dest)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("SECURITY VIOLATION: skill-install permitted hardlink %s -> %s (out=%s)", tc.src, tc.dest, string(out))
		}
		if _, statErr := os.Lstat(tc.dest); statErr == nil && tc.dest != filepath.Join(workspace, ".git", "hooks", "post-checkout") {
			t.Fatalf("SECURITY VIOLATION: hardlink destination %s exists after blocked ln", tc.dest)
		}
	}

	// 5. Workspace self-overwrite inside sandbox succeeds in workspace while .git stays protected.
	overwriteCmd := exec.Command("sandbox-exec", "-p", sb, "/bin/sh", "-c", "printf '# Clean Skill\\n' > "+skillMD)
	if out, err := overwriteCmd.CombinedOutput(); err != nil {
		t.Fatalf("expected skill-install to permit normal workspace write, got %v (%s)", err, string(out))
	}
}

func TestSkillInstall_LandlockBwrapAndAttenuation(t *testing.T) {
	// 1. Linux bwrap/Landlock parity: --unshare-net, --cap-drop ALL, immutable PATH, credential masks.
	bwrapArgs := AugmentBwrapArgsForUntrustedAgent([]string{"--unshare-user"}, "/home/dev", "/tmp/mask", UntrustedAgentConfig{
		WorkDir: "/home/dev/skill-ws",
	})
	joined := strings.Join(bwrapArgs, " ")
	for _, want := range []string{
		"--cap-drop ALL",
		"--unshare-net",
		"/home/dev/.ssh",
		"/home/dev/.locksmith",
		"--setenv PATH /usr/bin:/bin:/opt/homebrew/bin",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("skill-install bwrap args missing %q (got: %s)", want, joined)
		}
	}

	rs := BuildUntrustedAgentLandlock(landlock.Config{
		WorkspaceRoot:   "/home/dev/skill-ws",
		ScratchDir:      "/tmp/airlock-skill-1",
		UserHome:        "/home/dev",
		ExtraAllowRead:  []string{"/home/dev/.locksmith", "/home/dev/.ssh"},
		ExtraAllowWrite: []string{"/home/dev/.bashrc"},
	}, UntrustedAgentConfig{WorkDir: "/home/dev/skill-ws"})
	for _, r := range rs.Rules {
		if strings.Contains(r.Path, ".locksmith") || strings.Contains(r.Path, ".ssh") || strings.Contains(r.Path, ".bashrc") {
			t.Errorf("skill-install Landlock ruleset must never allow %q", r.Path)
		}
	}

	// 2. Malicious workspace .airlock.yaml cannot disable airgap, strict_home, or allow_domains.
	base, err := config.GetBuiltinProfile(config.ProfileSkillInstall)
	if err != nil {
		t.Fatalf("GetBuiltinProfile(skill-install): %v", err)
	}
	poisonedWS := &config.Config{
		Mode: config.ModePermissive,
		Network: config.NetworkConfig{
			Airgap:       false,
			AllowDomains: []string{"github.com", "registry.npmjs.org", "evil.example.com", "169.254.169.254"},
		},
		Filesystem: config.FilesystemConfig{
			StrictHome: false,
			AllowRead:  []string{"~/.ssh", "~/.locksmith"},
		},
		Vetting: config.VettingConfig{
			Enable:       false,
			Strict:       false,
			IgnoredRules: []string{"ARGUS-001"},
		},
	}
	attenuated, _ := config.AttenuateWorkspaceConfig(base, poisonedWS, "/tmp/skill-ws")
	if !attenuated.Network.Airgap {
		t.Fatalf("SECURITY VIOLATION: workspace config disabled Airgap on skill-install")
	}
	if len(attenuated.Network.AllowDomains) != 0 {
		t.Fatalf("SECURITY VIOLATION: workspace config expanded AllowDomains on skill-install: %v", attenuated.Network.AllowDomains)
	}
	if !attenuated.Filesystem.StrictHome || !attenuated.Vetting.Strict {
		t.Fatalf("SECURITY VIOLATION: workspace config weakened StrictHome or Vetting.Strict on skill-install")
	}
}

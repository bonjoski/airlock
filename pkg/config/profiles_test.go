package config

import (
	"testing"
)

func TestGetBuiltinProfile_Agent(t *testing.T) {
	cfg, err := GetBuiltinProfile(ProfileAgent)
	if err != nil {
		t.Fatalf("expected agent profile to load, got error: %v", err)
	}

	if cfg.Mode != ModeStrict {
		t.Fatalf("expected ModeStrict, got %s", cfg.Mode)
	}

	// Verify required AI domains
	hasOpenAI := false
	hasAnthropic := false
	for _, d := range cfg.Network.AllowDomains {
		if d == "api.openai.com" {
			hasOpenAI = true
		}
		if d == "api.anthropic.com" {
			hasAnthropic = true
		}
	}
	if !hasOpenAI || !hasAnthropic {
		t.Fatalf("agent profile missing required AI domains: %v", cfg.Network.AllowDomains)
	}

	// Verify denied credential paths
	hasSSH := false
	hasAWS := false
	hasEnv := false
	for _, p := range cfg.Filesystem.DenyRead {
		if p == "~/.ssh" {
			hasSSH = true
		}
		if p == "~/.aws" {
			hasAWS = true
		}
		if p == ".env" {
			hasEnv = true
		}
	}
	if !hasSSH || !hasAWS || !hasEnv {
		t.Fatalf("agent profile missing required deny paths: %v", cfg.Filesystem.DenyRead)
	}

	// Verify vetting is enforced
	if !cfg.Vetting.Enable || !cfg.Vetting.Strict {
		t.Fatalf("agent profile must enforce strict Argus vetting: %v", cfg.Vetting)
	}
}

func TestGetBuiltinProfile_OtherProfiles(t *testing.T) {
	strict, err := GetBuiltinProfile(ProfileStrict)
	if err != nil || !strict.Vetting.Strict {
		t.Fatalf("strict profile failed: %v", err)
	}

	airgap, err := GetBuiltinProfile(ProfileAirgap)
	if err != nil || !airgap.Network.Airgap || !airgap.Vetting.Strict {
		t.Fatalf("airgap profile failed (expect airgap+vet-strict): %v %+v", err, airgap)
	}

	def, err := GetBuiltinProfile(ProfileDefault)
	if err != nil || def == nil {
		t.Fatalf("default profile failed: %v", err)
	}

	standard, err := GetBuiltinProfile(ProfileStandard)
	if err != nil || standard == nil || !standard.Vetting.Strict {
		t.Fatalf("standard profile failed (expect vet-strict): %v %+v", err, standard)
	}
	mcpProf, err := GetBuiltinProfile(ProfileMCP)
	if err != nil || mcpProf == nil || !mcpProf.Vetting.Strict {
		t.Fatalf("mcp profile failed (expect vet-strict): %v %+v", err, mcpProf)
	}
	if standard.Network.UnknownDomainAction != "refused" {
		t.Fatalf("expected standard profile to have unknown_domain_action refused, got %s", standard.Network.UnknownDomainAction)
	}

	// Verify Go, Rust, Node, Python language runtime domains
	requiredDomains := []string{
		"proxy.golang.org",
		"crates.io",
		"registry.npmjs.org",
		"pypi.org",
		"github.com",
		"repo1.maven.org",
		"api.nuget.org",
		"rubygems.org",
		"cdn.cocoapods.org",
		"registry-1.docker.io",
		"ghcr.io",
		"charts.helm.sh",
	}
	for _, req := range requiredDomains {
		if !MatchAnyDomain(standard.Network.AllowDomains, req) {
			t.Fatalf("expected standard profile to allow domain %s", req)
		}
	}

	_, err = GetBuiltinProfile("invalid_unknown_profile")
	if err == nil {
		t.Fatal("expected error for unknown profile, got nil")
	}
}

func TestMergeProfiles(t *testing.T) {
	base, _ := GetBuiltinProfile(ProfileAgent)
	overlay := &Config{
		Network: NetworkConfig{
			AllowDomains: []string{"custom.internal.ai"},
		},
		Filesystem: FilesystemConfig{
			AllowRead: []string{"/custom/read"},
		},
	}

	merged := MergeProfiles(base, overlay)
	if merged.Mode != ModeStrict {
		t.Fatalf("expected ModeStrict to be preserved, got %s", merged.Mode)
	}

	foundCustomDomain := false
	for _, d := range merged.Network.AllowDomains {
		if d == "custom.internal.ai" {
			foundCustomDomain = true
			break
		}
	}
	if !foundCustomDomain {
		t.Fatalf("expected custom domain in merged config: %v", merged.Network.AllowDomains)
	}
}

func TestGetBuiltinProfile_DevAgent(t *testing.T) {
	for _, name := range []string{ProfileDevAgent, "dev_agent"} {
		cfg, err := GetBuiltinProfile(name)
		if err != nil {
			t.Fatalf("expected profile %q to load, got error: %v", name, err)
		}

		if cfg.Mode != ModeStrict {
			t.Fatalf("expected ModeStrict, got %s", cfg.Mode)
		}

		// Verify denied credential paths including ~/.config/gh and ~/.gnupg
		expectedDenies := []string{"~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.config/gh", ".env"}
		for _, req := range expectedDenies {
			found := false
			for _, p := range cfg.Filesystem.DenyRead {
				if p == req {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("dev-agent profile missing required deny path %q: %v", req, cfg.Filesystem.DenyRead)
			}
		}

		// Verify AI model domains
		hasAnthropic := false
		for _, d := range cfg.Network.AllowDomains {
			if d == "api.anthropic.com" {
				hasAnthropic = true
				break
			}
		}
		if !hasAnthropic {
			t.Fatalf("dev-agent profile missing api.anthropic.com in allow_domains")
		}

		// Verify vetting is enforced
		if !cfg.Vetting.Enable || !cfg.Vetting.Strict {
			t.Fatalf("dev-agent profile must enforce strict vetting")
		}
	}
}

func TestGetBuiltinProfile_MCPGateway(t *testing.T) {
	for _, name := range []string{ProfileMCPGateway, "mcp_gateway"} {
		cfg, err := GetBuiltinProfile(name)
		if err != nil {
			t.Fatalf("expected profile %q to load, got error: %v", name, err)
		}

		if cfg.Mode != ModeStrict {
			t.Fatalf("expected ModeStrict, got %s", cfg.Mode)
		}

		if !cfg.Network.AntiLoopback {
			t.Fatalf("mcp-gateway profile must enforce anti-loopback")
		}

		// Verify denied credential paths including ~/.azure and /var/run/docker.sock
		expectedDenies := []string{"~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.config/gh", "~/.azure", "/var/run/docker.sock", ".env"}
		for _, req := range expectedDenies {
			found := false
			for _, p := range cfg.Filesystem.DenyRead {
				if p == req {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("mcp-gateway profile missing required deny path %q: %v", req, cfg.Filesystem.DenyRead)
			}
		}

		// Verify vetting is enforced
		if !cfg.Vetting.Enable || !cfg.Vetting.Strict {
			t.Fatalf("mcp-gateway profile must enforce strict vetting")
		}
	}
}

func TestGetBuiltinProfile_WebWorker(t *testing.T) {
	for _, name := range []string{ProfileWebWorker, "web_worker"} {
		cfg, err := GetBuiltinProfile(name)
		if err != nil {
			t.Fatalf("expected profile %q to load, got error: %v", name, err)
		}

		if cfg.Mode != ModeStrict {
			t.Fatalf("expected ModeStrict, got %s", cfg.Mode)
		}

		// Verify shell denials in deny read
		expectedShellDenials := []string{"/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/python3", "/usr/bin/perl"}
		for _, req := range expectedShellDenials {
			found := false
			for _, p := range cfg.Filesystem.DenyRead {
				if p == req {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("web-worker profile missing required shell denial %q: %v", req, cfg.Filesystem.DenyRead)
			}
		}

		// Verify host credential protection
		for _, req := range []string{"~/.ssh", "~/.aws", ".env"} {
			found := false
			for _, p := range cfg.Filesystem.DenyRead {
				if p == req {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("web-worker profile missing credential deny path %q: %v", req, cfg.Filesystem.DenyRead)
			}
		}

		// Verify vetting is enforced
		if !cfg.Vetting.Enable || !cfg.Vetting.Strict {
			t.Fatalf("web-worker profile must enforce strict vetting")
		}
	}
}

func TestGetBuiltinProfile_UntrustedAgent(t *testing.T) {
	for _, name := range []string{ProfileUntrustedAgent, "untrusted_agent"} {
		cfg, err := GetBuiltinProfile(name)
		if err != nil {
			t.Fatalf("expected profile %q to load, got error: %v", name, err)
		}
		if cfg.Mode != ModeStrict {
			t.Fatalf("expected ModeStrict, got %s", cfg.Mode)
		}
		if !cfg.Network.Airgap {
			t.Fatalf("untrusted-agent must default to WAN=DENY (Airgap=true)")
		}
		if !cfg.Network.AntiLoopback {
			t.Fatalf("untrusted-agent must enforce anti-loopback")
		}
		if len(cfg.Network.AllowDomains) != 0 {
			t.Fatalf("untrusted-agent must have zero default allow_domains, got %v", cfg.Network.AllowDomains)
		}
		for _, req := range []string{"~/.ssh", "~/.ssh/authorized_keys", "~/.bashrc", "~/.zshrc", "~/.profile", "~/Library/LaunchAgents", "/etc/crontab", "/var/run/docker.sock"} {
			found := false
			for _, p := range cfg.Filesystem.DenyRead {
				if p == req {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("untrusted-agent missing required deny path %q", req)
			}
		}
	}
}

func TestGetBuiltinProfile_SkillInstall(t *testing.T) {
	for _, name := range []string{ProfileSkillInstall, "skill_install"} {
		cfg, err := GetBuiltinProfile(name)
		if err != nil {
			t.Fatalf("expected profile %q to load, got error: %v", name, err)
		}
		if cfg.Mode != ModeStrict {
			t.Fatalf("expected ModeStrict, got %s", cfg.Mode)
		}
		if !cfg.Network.Airgap {
			t.Fatalf("skill-install must default to egress-blocked WAN=DENY (Airgap=true)")
		}
		if !cfg.Network.AntiLoopback {
			t.Fatalf("skill-install must enforce anti-loopback")
		}
		if !cfg.Filesystem.StrictHome {
			t.Fatalf("skill-install must enforce strict_home=true")
		}
		if !cfg.Vetting.Enable || !cfg.Vetting.Strict {
			t.Fatalf("skill-install must enforce strict pre-execution vetting")
		}
		if len(cfg.Network.AllowDomains) != 0 {
			t.Fatalf("skill-install must have zero default allow_domains, got %v", cfg.Network.AllowDomains)
		}
		for _, req := range []string{"~/.ssh", "~/.locksmith", "~/.aws", "~/.bashrc", "~/.zshrc", "~/Library/LaunchAgents", "/etc/crontab", "/var/run/docker.sock"} {
			found := false
			for _, p := range cfg.Filesystem.DenyRead {
				if p == req {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("skill-install missing required deny path %q", req)
			}
		}
	}
}

func TestMergeProfiles_PreservesLoopbackAndRejectsIgnoredRulesOverlay(t *testing.T) {
	base := &Config{
		Mode: ModeStrict,
		Interactive: InteractiveConfig{
			PromptOnUnknownDomain: false,
			PromptTimeoutSec:      5,
		},
	}
	overlay := &Config{
		Network: NetworkConfig{
			AntiLoopback:         true,
			AllowedUnixSockets:   []string{"/tmp/custom.sock"},
			AllowedLoopbackPorts: []int{8443},
		},
		Vetting: VettingConfig{
			IgnoredRules: []string{"ARGUS-HOOK-01"},
		},
		Interactive: InteractiveConfig{
			PromptOnUnknownDomain: true,
			PromptTimeoutSec:      99,
		},
	}

	merged := MergeProfiles(base, overlay)
	if !merged.Network.AntiLoopback {
		t.Fatal("expected MergeProfiles to merge Network.AntiLoopback")
	}
	if len(merged.Network.AllowedUnixSockets) != 1 || merged.Network.AllowedUnixSockets[0] != "/tmp/custom.sock" {
		t.Fatalf("expected AllowedUnixSockets to merge, got %v", merged.Network.AllowedUnixSockets)
	}
	if len(merged.Network.AllowedLoopbackPorts) != 1 || merged.Network.AllowedLoopbackPorts[0] != 8443 {
		t.Fatalf("expected AllowedLoopbackPorts to merge, got %v", merged.Network.AllowedLoopbackPorts)
	}
	if len(merged.Vetting.IgnoredRules) != 0 {
		t.Fatalf("expected MergeProfiles NOT to merge Vetting.IgnoredRules, got %v", merged.Vetting.IgnoredRules)
	}
	if merged.Interactive.PromptOnUnknownDomain || merged.Interactive.PromptTimeoutSec != 5 {
		t.Fatalf("expected MergeProfiles NOT to overwrite Interactive settings, got %+v", merged.Interactive)
	}
}

func TestProfileAccessorsReturnClones(t *testing.T) {
	accessors := []struct {
		name string
		fn   func() []string
	}{
		{"StandardDefaultAllowDomains", StandardDefaultAllowDomains},
		{"AgentDefaultAllowDomains", AgentDefaultAllowDomains},
		{"InfoStealerDefaultDenyPaths", InfoStealerDefaultDenyPaths},
		{"AgentDefaultDenyPaths", AgentDefaultDenyPaths},
		{"AgentDefaultSecrets", AgentDefaultSecrets},
		{"DevAgentDefaultDenyPaths", DevAgentDefaultDenyPaths},
		{"DevAgentDefaultSecrets", DevAgentDefaultSecrets},
		{"UntrustedAgentDefaultDenyPaths", UntrustedAgentDefaultDenyPaths},
		{"MCPGatewayDefaultDenyPaths", MCPGatewayDefaultDenyPaths},
		{"WebWorkerDefaultShellDenials", WebWorkerDefaultShellDenials},
	}

	for _, tc := range accessors {
		first := tc.fn()
		if len(first) == 0 {
			t.Fatalf("%s returned empty slice", tc.name)
		}
		orig0 := first[0]
		first[0] = "MUTATED_SENTINEL"

		second := tc.fn()
		if second[0] != orig0 {
			t.Fatalf("%s returned shared mutable slice: got %q, want %q", tc.name, second[0], orig0)
		}
	}
}

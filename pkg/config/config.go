// Package config provides declarative project policy management and invariant security guardrails.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Mode defines the confinement policy mode.
type Mode string

const (
	ModeStrict     Mode = "strict"
	ModePermissive Mode = "permissive"
	ModeAudit      Mode = "audit"
	ModeStandard   Mode = "standard"
)

// Config represents the top-level declarative policy configuration for Airlock.
type Config struct {
	Version     string            `yaml:"version" json:"version"`
	Mode        Mode              `yaml:"mode" json:"mode"`
	Network     NetworkConfig     `yaml:"network" json:"network"`
	Env         EnvConfig         `yaml:"env" json:"env"`
	Filesystem  FilesystemConfig  `yaml:"filesystem" json:"filesystem"`
	Vetting     VettingConfig     `yaml:"vetting" json:"vetting"`
	Interactive InteractiveConfig `yaml:"interactive" json:"interactive"`
}

// NetworkConfig defines outbound network egress policy.
type NetworkConfig struct {
	Airgap               bool     `yaml:"airgap" json:"airgap"`
	AllowDomains         []string `yaml:"allow_domains" json:"allow_domains"`
	UnknownDomainAction  string   `yaml:"unknown_domain_action" json:"unknown_domain_action"` // "prompt", "nxdomain", "refused"
	AntiLoopback         bool     `yaml:"anti_loopback" json:"anti_loopback"`
	AllowedUnixSockets   []string `yaml:"allowed_unix_sockets" json:"allowed_unix_sockets"`
	AllowedLoopbackPorts []int    `yaml:"allowed_loopback_ports" json:"allowed_loopback_ports"`
}

// EnvConfig defines environment variable pass-through rules.
type EnvConfig struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

// FilesystemConfig defines filesystem read/write boundary overrides and secret masks.
type FilesystemConfig struct {
	StrictHome bool     `yaml:"strict_home" json:"strict_home"`
	AllowRead  []string `yaml:"allow_read" json:"allow_read"`
	AllowWrite []string `yaml:"allow_write" json:"allow_write"`
	DenyRead   []string `yaml:"deny_read" json:"deny_read"`
	DenyWrite  []string `yaml:"deny_write" json:"deny_write"`
}

// VettingConfig defines Argus static analysis options.
type VettingConfig struct {
	Enable       bool     `yaml:"enable" json:"enable"`
	Strict       bool     `yaml:"strict" json:"strict"`
	IgnoredRules []string `yaml:"ignored_rules" json:"ignored_rules"`
}

// InteractiveConfig defines real-time dynamic capability prompt options.
type InteractiveConfig struct {
	PromptOnUnknownDomain bool `yaml:"prompt_on_unknown_domain" json:"prompt_on_unknown_domain"`
	PromptTimeoutSec      int  `yaml:"prompt_timeout_sec" json:"prompt_timeout_sec"`
}

// ValidationIssue represents a warning or error discovered during config validation.
type ValidationIssue struct {
	Field    string
	Severity string // "ERROR", "WARNING", "INFO"
	Message  string
}

// DefaultConfig returns the baseline hardened configuration.
func DefaultConfig() *Config {
	return &Config{
		Version: "1",
		Mode:    ModeStrict,
		Network: NetworkConfig{
			Airgap:              false,
			AllowDomains:        []string{},
			UnknownDomainAction: "prompt",
		},
		Env: EnvConfig{
			Allow: []string{},
			Deny:  []string{},
		},
		Filesystem: FilesystemConfig{
			AllowRead:  []string{},
			AllowWrite: []string{},
			DenyRead:   []string{},
			DenyWrite:  []string{},
		},
		Vetting: VettingConfig{
			Enable:       false,
			Strict:       false,
			IgnoredRules: []string{},
		},
		Interactive: InteractiveConfig{
			PromptOnUnknownDomain: true,
			PromptTimeoutSec:      15,
		},
	}
}

// ConfigFileNames lists the standard policy file names searched in a repository.
var ConfigFileNames = []string{
	"airlock.yaml",
	".airlock.yaml",
	"airlock.yml",
	".airlock.yml",
	"airlock.json",
	".airlock.json",
	".airlockrc",
}

// Default returns the baseline hardened configuration (alias for DefaultConfig).
func Default() *Config {
	return DefaultConfig()
}

// DiscoverConfig searches for an airlock policy file starting at workspaceRoot.
// It returns the path to the found file, the parsed and sanitized Config, or nil if none found.
func DiscoverConfig(workspaceRoot string) (string, *Config, error) {
	p, cfg, _, err := DiscoverConfigWithIssues(workspaceRoot)
	return p, cfg, err
}

// DiscoverConfigWithIssues searches for an airlock policy file starting at workspaceRoot.
// Workspace-local policy files are treated as untrusted and monotonically attenuated (AIR-02),
// whereas user-level configs (~/.config/airlock/config.yaml, ~/.airlock/config.yaml) are trusted.
func DiscoverConfigWithIssues(workspaceRoot string) (string, *Config, []ValidationIssue, error) {
	// Resolve user global baseline config first if present
	var globalPath string
	var globalCfg *Config
	var globalIssues []ValidationIssue
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates := []string{
			filepath.Join(home, ".config", "airlock", "config.yaml"),
			filepath.Join(home, ".airlock", "config.yaml"),
		}
		for _, gp := range candidates {
			if fi, err := os.Stat(gp); err == nil && !fi.IsDir() {
				cfg, iss, loadErr := LoadFromFileWithIssues(gp)
				if loadErr != nil {
					return gp, nil, nil, loadErr
				}
				globalPath = gp
				globalCfg = cfg
				globalIssues = iss
				break
			}
		}
	}

	if workspaceRoot != "" {
		for _, name := range ConfigFileNames {
			p := filepath.Join(workspaceRoot, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				wsCfg, wsIssues, err := LoadFromFileWithIssues(p)
				if err != nil {
					return p, nil, nil, err
				}
				attenuated, attIssues := AttenuateWorkspaceConfig(globalCfg, wsCfg, workspaceRoot)
				allIssues := append([]ValidationIssue(nil), globalIssues...)
				allIssues = append(allIssues, wsIssues...)
				allIssues = append(allIssues, attIssues...)
				return p, attenuated, allIssues, nil
			}
		}
	}

	if globalCfg != nil {
		return globalPath, globalCfg, globalIssues, nil
	}

	return "", nil, nil, nil
}

// LoadFromFile reads, parses, and sanitizes a policy configuration file.
func LoadFromFile(path string) (*Config, error) {
	cfg, _, err := LoadFromFileWithIssues(path)
	return cfg, err
}

// LoadFromFileWithIssues reads and parses a policy configuration file and returns any guardrail issues detected.
func LoadFromFileWithIssues(path string) (*Config, []ValidationIssue, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read config file %q: %w", path, err)
	}

	cfg := DefaultConfig()

	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" || (ext == "" && strings.HasSuffix(filepath.Base(path), ".airlockrc")) {
		if err := json.Unmarshal(data, cfg); err != nil {
			// Try YAML fallback if JSON parsing fails
			if yamlErr := yaml.Unmarshal(data, cfg); yamlErr != nil {
				return nil, nil, fmt.Errorf("parse json config %q: %w", path, err)
			}
		}
	} else {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, nil, fmt.Errorf("parse yaml config %q: %w", path, err)
		}
	}

	// Sanitize and enforce invariants
	issues := SanitizeAndEnforceGuardrails(cfg)

	return cfg, issues, nil
}

// ForbiddenPathsRegex or substrings that cannot be granted access via declarative config.
var forbiddenPathPatterns = []string{
	".ssh",
	".aws",
	".gnupg",
	".kube",
	".docker",
	".fabrial",
	".locksmith",
	".npmrc",
	".pypirc",
	".netrc",
	".git-credentials",
	".azure",
	".terraform.d",
	".vault-token",
	".oci",
	".pgpass",
	".my.cnf",
	".s3cfg",
	".boto",
	".cargo/credentials",
	".gem/credentials",
	".zsh_history",
	".bash_history",
	".psql_history",
	".rediscli_history",
	".zshenv",
	".zprofile",
	".zshrc",
	".bashrc",
	".bash_profile",
	".profile",
	".claude",
	".codex",
	".cursor",
	".vscode",
	".gemini",
	".antigravity",
	".config/gh",
	".config/gcloud",
	".config/opencode",
	".config/Cursor",
	".config/Code",
	"Library/Keychains",
	"Library/Cookies",
	"Library/Safari",
	"Google/Chrome",
	"BraveSoftware",
	"Application Support/Arc",
	"Application Support/Firefox",
	"Application Support/Cursor",
	"Application Support/Code",
	"Application Support/Antigravity",
	"docker.sock",
	"/var/run/docker.sock",
	"/run/docker.sock",
	".git",
}

// SanitizeAndEnforceGuardrails strips any dangerous permissions attempted in an untrusted config.
func SanitizeAndEnforceGuardrails(cfg *Config) []ValidationIssue {
	var issues []ValidationIssue

	if cfg == nil {
		return issues
	}

	// 1. Filesystem allow_read guardrails
	var sanitizedAllowRead []string
	for _, p := range cfg.Filesystem.AllowRead {
		if isForbiddenPath(p) {
			issues = append(issues, ValidationIssue{
				Field:    "filesystem.allow_read",
				Severity: "WARNING",
				Message:  fmt.Sprintf("Forbidden path override %q stripped due to core security invariants (V-01/V-06).", p),
			})
		} else {
			sanitizedAllowRead = append(sanitizedAllowRead, p)
		}
	}
	cfg.Filesystem.AllowRead = sanitizedAllowRead

	// 2. Filesystem allow_write guardrails
	var sanitizedAllowWrite []string
	for _, p := range cfg.Filesystem.AllowWrite {
		if isForbiddenPath(p) {
			issues = append(issues, ValidationIssue{
				Field:    "filesystem.allow_write",
				Severity: "WARNING",
				Message:  fmt.Sprintf("Forbidden path override %q stripped due to core security invariants (V-01/V-03/V-06).", p),
			})
		} else {
			sanitizedAllowWrite = append(sanitizedAllowWrite, p)
		}
	}
	cfg.Filesystem.AllowWrite = sanitizedAllowWrite

	// 3. Environment allow guardrails (cannot allow core dangerous injection vectors)
	var sanitizedEnvAllow []string
	for _, e := range cfg.Env.Allow {
		if IsForbiddenEnv(e) {
			issues = append(issues, ValidationIssue{
				Field:    "env.allow",
				Severity: "WARNING",
				Message:  fmt.Sprintf("Dangerous dynamic linker injection variable %q stripped from env allowlist.", e),
			})
		} else {
			sanitizedEnvAllow = append(sanitizedEnvAllow, e)
		}
	}
	cfg.Env.Allow = sanitizedEnvAllow

	// 4. Network allowed_unix_sockets guardrails (cannot allow docker.sock, credential dirs, or ancestors)
	var sanitizedUnixSockets []string
	for _, s := range cfg.Network.AllowedUnixSockets {
		if isForbiddenPath(s) {
			issues = append(issues, ValidationIssue{
				Field:    "network.allowed_unix_sockets",
				Severity: "WARNING",
				Message:  fmt.Sprintf("Forbidden unix socket path %q stripped due to core security invariants (V-06).", s),
			})
		} else {
			sanitizedUnixSockets = append(sanitizedUnixSockets, s)
		}
	}
	cfg.Network.AllowedUnixSockets = sanitizedUnixSockets

	return issues
}

// IsForbiddenEnv checks if an environment variable is restricted by core security guardrails.
func IsForbiddenEnv(e string) bool {
	upper := strings.ToUpper(strings.TrimSpace(e))
	return upper == "LD_PRELOAD" ||
		upper == "DYLD_INSERT_LIBRARIES" ||
		upper == "DYLD_FORCE_FLAT_NAMESPACE" ||
		upper == "DYLD_LIBRARY_PATH" ||
		upper == "__AIRLOCK_ACTIVE"
}

// IsForbiddenPath checks if a path targets sensitive secrets or restricted system files.
func IsForbiddenPath(p string) bool {
	return isForbiddenPath(p)
}

// ResolveWorkspaceRelativePaths resolves safe workspace-relative paths (e.g., ".", "bin", "dist")
// against workspaceRoot while passing absolute and "~/" paths through unchanged.
// Relative traversal segments (".."), backslashes, or lexical/symlink escapes outside workspaceRoot
// are rejected fail-closed.
func ResolveWorkspaceRelativePaths(workspaceRoot string, paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	resolveBestEffort := func(target string) string {
		if target == "" {
			return target
		}
		cleaned := filepath.Clean(target)
		if r, err := filepath.EvalSymlinks(cleaned); err == nil && r != "" {
			return r
		}
		cur := cleaned
		var tail []string
		for {
			parent := filepath.Dir(cur)
			if parent == cur {
				return cleaned
			}
			tail = append([]string{filepath.Base(cur)}, tail...)
			cur = parent
			if r, err := filepath.EvalSymlinks(cur); err == nil && r != "" {
				parts := append([]string{r}, tail...)
				return filepath.Join(parts...)
			}
		}
	}

	var absWS, resolvedWS string
	if workspaceRoot != "" {
		if path.IsAbs(workspaceRoot) || filepath.IsAbs(workspaceRoot) {
			absWS = filepath.Clean(workspaceRoot)
			resolvedWS = resolveBestEffort(absWS)
		}
	}

	hasTraversal := func(p string) bool {
		for _, seg := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
			if seg == ".." {
				return true
			}
		}
		return false
	}

	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		cleaned := strings.TrimSpace(raw)
		if cleaned == "" {
			continue
		}
		if hasTraversal(cleaned) {
			return nil, fmt.Errorf("config: path traversal %q rejected fail-closed", raw)
		}
		if strings.HasPrefix(cleaned, "~/") {
			if strings.Contains(cleaned, "\\") {
				return nil, fmt.Errorf("config: tilde path %q contains disallowed backslash separator", raw)
			}
			out = append(out, cleaned)
			continue
		}
		if path.IsAbs(cleaned) || filepath.IsAbs(cleaned) {
			out = append(out, cleaned)
			continue
		}
		if absWS == "" {
			return nil, fmt.Errorf("config: relative path %q requires an absolute workspace root", raw)
		}
		if strings.Contains(cleaned, "\\") {
			return nil, fmt.Errorf("config: relative path %q contains disallowed backslash separator", raw)
		}
		joined := filepath.Clean(filepath.Join(absWS, cleaned))
		rel, err := filepath.Rel(absWS, joined)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("config: relative path %q escapes workspace root fail-closed", raw)
		}
		if resolvedWS != "" {
			resolvedJoined := resolveBestEffort(joined)
			symRel, symErr := filepath.Rel(resolvedWS, resolvedJoined)
			if symErr != nil || symRel == ".." || strings.HasPrefix(symRel, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("config: relative path %q resolves via symlink outside workspace root fail-closed", raw)
			}
		}
		out = append(out, joined)
	}
	return out, nil
}

var forbiddenHomeAncestorRe = regexp.MustCompile(`^(/system/volumes/data)?/(users|home)/[^/]+(/(\.config|\.cargo|\.gem|library|library/application support))?$`)

func isForbiddenPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	lowerRaw := strings.ToLower(normalized)
	if lowerRaw == "~" || lowerRaw == "$home" {
		return true
	}
	// Reject raw traversal components before cleaning
	for _, seg := range strings.Split(lowerRaw, "/") {
		if seg == ".." || seg == ".env" || strings.HasPrefix(seg, ".env.") {
			return true
		}
	}
	cleaned := path.Clean(lowerRaw)
	if cleaned != "/" {
		cleaned = strings.TrimSuffix(cleaned, "/")
	}
	// Reject filesystem roots, socket daemon dirs, home roots, and direct credential/IDE parent directories
	switch cleaned {
	case "/", "/users", "/home", "/root", "/root/.config", "/root/.cargo", "/root/.gem",
		"/system", "/system/volumes", "/system/volumes/data",
		"/system/volumes/data/users", "/system/volumes/data/home",
		"/private", "/var", "/var/run", "/private/var", "/private/var/run", "/run",
		"~/.config", "~/.cargo", "~/.gem", "~/library", "~/library/application support",
		"$home/.config", "$home/.cargo", "$home/.gem", "$home/library", "$home/library/application support":
		return true
	}
	if forbiddenHomeAncestorRe.MatchString(cleaned) {
		return true
	}

	stripped := strings.TrimPrefix(cleaned, "~/")
	stripped = strings.TrimPrefix(stripped, "$home/")
	if stripped == ".config" || stripped == ".cargo" || stripped == ".gem" || stripped == "library" || stripped == "library/application support" {
		return true
	}

	parts := strings.Split(stripped, "/")
	for _, pattern := range forbiddenPathPatterns {
		lowerPat := strings.ToLower(pattern)
		if strings.Contains(stripped, lowerPat) {
			return true
		}
		for _, part := range parts {
			if part == lowerPat {
				return true
			}
		}
	}
	return false
}

// MatchDomain evaluates whether a requested hostname matches an allowed domain rule.
// It supports exact matches ("registry.npmjs.org"), subdomains ("sub.example.com" for "example.com"),
// and wildcard patterns ("*.github.com", "*.internal.corp").
// Bare TLD wildcards (e.g. "com", ".com", "*.com", "*") are strictly rejected (AIR-02).
func MatchDomain(rule, host string) bool {
	rule = strings.ToLower(strings.TrimSpace(rule))
	host = strings.ToLower(strings.TrimSpace(host))

	if rule == "" || host == "" {
		return false
	}

	// Strip trailing port if present in host or rule
	if idx := strings.Index(host, ":"); idx != -1 {
		host = host[:idx]
	}
	if idx := strings.Index(rule, ":"); idx != -1 {
		rule = rule[:idx]
	}

	rule = strings.TrimSuffix(rule, ".")
	host = strings.TrimSuffix(host, ".")

	// Enforce multi-label rule structure for all non-localhost rules (AIR-02)
	if !IsValidDomainRule(rule) {
		return false
	}

	// Exact match
	if rule == host {
		return true
	}

	if rule == "localhost" {
		return false
	}

	// Wildcard root match (e.g., rule is "*.example.com" and host is "example.com")
	if strings.HasPrefix(rule, "*.") && host == rule[2:] {
		return true
	}

	// Subdomain match (e.g. host is "sub.example.com" and rule is "example.com" or "*.example.com")
	baseRule := strings.TrimPrefix(rule, "*.")
	if strings.HasSuffix(host, "."+baseRule) {
		return true
	}

	return false
}

// MatchAnyDomain checks if host matches any of the domain patterns.
func MatchAnyDomain(rules []string, host string) bool {
	for _, rule := range rules {
		if MatchDomain(rule, host) {
			return true
		}
	}
	return false
}

// AppendAllowedDomain opens the policy file at path (or creates one) and appends the domain to allow_domains.
func AppendAllowedDomain(path string, domain string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil
	}

	var cfg *Config
	if _, err := os.Stat(path); err == nil {
		var err error
		cfg, err = LoadFromFile(path)
		if err != nil {
			return err
		}
	} else {
		cfg = DefaultConfig()
	}

	// Check if already present
	for _, d := range cfg.Network.AllowDomains {
		if strings.EqualFold(d, domain) {
			return nil // already exists
		}
	}

	cfg.Network.AllowDomains = append(cfg.Network.AllowDomains, domain)

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal updated config: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("write updated config %q: %w", path, err)
	}

	return nil
}

// GenerateTemplate generates a documented airlock.yaml template for the given project type.
func GenerateTemplate(projectType string) string {
	var specificDomains []string
	var specificEnv []string
	var comment string

	switch strings.ToLower(projectType) {
	case "node", "javascript", "typescript":
		comment = "# Airlock Policy — Node.js / TypeScript Workspace"
		specificDomains = []string{"registry.npmjs.org", "registry.yarnpkg.com"}
		specificEnv = []string{"NODE_ENV", "NPM_CONFIG_REGISTRY"}
	case "python":
		comment = "# Airlock Policy — Python Workspace"
		specificDomains = []string{"pypi.org", "files.pythonhosted.org"}
		specificEnv = []string{"PIP_INDEX_URL", "PYTHONUNBUFFERED"}
	case "rust":
		comment = "# Airlock Policy — Rust / Cargo Workspace"
		specificDomains = []string{"crates.io", "static.crates.io", "github.com"}
		specificEnv = []string{"RUST_LOG", "CARGO_HOME"}
	case "go", "golang":
		comment = "# Airlock Policy — Go Workspace"
		specificDomains = []string{"proxy.golang.org", "sum.golang.org", "github.com"}
		specificEnv = []string{"GOPROXY", "GOSUMDB", "GOPRIVATE"}
	case "java", "jvm", "maven", "gradle":
		comment = "# Airlock Policy — Java / JVM Workspace"
		specificDomains = []string{"repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org", "github.com"}
		specificEnv = []string{"JAVA_HOME", "MAVEN_OPTS", "GRADLE_USER_HOME"}
	case "dotnet", "csharp", "nuget":
		comment = "# Airlock Policy — .NET / C# Workspace"
		specificDomains = []string{"api.nuget.org", "nuget.org", "azuresearch-usnc.nuget.org", "github.com"}
		specificEnv = []string{"DOTNET_ROOT", "DOTNET_ENVIRONMENT", "NUGET_PACKAGES"}
	case "ruby", "gem", "rails":
		comment = "# Airlock Policy — Ruby Workspace"
		specificDomains = []string{"rubygems.org", "index.rubygems.org", "github.com"}
		specificEnv = []string{"RAILS_ENV", "GEM_HOME", "BUNDLE_PATH"}
	case "swift", "spm", "ios", "macos", "cocoapods":
		comment = "# Airlock Policy — Swift / Apple Workspace"
		specificDomains = []string{"github.com", "api.github.com", "cdn.cocoapods.org"}
		specificEnv = []string{"SWIFTPM_CACHE_DIR", "CP_CACHE_DIR", "DEVELOPER_DIR"}
	case "container", "docker", "k8s", "helm":
		comment = "# Airlock Policy — Container / Kubernetes Workspace"
		specificDomains = []string{"docker.io", "registry-1.docker.io", "ghcr.io", "quay.io", "gcr.io"}
		specificEnv = []string{"HELM_CACHE_HOME", "DOCKER_CONFIG"}
	case "agent", "dev-agent", "ai":
		comment = "# Airlock Policy — Autonomous AI Coding Agent Workspace (strict_home enabled)"
		specificDomains = []string{"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "github.com", "api.github.com"}
		specificEnv = []string{"CI", "NODE_ENV"}
	default:
		comment = "# Airlock Policy — General Workspace"
		specificDomains = []string{"registry.npmjs.org", "pypi.org", "crates.io"}
		specificEnv = []string{"CI"}
	}

	strictHomeDefault := "false"
	vetStrictDefault := "false"
	switch strings.ToLower(projectType) {
	case "agent", "dev-agent", "ai":
		strictHomeDefault = "true"
		vetStrictDefault = "true"
	}

	var sb strings.Builder
	sb.WriteString(comment + "\n")
	sb.WriteString("version: \"1\"\n\n")
	sb.WriteString("# Confinement strictness mode: strict (fail-closed), permissive (prompt on unknown), audit (log-only)\n")
	sb.WriteString("mode: strict\n\n")
	sb.WriteString("network:\n")
	sb.WriteString("  # Set to true for complete offline airgap isolation\n")
	sb.WriteString("  airgap: false\n")
	sb.WriteString("  # Permitted domain endpoints (supports wildcards e.g. *.mycorp.com)\n")
	sb.WriteString("  allow_domains:\n")
	for _, d := range specificDomains {
		sb.WriteString(fmt.Sprintf("    - %q\n", d))
	}
	sb.WriteString("  # Action for unrecognized domain requests: prompt | nxdomain | refused\n")
	sb.WriteString("  unknown_domain_action: prompt\n\n")
	sb.WriteString("env:\n")
	sb.WriteString("  # Additional environment variables passed into the sandbox\n")
	sb.WriteString("  allow:\n")
	for _, e := range specificEnv {
		sb.WriteString(fmt.Sprintf("    - %q\n", e))
	}
	sb.WriteString("  # Explicitly scrubbed sensitive variables\n")
	sb.WriteString("  deny:\n")
	sb.WriteString("    - \"DATABASE_URL\"\n")
	sb.WriteString("    - \"AWS_SECRET_ACCESS_KEY\"\n\n")
	sb.WriteString("filesystem:\n")
	sb.WriteString("  # Flip macOS Seatbelt $HOME from denylist to default-deny allowlist (--strict-home)\n")
	sb.WriteString(fmt.Sprintf("  strict_home: %s\n", strictHomeDefault))
	sb.WriteString("  # Additional read-only host paths required by tooling\n")
	sb.WriteString("  allow_read: []\n")
	sb.WriteString("  # Additional scratch/temp writable directories\n")
	sb.WriteString("  allow_write: []\n")
	sb.WriteString("  # Extra secret patterns masked inside workspace root\n")
	sb.WriteString("  deny_read: []\n\n")
	sb.WriteString("vetting:\n")
	sb.WriteString("  # Run Argus static analysis heuristics before sandboxed execution\n")
	sb.WriteString("  enable: true\n")
	sb.WriteString(fmt.Sprintf("  strict: %s\n", vetStrictDefault))
	sb.WriteString("  ignored_rules: []\n\n")
	sb.WriteString("interactive:\n")
	sb.WriteString("  # Prompt user on terminal for runtime permission when unknown domain is requested\n")
	sb.WriteString("  prompt_on_unknown_domain: true\n")
	sb.WriteString("  prompt_timeout_sec: 15\n")

	return sb.String()
}

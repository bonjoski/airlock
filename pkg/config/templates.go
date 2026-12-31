package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// AppendAllowedDomain appends a domain to the allow_domains list in the given config file
// (or creates a new config from defaults if it doesn't exist yet).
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

	for _, d := range cfg.Network.AllowDomains {
		if strings.EqualFold(d, domain) {
			return nil
		}
	}

	cfg.Network.AllowDomains = append(cfg.Network.AllowDomains, domain)

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal updated config: %w", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write updated config %q: %w", path, err)
	}

	return nil
}

type templateSpec struct {
	comment          string
	domains          []string
	env              []string
	strictHome       bool
	vetStrictDefault bool
}

func templateSpecForProject(projectType string) templateSpec {
	switch strings.ToLower(projectType) {
	case "node", "javascript", "typescript":
		return templateSpec{
			comment: "# Airlock Policy — Node.js / TypeScript Workspace",
			domains: []string{"registry.npmjs.org", "registry.yarnpkg.com"},
			env:     []string{"NODE_ENV", "NPM_CONFIG_REGISTRY"},
		}
	case "python":
		return templateSpec{
			comment: "# Airlock Policy — Python Workspace",
			domains: []string{"pypi.org", "files.pythonhosted.org"},
			env:     []string{"PIP_INDEX_URL", "PYTHONUNBUFFERED"},
		}
	case "rust":
		return templateSpec{
			comment: "# Airlock Policy — Rust / Cargo Workspace",
			domains: []string{"crates.io", "static.crates.io", "github.com"},
			env:     []string{"RUST_LOG", "CARGO_HOME"},
		}
	case "go", "golang":
		return templateSpec{
			comment: "# Airlock Policy — Go Workspace",
			domains: []string{"proxy.golang.org", "sum.golang.org", "github.com"},
			env:     []string{"GOPROXY", "GOSUMDB", "GOPRIVATE"},
		}
	case "java", "jvm", "maven", "gradle":
		return templateSpec{
			comment: "# Airlock Policy — Java / JVM Workspace",
			domains: []string{"repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org", "github.com"},
			env:     []string{"JAVA_HOME", "MAVEN_OPTS", "GRADLE_USER_HOME"},
		}
	case "dotnet", "csharp", "nuget":
		return templateSpec{
			comment: "# Airlock Policy — .NET / C# Workspace",
			domains: []string{"api.nuget.org", "nuget.org", "azuresearch-usnc.nuget.org", "github.com"},
			env:     []string{"DOTNET_ROOT", "DOTNET_ENVIRONMENT", "NUGET_PACKAGES"},
		}
	case "ruby", "gem", "rails":
		return templateSpec{
			comment: "# Airlock Policy — Ruby Workspace",
			domains: []string{"rubygems.org", "index.rubygems.org", "github.com"},
			env:     []string{"RAILS_ENV", "GEM_HOME", "BUNDLE_PATH"},
		}
	case "swift", "spm", "ios", "macos", "cocoapods":
		return templateSpec{
			comment: "# Airlock Policy — Swift / Apple Workspace",
			domains: []string{"github.com", "api.github.com", "cdn.cocoapods.org"},
			env:     []string{"SWIFTPM_CACHE_DIR", "CP_CACHE_DIR", "DEVELOPER_DIR"},
		}
	case "container", "docker", "k8s", "helm":
		return templateSpec{
			comment: "# Airlock Policy — Container / Kubernetes Workspace",
			domains: []string{"docker.io", "registry-1.docker.io", "ghcr.io", "quay.io", "gcr.io"},
			env:     []string{"HELM_CACHE_HOME", "DOCKER_CONFIG"},
		}
	case "agent", "dev-agent", "ai":
		return templateSpec{
			comment:          "# Airlock Policy — Autonomous AI Coding Agent Workspace (strict_home enabled)",
			domains:          []string{"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "github.com", "api.github.com"},
			env:              []string{"CI", "NODE_ENV"},
			strictHome:       true,
			vetStrictDefault: true,
		}
	default:
		return templateSpec{
			comment: "# Airlock Policy — General Workspace",
			domains: []string{"registry.npmjs.org", "pypi.org", "crates.io"},
			env:     []string{"CI"},
		}
	}
}

// GenerateTemplate generates a documented airlock.yaml template for the given project type.
func GenerateTemplate(projectType string) string {
	spec := templateSpecForProject(projectType)

	var sb strings.Builder
	sb.WriteString(spec.comment + "\n")
	sb.WriteString("version: \"1\"\n\n")
	sb.WriteString("# Confinement strictness mode: strict (fail-closed), permissive (prompt on unknown), audit (log-only)\n")
	sb.WriteString("mode: strict\n\n")
	sb.WriteString("network:\n")
	sb.WriteString("  # Set to true for complete offline airgap isolation\n")
	sb.WriteString("  airgap: false\n")
	sb.WriteString("  # Permitted domain endpoints (supports wildcards e.g. *.mycorp.com)\n")
	sb.WriteString("  allow_domains:\n")
	for _, d := range spec.domains {
		fmt.Fprintf(&sb, "    - %q\n", d)
	}
	sb.WriteString("  # Action for unrecognized domain requests: prompt | nxdomain | refused\n")
	sb.WriteString("  unknown_domain_action: prompt\n\n")
	sb.WriteString("env:\n")
	sb.WriteString("  # Additional environment variables passed into the sandbox\n")
	sb.WriteString("  allow:\n")
	for _, e := range spec.env {
		fmt.Fprintf(&sb, "    - %q\n", e)
	}
	sb.WriteString("  # Explicitly scrubbed sensitive variables\n")
	sb.WriteString("  deny:\n")
	sb.WriteString("    - \"DATABASE_URL\"\n")
	sb.WriteString("    - \"AWS_SECRET_ACCESS_KEY\"\n\n")
	sb.WriteString("filesystem:\n")
	sb.WriteString("  # Flip macOS Seatbelt $HOME from denylist to default-deny allowlist (--strict-home)\n")
	fmt.Fprintf(&sb, "  strict_home: %t\n", spec.strictHome)
	sb.WriteString("  # Additional read-only host paths required by tooling\n")
	sb.WriteString("  allow_read: []\n")
	sb.WriteString("  # Additional scratch/temp writable directories\n")
	sb.WriteString("  allow_write: []\n")
	sb.WriteString("  # Extra secret patterns masked inside workspace root\n")
	sb.WriteString("  deny_read: []\n\n")
	sb.WriteString("vetting:\n")
	sb.WriteString("  # Run Argus static analysis heuristics before sandboxed execution\n")
	sb.WriteString("  enable: true\n")
	fmt.Fprintf(&sb, "  strict: %t\n", spec.vetStrictDefault)
	sb.WriteString("  ignored_rules: []\n\n")
	sb.WriteString("interactive:\n")
	sb.WriteString("  # Prompt user on terminal for runtime permission when unknown domain is requested\n")
	sb.WriteString("  prompt_on_unknown_domain: true\n")
	sb.WriteString("  prompt_timeout_sec: 15\n")

	return sb.String()
}

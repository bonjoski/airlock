package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/airlock/pkg/ux"
)

func runExplain(args []string, stdout, stderr io.Writer) int {
	// Separate positional topic from flags so both `airlock explain ssh --why`
	// and `airlock explain --why ssh` work seamlessly with Go's flag package.
	var flagArgs []string
	var posArgs []string
	for _, a := range args {
		if a == "help" {
			flagArgs = append(flagArgs, "--help")
			continue
		}
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
		} else {
			posArgs = append(posArgs, a)
		}
	}

	fs := flag.NewFlagSet("airlock explain", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Output explanation as structured JSON")
	showWhy := fs.Bool("why", false, "Expand deep-dive rationale and references")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := fmt.Sprintf("Usage: airlock explain [%s] [--why] [--json]\n\nCalm progressive-disclosure explanations of Airlock confinement rules, profiles, and flags.", strings.Join(ux.ExplainTopics, "|"))
	if handled, code := parseFlagSet(fs, flagArgs, stdout, stderr, usage, "airlock explain --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)

	topic := "sandbox"
	if len(posArgs) > 0 {
		topic = strings.ToLower(strings.TrimSpace(posArgs[0]))
	}

	// Normalize common aliases and FixForwardError codes to canonical topics
	switch topic {
	case "", "airlock_sandbox_denied":
		topic = "sandbox"
	case "shim":
		topic = "shims"
	case "credentials", "secrets", "aws":
		topic = "ssh"
	case "git", "hooks":
		topic = "worktree"
	case "profile":
		topic = "profiles"
	case "stricthome", "strict_home", "home":
		topic = "strict-home"
	case "network", "allow-egress", "allow-domain":
		topic = "egress"
	}

	explanations := map[string]*ux.FixForwardError{
		"sandbox": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_SANDBOX",
			Summary:        "Sub-15ms Tier 1 kernel confinement for package installs and AI coding loops",
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Confines untrusted scripts to the active workspace while masking host credentials (~/.ssh, ~/.aws, .env).",
			DeepWhy:        "Airlock enforces default-deny OS kernel boundaries (macOS Seatbelt SBPL, Linux Landlock/bwrap + seccomp-BPF, Windows Job Objects) without spinning up a VM or daemon. Package lifecycle scripts (npm postinstall, pip setup.py, cargo build.rs) and AI coding agents execute inside the active workspace while host credentials, git hooks, and unauthorized egress remain unreachable.",
			References:     []string{"OWASP-LLM06", "CWE-250", "docs/use-cases/02-sandboxed-package-managers.md"},
			ExitCode:       ux.ExitSuccess,
		},
		"shims": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_SHIMS",
			Summary:        "Transparent $PATH shims that automatically sandbox npm, pip, cargo, go, and uv",
			RemediationCmd: "airlock shim status",
			WhyOneLiner:    "Wraps package managers seamlessly so neither developers nor AI agents forget to invoke the sandbox.",
			DeepWhy:        "Running `airlock shim install` places tiny wrapper shims in ~/.airlock/bin for supported package managers. When placed ahead of system binaries on $PATH, every install or build command automatically runs inside Airlock kernel confinement with <15ms startup overhead and zero workflow changes. Inspect activation state anytime with `airlock shim status`.",
			References:     []string{"docs/use-cases/02-sandboxed-package-managers.md"},
			ExitCode:       ux.ExitSuccess,
		},
		"seatbelt": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_SEATBELT",
			Summary:        "macOS Seatbelt (SBPL) kernel profile enforcement via sandbox-exec",
			RemediationCmd: "airlock run --dry-run -- true",
			WhyOneLiner:    "Blocks reads to ~/.ssh, ~/.aws, .env, Keychain Mach services, and direct raw sockets on macOS.",
			DeepWhy:        "On macOS, Airlock synthesizes a workspace-scoped Seatbelt Profile Language (SBPL) policy that denies Mach IPC to Keychain/Pasteboard/TCC, masks ~/.ssh, ~/.aws, ~/.locksmith, shell histories, and browser stores, blocks writes to .git/hooks, and restricts TCP egress exclusively to Airlock's ephemeral 127.0.0.1 forward proxy. Preview exact SBPL rules without executing via `airlock run --dry-run`.",
			References:     []string{"CWE-250", "CWE-732"},
			ExitCode:       ux.ExitSuccess,
		},
		"landlock": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_LANDLOCK",
			Summary:        "Linux Landlock LSM, unprivileged namespaces (bwrap), and seccomp-BPF confinement",
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Isolates filesystem paths, network namespaces, and dangerous syscalls (io_uring, ptrace, TIOCSTI) on Linux.",
			DeepWhy:        "On Linux, Airlock combines Landlock / bubblewrap user+network namespaces with a strict seccomp-BPF filter blocking io_uring, ptrace, bpf, and TIOCSTI terminal injection. Abstract Unix domain sockets (@X11, @dbus) and host credentials outside the workspace are unreachable.",
			References:     []string{"CWE-250", "CWE-284"},
			ExitCode:       ux.ExitSuccess,
		},
		"ssh": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_SSH",
			Summary:        "Airlock blocked read to ~/.ssh and host credential directories by design",
			RemediationCmd: "locksmith status",
			WhyOneLiner:    "Prevents compromised dependencies or prompt-injected agents from exfiltrating SSH, AWS, GPG, or kube keys.",
			DeepWhy:        "Postinstall scripts and prompt-injected coding agents routinely scan ~/.ssh/id_rsa, ~/.ssh/id_ed25519, ~/.aws/credentials, ~/.locksmith, and launchd ssh-agent sockets. Airlock denies these reads at the kernel layer (returning EPERM / exit 126). When a build legitimately needs an API token, lease a short-lived secret via `airlock run --lease-secret KEY -- <cmd>` backed by Locksmith.",
			References:     []string{"OWASP-LLM06", "CWE-522", "CWE-732"},
			ExitCode:       ux.ExitSuccess,
		},
		"worktree": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_WORKTREE",
			Summary:        "Workspace and Git worktree boundary protection (.git/hooks & sibling isolation)",
			RemediationCmd: "airlock config validate",
			WhyOneLiner:    "Scopes writes strictly to the active worktree and blocks .git/hooks or .git/config persistence attacks.",
			DeepWhy:        "When multiple autonomous agents run concurrently across parallel Git worktrees, Airlock pins each sandbox to its own resolved workspace root and denies writes to .git/hooks and .git/config. Even if a dependency or subagent is compromised, it cannot poison sibling worktrees or plant persistent host git hooks.",
			References:     []string{"CWE-22", "CWE-250"},
			ExitCode:       ux.ExitSuccess,
		},
		"profiles": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_PROFILES",
			Summary:        "Choosing the right Airlock execution profile for builds vs. AI agents",
			RemediationCmd: "airlock profile list",
			WhyOneLiner:    "Use `standard` for polyglot builds, `dev-agent` for trusted coding agents, `strict` for --strict-home builds, and `untrusted-agent` for third-party runtimes.",
			DeepWhy:        "Profile Decision Guide:\n- standard (alias: default): Daily npm/pip/uv/cargo/go/swift builds with curated package registries.\n- agent: Autonomous coding assistants with AI model APIs, anti-loopback, and auto-leased Locksmith agent keys.\n- dev-agent: Coding agents (Claude Code, Aider, Codex) with expanded credential masking (~/.config/gh) and anti-loopback without auto-leasing.\n- untrusted-agent: Hardest agent jail — immutable PATH, --strict-home, --vet-strict, SSH/shell-rc/cron lock, and WAN=DENY until --allow-egress or --keyless-proxy.\n- strict: Default-deny $HOME (--strict-home) + strict Argus/Siren vetting (--vet-strict).\n- airgap: Total offline isolation (zero network).\n- anti-loopback: Blocks host localhost control-plane probing (CVE-2026-25253).\nInspect any profile in detail with `airlock profile show <name>`.",
			References:     []string{"RFC-2026-11-30-76", "docs/use-cases/05-custom-sandbox-profiles.md"},
			ExitCode:       ux.ExitSuccess,
		},
		"strict-home": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_STRICT_HOME",
			Summary:        "Default-deny $HOME allowlist confinement (--strict-home)",
			RemediationCmd: "airlock run --strict-home --dry-run -- true",
			WhyOneLiner:    "Flips macOS Seatbelt $HOME from a finite denylist to default-deny, allowing only workspace, scratch, and curated read-only toolchain caches.",
			DeepWhy:        "By default, `standard` masks known secret locations (~/.ssh, ~/.aws, ~/.locksmith, Keychains, browsers, shell histories) while leaving other $HOME paths readable. Passing `--strict-home` (or using `--profile strict` or `--profile untrusted-agent`) flips all of $HOME to default-deny and re-allows ONLY your active workspace, ephemeral scratch dir, and curated read-only polyglot caches (npm, pnpm, pip, uv, cargo, go, swift). If a custom tool hits EPERM, inspect mounts with `airlock run --strict-home --dry-run -- <cmd>` and add a minimal `filesystem.allow_read` entry in `.airlock.yaml`.",
			References:     []string{"RFC-2026-11-28-72", "docs/use-cases/09-default-deny-home-and-workstation-secrets.md", "docs/use-cases/10-debugging-strict-home-and-polyglot-builds.md"},
			ExitCode:       ux.ExitSuccess,
		},
		"egress": {
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_EGRESS",
			Summary:        "Controlling outbound network egress (--airgap, --allow-egress, --keyless-proxy, --net)",
			RemediationCmd: "airlock run --profile untrusted-agent --allow-egress api.anthropic.com --dry-run -- true",
			WhyOneLiner:    "Prefer `--allow-egress <host>` for declared API/registry hosts (`--allow-domain` is a deprecated alias); keep `--net` strictly human-approved.",
			DeepWhy:        "Airlock routes outbound HTTP/HTTPS through an ephemeral 127.0.0.1 forward proxy + DNS filter by default:\n- `--airgap`: Kernel-level `(deny network*)` / `--unshare-net` (zero network).\n- `--allow-egress host1,host2`: Canonical flag declaring permitted FQDNs (under `untrusted-agent`, strictly rejects wildcards, RFC1918, loopback, and cloud IMDS 169.254.169.254).\n- `--allow-domain`: Deprecated alias for `--allow-egress` retained for backwards compatibility.\n- `--keyless-proxy 127.0.0.1:<port>`: Routes traffic to a strict loopback credential-swapping proxy.\n- `--net`: Development escape hatch permitting direct external TCP 80/443 — human-approved only; autonomous agents should never add `--net`.",
			References:     []string{"RFC-2026-11-27-70", "RFC-2026-11-30-76", "CWE-918"},
			ExitCode:       ux.ExitSuccess,
		},
	}

	entry, ok := explanations[topic]
	if !ok {
		ffe := &ux.FixForwardError{
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_UNKNOWN_TOPIC",
			Summary:        fmt.Sprintf("Unknown explain topic %q", topic),
			RemediationCmd: "airlock explain sandbox --why",
			WhyOneLiner:    fmt.Sprintf("Available topics: %s.", strings.Join(ux.ExplainTopics, ", ")),
			DeepWhy:        fmt.Sprintf("Run `airlock explain <topic> --why` with one of: %s.", strings.Join(ux.ExplainTopics, ", ")),
			ExitCode:       ux.ExitError,
		}
		_ = ffe.Render(stderr, effectiveJSON, *showWhy)
		return ux.ExitError
	}

	if *quiet && !effectiveJSON {
		return ux.ExitSuccess
	}

	if err := entry.Render(stdout, effectiveJSON, *showWhy); err != nil {
		return ux.ExitError
	}
	return ux.ExitSuccess
}

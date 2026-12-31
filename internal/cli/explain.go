package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/airlock/pkg/audit"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/ux"
	"path/filepath"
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
	last := fs.Bool("last", false, "Inspect latest denial/block from ~/.airlock/audit.log and suggest remediation")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Shorthand for --quiet")

	usage := fmt.Sprintf("Usage: airlock explain [%s|--last] [--why] [--json]\n\nCalm progressive-disclosure explanations of Airlock confinement rules, profiles, and flags.", strings.Join(ux.ExplainTopics, "|"))
	if handled, code := parseFlagSet(fs, flagArgs, stdout, stderr, usage, "airlock explain --help"); handled {
		return code
	}

	effectiveJSON := isJSONOutput(*asJSON)
	if *last {
		return runExplainLast(stdout, stderr, effectiveJSON, *showWhy, *quiet)
	}

	topic := "sandbox"
	if len(posArgs) > 0 {
		topic = normalizeExplainTopic(posArgs[0])
	}

	entry, ok := explainCatalog()[topic]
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

func normalizeExplainTopic(raw string) string {
	topic := strings.ToLower(strings.TrimSpace(raw))
	switch topic {
	case "", "airlock_sandbox_denied":
		return "sandbox"
	case "shim":
		return "shims"
	case "credentials", "secrets", "aws":
		return "ssh"
	case "git", "hooks":
		return "worktree"
	case "profile":
		return "profiles"
	case "stricthome", "strict_home", "home":
		return "strict-home"
	case "network", "allow-egress", "allow-domain":
		return "egress"
	default:
		return topic
	}
}

func explainCatalog() map[string]*ux.FixForwardError {
	return map[string]*ux.FixForwardError{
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
		"seatbelt": { //nolint:gosec // static diagnostic error code identifier
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_SEATBELT",
			Summary:        "macOS Seatbelt (SBPL) kernel profile enforcement via sandbox-exec",
			RemediationCmd: "airlock run --dry-run -- true",
			WhyOneLiner:    "Blocks reads to ~/.ssh, ~/.aws, .env, Keychain Mach services, and direct raw sockets on macOS.",
			DeepWhy:        "On macOS, Airlock synthesizes a workspace-scoped Seatbelt Profile Language (SBPL) policy that denies Mach IPC to Keychain/Pasteboard/TCC, masks ~/.ssh, ~/.aws, ~/.locksmith, shell histories, and browser stores, blocks writes to .git/hooks, and restricts TCP egress exclusively to Airlock's ephemeral 127.0.0.1 forward proxy. Preview exact SBPL rules without executing via `airlock run --dry-run`.",
			References:     []string{"CWE-250", "CWE-732"},
			ExitCode:       ux.ExitSuccess,
		},
		"landlock": { //nolint:gosec // static diagnostic error code identifier
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_LANDLOCK",
			Summary:        "Linux Landlock LSM, unprivileged namespaces (bwrap), and seccomp-BPF confinement",
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Isolates filesystem paths, network namespaces, and dangerous syscalls (io_uring, ptrace, TIOCSTI) on Linux.",
			DeepWhy:        "On Linux, Airlock combines Landlock / bubblewrap user+network namespaces with a strict seccomp-BPF filter blocking io_uring, ptrace, bpf, and TIOCSTI terminal injection. Abstract Unix domain sockets (@X11, @dbus) and host credentials outside the workspace are unreachable.",
			References:     []string{"CWE-250", "CWE-284"},
			ExitCode:       ux.ExitSuccess,
		},
		"ssh": { //nolint:gosec // static diagnostic error code identifier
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
			DeepWhy:        "Profile Decision Guide:\n- standard (alias: default): Daily npm/pip/uv/cargo/go/swift builds with curated package registries.\n- agent: Autonomous coding assistants with AI model APIs, anti-loopback, and auto-leased Locksmith agent keys.\n- dev-agent: Coding agents (Claude Code, Aider, Codex) with expanded credential masking (~/.config/gh) and anti-loopback without auto-leasing.\n- untrusted-agent: Hardest agent jail — immutable PATH, --strict-home, --vet-strict, SSH/shell-rc/cron lock, and WAN=DENY until --allow-egress or --keyless-proxy.\n- skill-install: Egress-blocked skill installer jail — WAN=DENY by default, --strict-home, immutable PATH, --vet-strict, no ~/.ssh/~/.locksmith/keychain/hardlink access.\n- strict: Default-deny $HOME (--strict-home) + strict Argus/Siren vetting (--vet-strict).\n- airgap: Total offline isolation (zero network).\n- anti-loopback: Blocks host localhost control-plane probing (CVE-2026-25253).\nInspect any profile in detail with `airlock profile show <name>`.",
			References:     []string{"RFC-2026-11-30-76", "docs/use-cases/05-custom-sandbox-profiles.md"},
			ExitCode:       ux.ExitSuccess,
		},
		"strict-home": { //nolint:gosec // static diagnostic error code identifier
			Tool:           "airlock",
			Code:           "AIRLOCK_EXPLAIN_STRICT_HOME",
			Summary:        "Default-deny $HOME allowlist confinement (--strict-home)",
			RemediationCmd: "airlock run --strict-home --dry-run -- true",
			WhyOneLiner:    "Flips macOS Seatbelt $HOME from a finite denylist to default-deny, allowing only workspace, scratch, and curated read-only toolchain caches.",
			DeepWhy:        "By default, `standard` masks known secret locations (~/.ssh, ~/.aws, ~/.locksmith, Keychains, browsers, shell histories) while leaving other $HOME paths readable. Passing `--strict-home` (or using `--profile strict` or `--profile untrusted-agent`) flips all of $HOME to default-deny and re-allows ONLY your active workspace, ephemeral scratch dir, and curated read-only polyglot caches (npm, pnpm, pip, uv, cargo, go, swift). If a custom tool hits EPERM, inspect mounts with `airlock run --strict-home --dry-run -- <cmd>` and add a minimal `filesystem.allow_read` entry in `.airlock.yaml`.",
			References:     []string{"RFC-2026-11-28-72", "docs/use-cases/09-default-deny-home-and-workstation-secrets.md", "docs/use-cases/10-debugging-strict-home-and-polyglot-builds.md"},
			ExitCode:       ux.ExitSuccess,
		},
		"egress": { //nolint:gosec // static diagnostic error code identifier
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
}

const maxExplainAuditTailBytes int64 = 1 << 20 // 1 MiB bounded tail scan

func runExplainLast(stdout, stderr io.Writer, asJSON, showWhy, quiet bool) int {
	raw, code, handled := readExplainAuditTail(stdout, stderr, asJSON, showWhy)
	if handled {
		return code
	}

	lines := bytes.Split(raw, []byte("\n"))
	if ffe := findLastDenialFFE(lines); ffe != nil {
		if quiet && !asJSON {
			return ux.ExitSuccess
		}
		_ = ffe.Render(stdout, asJSON, showWhy)
		return ux.ExitSuccess
	}

	none := &ux.FixForwardError{
		Tool:           "airlock",
		Code:           "AIRLOCK_EXPLAIN_NO_DENIALS",
		Summary:        "No recent sandbox denials found in ~/.airlock/audit.log",
		RemediationCmd: "airlock audit list",
		WhyOneLiner:    "Recent executions completed without blocked egress or exit-126 denials.",
		ExitCode:       ux.ExitSuccess,
	}
	if !quiet || asJSON {
		_ = none.Render(stdout, asJSON, showWhy)
	}
	return ux.ExitSuccess
}

func readExplainAuditTail(stdout, stderr io.Writer, asJSON, showWhy bool) ([]byte, int, bool) {
	logPath, root, baseName, code, handled := openExplainAuditRoot(stdout, stderr, asJSON, showWhy)
	if handled {
		return nil, code, true
	}
	defer func() { _ = root.Close() }()

	fi, lErr := root.Lstat(baseName)
	if os.IsNotExist(lErr) {
		msg := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_EXPLAIN_NO_DENIALS",
			Summary:        fmt.Sprintf("No recent sandbox denials found (%s does not exist yet)", logPath),
			RemediationCmd: "airlock audit list",
			WhyOneLiner:    "Run a sandboxed command first or inspect `airlock explain sandbox --why`.",
			ExitCode:       ux.ExitSuccess,
		}
		_ = msg.Render(stdout, asJSON, showWhy)
		return nil, ux.ExitSuccess, true
	}
	if lErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		ffe := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_UNSAFE_AUDIT_LOG",
			Summary:        fmt.Sprintf("Refusing symlink or non-regular audit log at %s", logPath),
			RemediationCmd: fmt.Sprintf("rm -f %q", logPath),
			WhyOneLiner:    "Symlinked audit logs could redirect tail reads to arbitrary files.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return nil, ux.ExitUsage, true
	}

	f, oErr := root.Open(baseName)
	if oErr != nil {
		ffe := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_AUDIT_READ_ERROR",
			Summary:        fmt.Sprintf("Failed to read audit log %s: %v", logPath, oErr),
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Check file ownership/permissions (0600) on ~/.airlock/audit.log.",
			ExitCode:       ux.ExitError,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return nil, ux.ExitError, true
	}
	defer func() { _ = f.Close() }()

	if fi.Size() > maxExplainAuditTailBytes {
		_, _ = f.Seek(fi.Size()-maxExplainAuditTailBytes, io.SeekStart)
	}
	raw, rErr := io.ReadAll(io.LimitReader(f, maxExplainAuditTailBytes))
	if rErr != nil {
		return nil, ux.ExitError, true
	}
	return raw, 0, false
}

func openExplainAuditRoot(stdout, stderr io.Writer, asJSON, showWhy bool) (string, *os.Root, string, int, bool) {
	logPath, err := audit.DefaultAuditLogPath()
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_AUDIT_PATH_ERROR",
			Summary:        fmt.Sprintf("Cannot locate audit log: %v", err),
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Verify HOME is set to a writable user home directory.",
			ExitCode:       ux.ExitError,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return "", nil, "", ux.ExitError, true
	}
	parentDir := filepath.Dir(logPath)
	baseName := filepath.Base(logPath)
	pfi, pErr := os.Lstat(parentDir)
	if pErr != nil && !os.IsNotExist(pErr) {
		ffe := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_UNSAFE_AUDIT_LOG",
			Summary:        fmt.Sprintf("Cannot inspect audit directory %s: %v", parentDir, pErr),
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Verify ~/.airlock is a non-symlink 0700 directory.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return "", nil, "", ux.ExitUsage, true
	}
	if pErr == nil && (pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir()) {
		ffe := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_UNSAFE_AUDIT_LOG",
			Summary:        fmt.Sprintf("Refusing symlink or non-directory audit parent %s", parentDir),
			RemediationCmd: fmt.Sprintf("rm -f %q", parentDir),
			WhyOneLiner:    "Symlinked ~/.airlock directories could redirect audit reads to arbitrary files.",
			ExitCode:       ux.ExitUsage,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return "", nil, "", ux.ExitUsage, true
	}
	if os.IsNotExist(pErr) {
		msg := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_EXPLAIN_NO_DENIALS",
			Summary:        fmt.Sprintf("No recent sandbox denials found (%s does not exist yet)", logPath),
			RemediationCmd: "airlock audit list",
			WhyOneLiner:    "Run a sandboxed command first or inspect `airlock explain sandbox --why`.",
			ExitCode:       ux.ExitSuccess,
		}
		_ = msg.Render(stdout, asJSON, showWhy)
		return "", nil, "", ux.ExitSuccess, true
	}
	root, openRootErr := os.OpenRoot(parentDir)
	if openRootErr != nil {
		ffe := &ux.FixForwardError{
			Tool: "airlock", Code: "AIRLOCK_AUDIT_READ_ERROR",
			Summary:        fmt.Sprintf("Failed to open audit directory %s: %v", parentDir, openRootErr),
			RemediationCmd: "airlock doctor",
			WhyOneLiner:    "Check directory ownership/permissions (0700) on ~/.airlock.",
			ExitCode:       ux.ExitError,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return "", nil, "", ux.ExitError, true
	}
	return logPath, root, baseName, 0, false
}

func findLastDenialFFE(lines [][]byte) *ux.FixForwardError {
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rec struct {
			Timestamp string `json:"timestamp"`
			Type      string `json:"type"`
			Command   string `json:"command"`
			ExitCode  int    `json:"exit_code"`
			Host      string `json:"host"`
			Domain    string `json:"domain"`
			Action    string `json:"action"`
			Reason    string `json:"reason"`
			Category  string `json:"category"`
			Details   string `json:"details"`
		}
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		switch {
		case (rec.Type == string(audit.EventNetworkEgress) || rec.Type == string(audit.EventDNSQuery)) && strings.EqualFold(rec.Action, "DENY"):
			target := rec.Host
			if target == "" {
				target = rec.Domain
			}
			safeTarget := "<host>"
			if ux.ValidateRemediationToken(target) && profile.ValidateEgressAllowlist([]string{target}) == nil {
				safeTarget = target
			}
			return &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_EXPLAIN_LAST_EGRESS_DENIED",
				Summary:        fmt.Sprintf("Last egress denial (%s): blocked %q (%s)", rec.Timestamp, target, rec.Reason),
				RemediationCmd: fmt.Sprintf("airlock run --allow-egress %s -- <command>", safeTarget),
				WhyOneLiner:    "Unlisted outbound hosts are denied by default; add explicit FQDNs with --allow-egress or --egress-preset.",
				DeepWhy:        fmt.Sprintf("Inspect full network rules via `airlock profile show standard` or preview with `airlock run --allow-egress %s --dry-run -- true`.", safeTarget),
				ExitCode:       ux.ExitSuccess,
			}
		case rec.Type == string(audit.EventExecution) && rec.ExitCode == ux.ExitSandboxDenied:
			safeCmd := "<command>"
			cmdBase := filepath.Base(rec.Command)
			if cmdBase != "." && cmdBase != "/" && ux.ValidateRemediationToken(cmdBase) {
				safeCmd = cmdBase
			}
			return &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_EXPLAIN_LAST_SANDBOX_DENIED",
				Summary:        fmt.Sprintf("Last sandbox denial (%s): %q exited %d (EPERM/EACCES)", rec.Timestamp, rec.Command, rec.ExitCode),
				RemediationCmd: "airlock run --dry-run -- <command>",
				WhyOneLiner:    "Kernel Seatbelt/Landlock blocked access outside workspace; add minimal `filesystem.allow_read` in airlock.yaml if legitimately needed.",
				DeepWhy:        fmt.Sprintf("Snippet for airlock.yaml:\n  filesystem:\n    allow_read:\n      - /path/needed/by/%s", safeCmd),
				ExitCode:       ux.ExitSuccess,
			}
		case rec.Type == string(audit.EventSecurityViolation):
			return &ux.FixForwardError{
				Tool:           "airlock",
				Code:           "AIRLOCK_EXPLAIN_LAST_VIOLATION",
				Summary:        fmt.Sprintf("Last security violation (%s): [%s] %s", rec.Timestamp, rec.Category, rec.Details),
				RemediationCmd: "airlock doctor",
				WhyOneLiner:    "Airlock quarantined a boundary or secret violation fail-closed.",
				ExitCode:       ux.ExitSuccess,
			}
		}
	}
	return nil
}

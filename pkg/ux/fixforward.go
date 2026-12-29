package ux

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	kitux "github.com/bonjoski/kit/ux"
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error invariant.
// Every user-facing non-zero failure MUST supply Summary, RemediationCmd, and WhyOneLiner.
type FixForwardError struct {
	Tool           string   `json:"tool"`
	Code           string   `json:"code"`            // Stable machine code, e.g. "AIRLOCK_SANDBOX_DENIED"
	EnvVar         string   `json:"env_var,omitempty"`
	Field          string   `json:"field,omitempty"`
	Summary        string   `json:"summary"`         // Calm 1-line explanation of what paused
	RemediationCmd string   `json:"remediation_cmd"` // Immediate copy-pasteable fix
	WhyOneLiner    string   `json:"why"`             // Single non-blocking educational sentence
	DeepWhy        string   `json:"deep_why,omitempty"`
	References     []string `json:"references,omitempty"` // CWE / OWASP / docs links
	ExitCode       int      `json:"exit_code"`
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return sanitizeSingleLine(e.Summary)
}

// Render writes either machine-readable single-line JSON (--json), calm <=3-line default output,
// or full progressive-disclosure output (--why). All strings are ANSI/control-char sanitized.
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	if asJSON {
		sanitized := FixForwardError{
			Tool:           sanitizeSingleLine(e.Tool),
			Code:           sanitizeSingleLine(e.Code),
			EnvVar:         sanitizeSingleLine(e.EnvVar),
			Field:          sanitizeSingleLine(e.Field),
			Summary:        sanitizeSingleLine(e.Summary),
			RemediationCmd: sanitizeSingleLine(e.RemediationCmd),
			WhyOneLiner:    sanitizeSingleLine(e.WhyOneLiner),
			DeepWhy:        sanitizeTerminalText(e.DeepWhy),
			ExitCode:       e.ExitCode,
		}
		if len(e.References) > 0 {
			sanitized.References = make([]string, len(e.References))
			for i, ref := range e.References {
				sanitized.References[i] = sanitizeSingleLine(ref)
			}
		}
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		return enc.Encode(&sanitized)
	}

	tool := sanitizeSingleLine(e.Tool)
	if tool == "" {
		tool = "airlock"
	}
	summary := sanitizeSingleLine(e.Summary)
	fix := sanitizeSingleLine(e.RemediationCmd)
	why := sanitizeSingleLine(e.WhyOneLiner)
	deepWhy := strings.TrimSpace(sanitizeTerminalText(e.DeepWhy))

	// Line 1: calm summary (no warning chrome on informational exit=0 output)
	prefix := "⚠ "
	if e.ExitCode == 0 {
		prefix = ""
	}
	if _, err := fmt.Fprintf(w, "%s%s: %s\n", prefix, tool, summary); err != nil {
		return err
	}

	// Line 2: immediate copy-pasteable fix
	if fix != "" {
		if _, err := fmt.Fprintf(w, "  Fix:  %s\n", fix); err != nil {
			return err
		}
	}

	// Line 3: educational 1-liner (plus inline --why hint when DeepWhy is available and !showWhy)
	if why != "" || (!showWhy && deepWhy != "") {
		whyLine := why
		if !showWhy && deepWhy != "" {
			codeArg := sanitizeSingleLine(strings.ToLower(e.Code))
			isUsageErr := e.ExitCode == ExitUsage || codeArg == "airlock_cli_usage_error"
			if !isUsageErr {
				hint := fmt.Sprintf("re-run with --why or `%s explain %s` for details", tool, codeArg)
				if e.ExitCode == 0 || codeArg == "" || strings.HasPrefix(codeArg, "airlock_explain_") {
					hint = "re-run with --why for details"
				}
				if whyLine != "" {
					whyLine = fmt.Sprintf("%s (%s)", whyLine, hint)
				} else {
					whyLine = fmt.Sprintf("Run `%s explain %s` (or re-run with --why) for details.", tool, codeArg)
				}
			}
		}
		if _, err := fmt.Fprintf(w, "  Why:  %s\n", whyLine); err != nil {
			return err
		}
	}

	// Progressive disclosure block when --why is requested
	if showWhy && deepWhy != "" {
		if _, err := fmt.Fprintf(w, "\n  Deep Dive (--why):\n  %s\n", strings.ReplaceAll(deepWhy, "\n", "\n  ")); err != nil {
			return err
		}
		for _, ref := range e.References {
			cleanRef := sanitizeSingleLine(ref)
			if cleanRef != "" {
				if _, err := fmt.Fprintf(w, "  Ref:  %s\n", cleanRef); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

// FormatSandboxDenial translates cryptic OS kernel confinement failures (e.g. EPERM / EACCES)
// into a calm, human-readable UB-CLI-v2 FixForwardError such as:
// "Airlock blocked read to ~/.ssh/id_rsa".
// Untrusted inputs are strictly ANSI-stripped and never interpolated raw into RemediationCmd.
func FormatSandboxDenial(tool, targetPath, reason string) *FixForwardError {
	cleanTool := sanitizeSingleLine(tool)
	cleanTarget := sanitizeSingleLine(targetPath)
	cleanReason := sanitizeSingleLine(reason)

	if cleanTarget == "" {
		cleanTarget = "protected host path"
	}

	action := classifyDenialAction(cleanReason)
	topic := classifyDenialTopic(cleanTarget, cleanReason)

	summary := fmt.Sprintf("Airlock blocked %s to %s", action, cleanTarget)
	remediationCmd := fmt.Sprintf("airlock explain %s --why", topic)

	whyOneLiner := "Airlock confines processes to the active workspace so host credentials and dotfiles stay isolated."
	if cleanTool != "" && !strings.EqualFold(cleanTool, "airlock") {
		whyOneLiner = fmt.Sprintf("Airlock prevented %s from accessing paths outside your workspace boundary.", cleanTool)
	}

	var deepParts []string
	deepParts = append(deepParts, fmt.Sprintf("Blocked operation: %s on %s.", action, cleanTarget))
	if cleanReason != "" {
		deepParts = append(deepParts, fmt.Sprintf("Kernel signal: %s.", cleanReason))
	}
	switch topic {
	case "ssh":
		deepParts = append(deepParts,
			"Host credential directories (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube) are masked at the OS kernel level (macOS Seatbelt SBPL / Linux Landlock+bwrap).",
			"Instead of exposing raw private keys to scripts or AI agents, inject scoped credentials via Locksmith or inspect policy with `airlock doctor`.")
	case "worktree":
		deepParts = append(deepParts,
			"Writes to .git/hooks and .git/config are blocked by default so compromised install scripts or agents cannot plant persistent backdoors.",
			"Run git mutations directly from your host shell or review your active worktree policy with `airlock config validate`.")
	default:
		deepParts = append(deepParts,
			"Airlock enforces default-deny confinement using native OS primitives (macOS Seatbelt / Linux Landlock + seccomp) with zero VM overhead.",
			"If this access is legitimately required for your build, preview the compiled policy with `airlock run --dry-run -- <cmd>` or add a minimal read-only allowlist entry to .airlock.yaml:")
		yamlPath := "<path-required-by-toolchain>"
		if isSafeYAMLAllowlistPath(cleanTarget) {
			yamlPath = cleanTarget
		}
		deepParts = append(deepParts,
			"  filesystem:",
			"    allow_read:",
			fmt.Sprintf("      - %q", yamlPath),
			"Then validate with `airlock config validate`. (Host secret paths like ~/.ssh, ~/.aws, and ~/.locksmith are always rejected by guardrails.)")
	}

	return &FixForwardError{
		Tool:           "airlock",
		Code:           "AIRLOCK_SANDBOX_DENIED",
		Summary:        summary,
		RemediationCmd: remediationCmd,
		WhyOneLiner:    whyOneLiner,
		DeepWhy:        strings.Join(deepParts, "\n"),
		References:     []string{"OWASP-LLM06", "CWE-250", "CWE-732"},
		ExitCode:       ExitSandboxDenied,
	}
}

func isSafeYAMLAllowlistPath(p string) bool {
	if p == "" || p == "protected host path" || len(p) > 200 {
		return false
	}
	if strings.ContainsAny(p, ";|&$()`<>'\"\\*?[]{}\r\n\t \x00") || strings.Contains(p, "..") {
		return false
	}
	lower := strings.ToLower(p)
	for _, forbidden := range []string{".ssh", ".aws", ".gnupg", ".kube", ".locksmith", ".docker", "keychain", ".env", "docker.sock", ".git"} {
		if strings.Contains(lower, forbidden) {
			return false
		}
	}
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~/")
}

func classifyDenialAction(reason string) string {
	lower := strings.ToLower(reason)
	switch {
	case strings.Contains(lower, "write") || strings.Contains(lower, "modify") || strings.Contains(lower, "unlink") || strings.Contains(lower, "create"):
		return "write"
	case strings.Contains(lower, "network") || strings.Contains(lower, "connect") || strings.Contains(lower, "egress") || strings.Contains(lower, "socket"):
		return "network connection"
	case strings.Contains(lower, "exec") || strings.Contains(lower, "spawn"):
		return "execution"
	default:
		return "read"
	}
}

func classifyDenialTopic(targetPath, reason string) string {
	lowerTarget := strings.ToLower(targetPath)
	lowerReason := strings.ToLower(reason)
	switch {
	case strings.Contains(lowerTarget, ".ssh") || strings.Contains(lowerTarget, "id_rsa") || strings.Contains(lowerTarget, "id_ed25519") || strings.Contains(lowerTarget, ".aws") || strings.Contains(lowerTarget, ".gnupg"):
		return "ssh"
	case strings.Contains(lowerTarget, ".git/") || strings.HasSuffix(lowerTarget, ".git") || strings.Contains(lowerReason, "worktree"):
		return "worktree"
	case strings.Contains(lowerReason, "seatbelt") || strings.Contains(lowerReason, "sbpl"):
		return "seatbelt"
	case strings.Contains(lowerReason, "landlock") || strings.Contains(lowerReason, "seccomp"):
		return "landlock"
	default:
		return "sandbox"
	}
}

// ValidateRemediationToken enforces strict allowlist quoting for tokens interpolated
// into FixForwardError.RemediationCmd via github.com/bonjoski/kit/ux.
func ValidateRemediationToken(token string) bool {
	return kitux.ValidateRemediationToken(token)
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/PM/APC, C0/C1 control characters, DEL,
// and Unicode bidi override characters via github.com/bonjoski/kit/ux.
func SanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}

func sanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}

func sanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

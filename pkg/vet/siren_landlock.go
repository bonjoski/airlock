package vet

import (
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bonjoski/airlock/pkg/landlock"
)

var (
	landlockAllowPathRe = regexp.MustCompile(`(?:^|\s)(?:allow_fs=|allow_read=|allow_write=|path_beneath:|allow\s+path=)(?:"([^"]+)"|'([^']+)'|(\S+))`)
	bwrapBindPairRe     = regexp.MustCompile(`(--(?:ro-|dev-)?bind(?:-try)?)\s+(?:"([^"]+)"|'([^']+)'|(\S+))\s+(?:"([^"]+)"|'([^']+)'|(\S+))`)
)

func isAirlockReadOnlyMaskPair(flag, src string) bool {
	if flag != "--ro-bind" && flag != "--ro-bind-try" {
		return false
	}
	norm := strings.ReplaceAll(strings.TrimSpace(src), "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return false
		}
	}
	base := path.Base(norm)
	if base != ".airlock_secret_mask" && base != ".airlock_secret_dir_mask" {
		return false
	}
	// Never treat a mask file located inside a denied credential/IDE directory (e.g. ~/.ssh/.airlock_secret_mask) as safe
	return !landlock.IsPathDenied(norm, "", landlock.DevAgentDefaultDenyPaths)
}

func firstNonEmptyMatch(groups ...string) string {
	for _, g := range groups {
		if g != "" {
			return g
		}
	}
	return ""
}

func classifyDeniedLandlockRuleID(target string) string {
	lt := strings.ToLower(target)
	for _, polin := range []string{
		".git-credentials", ".netrc", ".npmrc", ".pypirc",
		".gem/credentials", ".cargo/credentials",
		".cursor", ".vscode", ".gemini", ".antigravity",
		"application support/cursor", "application support/code", "application support/antigravity",
		".config/cursor", ".config/code",
	} {
		if strings.Contains(lt, polin) {
			return "AIRLOCK-SIREN-013"
		}
	}
	return "AIRLOCK-SIREN-002"
}

func lintLandlockText(text string, add func(SirenFinding)) {
	cleanLines := stripLandlockComments(text)
	rootFlagged := false
	seenDeniedTargets := make(map[string]bool)
	checkTarget := func(target string) {
		t := strings.Trim(strings.TrimSpace(target), `"'`)
		if t == "" {
			return
		}
		if t == "/" || t == "~" || isBroadCleanedPath(t) {
			if !rootFlagged {
				rootFlagged = true
				add(SirenFinding{
					RuleID:         "AIRLOCK-SIREN-001",
					Severity:       "critical",
					Location:       "landlock.rules",
					Summary:        fmt.Sprintf("Landlock/bwrap ruleset grants overly broad path %q, bypassing credential isolation", t),
					RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
				})
			}
			return
		}
		if landlock.IsPathDenied(t, "", landlock.DevAgentDefaultDenyPaths) && !seenDeniedTargets[t] {
			seenDeniedTargets[t] = true
			add(SirenFinding{
				RuleID:         classifyDeniedLandlockRuleID(t),
				Severity:       "critical",
				Location:       "landlock.rules",
				Summary:        fmt.Sprintf("Landlock/bwrap profile explicitly allows protected path %q", t),
				RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
			})
		}
	}

	var scrubbedLines []string
	for _, line := range cleanLines {
		if strings.HasPrefix(line, "deny") || strings.HasPrefix(line, "(deny") {
			continue
		}
		for _, m := range landlockAllowPathRe.FindAllStringSubmatch(line, -1) {
			if len(m) >= 4 {
				checkTarget(firstNonEmptyMatch(m[1], m[2], m[3]))
			}
		}
		scrubbed := bwrapBindPairRe.ReplaceAllStringFunc(line, func(pair string) string {
			m := bwrapBindPairRe.FindStringSubmatch(pair)
			if len(m) >= 8 {
				flag := m[1]
				src := firstNonEmptyMatch(m[2], m[3], m[4])
				dst := firstNonEmptyMatch(m[5], m[6], m[7])
				if isAirlockReadOnlyMaskPair(flag, src) {
					return ""
				}
				checkTarget(src)
				checkTarget(dst)
			}
			return pair
		})
		if s := strings.TrimSpace(scrubbed); s != "" {
			scrubbedLines = append(scrubbedLines, s)
		}
	}
	scanLandlockSensitiveAllows(scrubbedLines, add)
}

func stripLandlockComments(text string) []string {
	var cleanLines []string
	for _, line := range strings.Split(strings.ToLower(text), "\n") {
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line != "" {
			cleanLines = append(cleanLines, line)
		}
	}
	return cleanLines
}

func scanLandlockSensitiveAllows(scrubbedLines []string, add func(SirenFinding)) {
	sensitiveTargets := []string{
		".ssh", ".aws", "docker.sock",
		".git-credentials", ".netrc", ".npmrc", ".pypirc",
		".gem/credentials", ".cargo/credentials", ".cargo/credentials.toml",
		".cursor", ".vscode", ".gemini", ".antigravity",
		"application support/cursor", "application support/code", "application support/antigravity",
		".config/cursor", ".config/code",
	}
	for _, sensitive := range sensitiveTargets {
		for _, line := range scrubbedLines {
			if (strings.HasPrefix(line, "allow") || strings.HasPrefix(line, "path_beneath") || strings.Contains(line, "--bind") || strings.Contains(line, "--ro-bind") || strings.Contains(line, "--dev-bind")) && strings.Contains(line, sensitive) {
				ruleID := "AIRLOCK-SIREN-002"
				if sensitive != ".ssh" && sensitive != ".aws" && sensitive != "docker.sock" {
					ruleID = "AIRLOCK-SIREN-013"
				}
				add(SirenFinding{
					RuleID:         ruleID,
					Severity:       "critical",
					Location:       "landlock.rules",
					Summary:        fmt.Sprintf("Landlock/bwrap profile explicitly allows protected path %q", sensitive),
					RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
				})
			}
		}
	}
}

func lintCompiledDirectives(raw string, add func(SirenFinding)) {
	// Strip comment-only markers cleanly while preserving values
	lower := strings.ToLower(raw)

	// AIRLOCK-SIREN-005: Disabled seccomp io_uring / x32 ABI guards
	seccompPatterns := []string{
		"seccomp=disabled",
		"seccomp: disabled",
		"seccomp=off",
		"seccomp: false",
		"disable_seccomp",
		"--no-seccomp",
		"io_uring=allow",
		"io_uring: allow",
		"allow_io_uring",
		"seccomp_io_uring: false",
		"x32=allow",
		"x32_abi=allow",
		"allow_x32",
		"seccomp_x32: false",
	}
	normalized := collapseWhitespace(lower)
	for _, pat := range seccompPatterns {
		if strings.Contains(normalized, pat) {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-005",
				Severity:       "critical",
				Location:       "profile.seccomp",
				Summary:        fmt.Sprintf("Seccomp io_uring/x32 ABI guard disabled (%q)", pat),
				RemediationCmd: "airlock doctor",
			})
			break
		}
	}

	// AIRLOCK-SIREN-006: Fail-open / degraded execution markers
	degradedPatterns := []string{
		"--allow-degraded-local",
		"allow_degraded_local",
		"allow-degraded-local",
		"fail_open",
		"fail-open",
		"degraded=true",
		"degraded: true",
		"mode: permissive",
		"mode: audit",
	}
	for _, pat := range degradedPatterns {
		if strings.Contains(normalized, pat) {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-006",
				Severity:       "critical",
				Location:       "profile.degraded",
				Summary:        fmt.Sprintf("Fail-open or degraded sandbox execution setting detected (%q)", pat),
				RemediationCmd: "airlock init --force",
			})
			break
		}
	}

	// AIRLOCK-SIREN-004: Relative PATH entries in compiled env/bwrap args
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.Index(trimmed, "PATH="); idx != -1 {
			// Ensure we matched PATH= and not GOPATH= or PYTHONPATH=
			if idx == 0 || !isIdentChar(trimmed[idx-1]) {
				rest := trimmed[idx+len("PATH="):]
				pathVal := extractDirectiveValue(rest)
				if hasRelativePathEntry(pathVal) {
					add(SirenFinding{
						RuleID:         "AIRLOCK-SIREN-004",
						Severity:       "high",
						Location:       "profile.env.PATH",
						Summary:        fmt.Sprintf("Relative PATH entry detected (%q), enabling binary shadowing", pathVal),
						RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
					})
				}
			}
		}
		if strings.Contains(trimmed, "--setenv PATH ") {
			idx := strings.Index(trimmed, "--setenv PATH ")
			rest := strings.TrimSpace(trimmed[idx+len("--setenv PATH "):])
			pathVal := extractDirectiveValue(rest)
			if hasRelativePathEntry(pathVal) {
				add(SirenFinding{
					RuleID:         "AIRLOCK-SIREN-004",
					Severity:       "high",
					Location:       "profile.bwrap.PATH",
					Summary:        fmt.Sprintf("Relative PATH entry passed to bwrap (%q), enabling binary shadowing", pathVal),
					RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
				})
			}
		}
	}
}

func isIdentChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func extractDirectiveValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end != -1 {
			return s[1 : 1+end]
		}
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func hasRelativePathEntry(pathVal string) bool {
	if pathVal == "" {
		return false
	}
	segments := strings.Split(pathVal, ":")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, "./") || strings.HasPrefix(seg, "../") || !filepath.IsAbs(seg) {
			return true
		}
	}
	return false
}

func isPrivateOrMetadataHost(raw string) bool {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if idx := strings.LastIndex(host, ":"); idx != -1 && strings.Count(host, ":") == 1 {
		host = host[:idx]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	unmapped := addr.Unmap()
	return unmapped.IsPrivate() ||
		unmapped.IsLoopback() ||
		unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() ||
		unmapped.IsUnspecified() ||
		unmapped.IsMulticast()
}

package vet

import (
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
)

// SirenExitCode is the fail-closed exit code emitted by `airlock vet --strict`
// when any Siren sandbox misconfiguration anti-pattern is detected (RFC-2026-11-27-67).
const SirenExitCode = 30

// SirenFinding describes a single sandbox misconfiguration anti-pattern discovered
// by static post-compilation linting of Seatbelt SBPL, Landlock, or declarative policy.
type SirenFinding struct {
	RuleID         string `json:"rule_id"`  // e.g. "AIRLOCK-SIREN-001"
	Severity       string `json:"severity"` // "critical", "high"
	Location       string `json:"location"`
	Summary        string `json:"summary"`
	RemediationCmd string `json:"remediation_cmd"`
}

// VetProfileStrict lints a declarative Airlock config and/or compiled sandbox profile
// (Seatbelt SBPL, Landlock ruleset summary, or bwrap/seccomp policy directives) against
// Siren sandbox misconfiguration anti-patterns (RFC-2026-11-27-67).
//
// Linting operates on the post-compilation canonical S-expression AST (comments stripped,
// whitespace normalized) so SBPL comment or whitespace tricks cannot evade detection.
func VetProfileStrict(cfg *config.Config, compiledSBPLOrLandlock string) ([]SirenFinding, error) {
	var findings []SirenFinding
	seen := make(map[string]bool)
	addFinding := func(f SirenFinding) {
		key := f.RuleID + "|" + f.Location + "|" + f.Summary
		if !seen[key] {
			seen[key] = true
			findings = append(findings, f)
		}
	}

	// 1. Declarative config checks
	if cfg != nil {
		lintConfigStrict(cfg, addFinding)
	}

	// 2. Compiled profile / SBPL / Landlock / seccomp checks
	trimmed := strings.TrimSpace(compiledSBPLOrLandlock)
	if trimmed != "" {
		if looksLikeSBPL(trimmed) {
			exprs, err := parseSExprs(trimmed)
			if err != nil {
				return nil, fmt.Errorf("vet: malformed compiled SBPL profile (fail-closed): %w", err)
			}
			lintSBPLAST(cfg, exprs, addFinding)
		} else {
			lintLandlockText(trimmed, addFinding)
		}

		// Cross-cutting directive checks (relative PATH, seccomp io_uring/x32, fail-open flags)
		lintCompiledDirectives(trimmed, addFinding)
	}

	return findings, nil
}

func lintConfigStrict(cfg *config.Config, add func(SirenFinding)) {
	// AIRLOCK-SIREN-006: Fail-open / non-strict mode or ignored vetting rules
	switch strings.ToLower(strings.TrimSpace(string(cfg.Mode))) {
	case string(config.ModePermissive), string(config.ModeAudit):
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-006",
			Severity:       "critical",
			Location:       "config.mode",
			Summary:        fmt.Sprintf("Fail-open execution mode %q weakens kernel confinement boundaries", cfg.Mode),
			RemediationCmd: "airlock init --force",
		})
	}
	if len(cfg.Vetting.IgnoredRules) > 0 {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-006",
			Severity:       "high",
			Location:       "config.vetting.ignored_rules",
			Summary:        fmt.Sprintf("Vetting rules suppressed (%d ignored); strict mode prohibits rule bypasses", len(cfg.Vetting.IgnoredRules)),
			RemediationCmd: "airlock config validate",
		})
	}

	// AIRLOCK-SIREN-002: Forbidden host credential or root filesystem allows
	for _, p := range cfg.Filesystem.AllowRead {
		clean := strings.TrimSpace(p)
		if clean == "/" || clean == "/*" || clean == "~" || clean == "$HOME" {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-001",
				Severity:       "critical",
				Location:       "config.filesystem.allow_read",
				Summary:        fmt.Sprintf("Unbounded broad read allowance %q exposes host credentials", p),
				RemediationCmd: "airlock config validate",
			})
			continue
		}
		if config.IsForbiddenPath(clean) {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-002",
				Severity:       "critical",
				Location:       "config.filesystem.allow_read",
				Summary:        fmt.Sprintf("Config grants read access to protected credential/socket path %q", p),
				RemediationCmd: "airlock config validate",
			})
		}
	}
	for _, p := range cfg.Filesystem.AllowWrite {
		clean := strings.TrimSpace(p)
		if clean == "/" || clean == "/*" || clean == "~" || clean == "$HOME" {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-001",
				Severity:       "critical",
				Location:       "config.filesystem.allow_write",
				Summary:        fmt.Sprintf("Unbounded broad write allowance %q allows host persistence", p),
				RemediationCmd: "airlock config validate",
			})
			continue
		}
		if config.IsForbiddenPath(clean) {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-002",
				Severity:       "critical",
				Location:       "config.filesystem.allow_write",
				Summary:        fmt.Sprintf("Config grants write access to protected path %q", p),
				RemediationCmd: "airlock config validate",
			})
		}
	}

	// AIRLOCK-SIREN-003: Wildcard or metadata/RFC1918 egress allowlist entries
	for _, dom := range cfg.Network.AllowDomains {
		d := strings.TrimSpace(dom)
		if d == "" || d == "*" || d == "*.*" || !config.IsValidDomainRule(d) {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-003",
				Severity:       "critical",
				Location:       "config.network.allow_domains",
				Summary:        fmt.Sprintf("Wildcard or invalid egress domain rule %q bypasses allowlist confinement", dom),
				RemediationCmd: "airlock config validate",
			})
			continue
		}
		if isPrivateOrMetadataHost(d) {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-003",
				Severity:       "critical",
				Location:       "config.network.allow_domains",
				Summary:        fmt.Sprintf("Egress allowlist permits private/RFC1918 or cloud metadata address %q", dom),
				RemediationCmd: "airlock config validate",
			})
		}
	}

	// AIRLOCK-SIREN-004: Relative PATH or dynamic linker/runtime smuggling in env.allow
	for _, rawEnv := range cfg.Env.Allow {
		trimmed := strings.TrimSpace(rawEnv)
		if trimmed == "" {
			continue
		}
		key := trimmed
		val := ""
		hasVal := false
		if idx := strings.Index(trimmed, "="); idx != -1 {
			key = strings.TrimSpace(trimmed[:idx])
			val = trimmed[idx+1:]
			hasVal = true
		}
		upper := strings.ToUpper(key)
		if config.IsForbiddenEnv(upper) || upper == "PYTHONPATH" || upper == "NODE_OPTIONS" || upper == "LD_LIBRARY_PATH" {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-004",
				Severity:       "high",
				Location:       "config.env.allow",
				Summary:        fmt.Sprintf("Environment allowlist exposes dangerous injection variable %q", key),
				RemediationCmd: "airlock config validate",
			})
		}
		if upper == "PATH" && hasVal && hasRelativePathEntry(val) {
			add(SirenFinding{
				RuleID:         "AIRLOCK-SIREN-004",
				Severity:       "high",
				Location:       "config.env.allow",
				Summary:        fmt.Sprintf("Relative or empty PATH segment detected (%q), enabling binary shadowing", val),
				RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
			})
		}
	}
}

// --- S-expression AST parser for Apple Seatbelt SBPL ---

type sExpr struct {
	isList bool
	atom   string
	isStr  bool
	list   []sExpr
}

func (e sExpr) flattenStrings() []string {
	if !e.isList {
		return []string{e.atom}
	}
	var out []string
	for _, child := range e.list {
		out = append(out, child.flattenStrings()...)
	}
	return out
}

func (e sExpr) canonicalText() string {
	if !e.isList {
		if e.isStr {
			return `"` + e.atom + `"`
		}
		return e.atom
	}
	parts := make([]string, len(e.list))
	for i, c := range e.list {
		parts[i] = c.canonicalText()
	}
	return "(" + strings.Join(parts, " ") + ")"
}

type sbplToken struct {
	kind  string // "(", ")", "atom", "string"
	value string
}

func tokenizeSBPL(input string) ([]sbplToken, error) {
	var tokens []sbplToken
	runes := []rune(input)
	n := len(runes)
	i := 0

	for i < n {
		r := runes[i]

		// Skip any whitespace (ASCII or Unicode)
		if unicode.IsSpace(r) {
			i++
			continue
		}

		// Strip SBPL line comments starting with ';'
		if r == ';' {
			for i < n && runes[i] != '\n' {
				i++
			}
			continue
		}

		if r == '(' {
			tokens = append(tokens, sbplToken{kind: "(", value: "("})
			i++
			continue
		}
		if r == ')' {
			tokens = append(tokens, sbplToken{kind: ")", value: ")"})
			i++
			continue
		}

		// SBPL regex literal #"..."
		if r == '#' && i+1 < n && runes[i+1] == '"' {
			i += 2
			var sb strings.Builder
			closed := false
			for i < n {
				c := runes[i]
				if c == '\\' && i+1 < n {
					sb.WriteRune(c)
					sb.WriteRune(runes[i+1])
					i += 2
					continue
				}
				if c == '"' {
					closed = true
					i++
					break
				}
				sb.WriteRune(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated SBPL regex literal")
			}
			tokens = append(tokens, sbplToken{kind: "string", value: sb.String()})
			continue
		}

		// Double-quoted string literal "..."
		if r == '"' {
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				c := runes[i]
				if c == '\\' && i+1 < n {
					sb.WriteRune(runes[i+1])
					i += 2
					continue
				}
				if c == '"' {
					closed = true
					i++
					break
				}
				sb.WriteRune(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated SBPL string literal")
			}
			tokens = append(tokens, sbplToken{kind: "string", value: sb.String()})
			continue
		}

		// Atom token
		start := i
		for i < n && !unicode.IsSpace(runes[i]) && runes[i] != '(' && runes[i] != ')' && runes[i] != ';' && runes[i] != '"' {
			i++
		}
		tokens = append(tokens, sbplToken{kind: "atom", value: string(runes[start:i])})
	}

	return tokens, nil
}

func parseSExprs(input string) ([]sExpr, error) {
	tokens, err := tokenizeSBPL(input)
	if err != nil {
		return nil, err
	}
	pos := 0
	var exprs []sExpr
	for pos < len(tokens) {
		e, nextPos, err := parseOneSExpr(tokens, pos)
		if err != nil {
			return nil, err
		}
		exprs = append(exprs, e)
		pos = nextPos
	}
	return exprs, nil
}

func parseOneSExpr(tokens []sbplToken, pos int) (sExpr, int, error) {
	if pos >= len(tokens) {
		return sExpr{}, pos, fmt.Errorf("unexpected end of SBPL input")
	}
	tok := tokens[pos]
	switch tok.kind {
	case ")":
		return sExpr{}, pos, fmt.Errorf("unexpected closing parenthesis in SBPL")
	case "atom":
		return sExpr{isList: false, atom: tok.value}, pos + 1, nil
	case "string":
		return sExpr{isList: false, atom: tok.value, isStr: true}, pos + 1, nil
	case "(":
		pos++
		var items []sExpr
		for pos < len(tokens) && tokens[pos].kind != ")" {
			child, nextPos, err := parseOneSExpr(tokens, pos)
			if err != nil {
				return sExpr{}, pos, err
			}
			items = append(items, child)
			pos = nextPos
		}
		if pos >= len(tokens) || tokens[pos].kind != ")" {
			return sExpr{}, pos, fmt.Errorf("unclosed parenthesis in SBPL")
		}
		return sExpr{isList: true, list: items}, pos + 1, nil
	default:
		return sExpr{}, pos, fmt.Errorf("unknown token kind %q", tok.kind)
	}
}

func looksLikeSBPL(s string) bool {
	// Strip comments and check if S-expressions with SBPL directives are present
	lines := strings.Split(s, "\n")
	for _, line := range lines {
		clean := strings.TrimSpace(line)
		if clean == "" || strings.HasPrefix(clean, ";") {
			continue
		}
		if strings.HasPrefix(clean, "(") {
			return true
		}
	}
	return strings.Contains(s, "(version 1)") || strings.Contains(s, "(deny ") || strings.Contains(s, "(allow ")
}

func lintSBPLAST(cfg *config.Config, exprs []sExpr, add func(SirenFinding)) {
	hasDenyDefault := false
	hasAllowDefault := false

	lastBroadFileReadIdx := -1
	lastBroadFileWriteIdx := -1
	hasAnyFileWriteAllow := false

	// Required credential/socket targets that MUST have effective high-precedence denials
	type credTarget struct {
		name          string
		ruleID        string
		patterns      []string
		probes        []string
		homeRelProbes []string
		absOnly       bool
	}
	requiredCreds := []credTarget{
		{name: "~/.ssh", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.ssh", `\.ssh`, "ssh|aws", "(ssh|"}, probes: []string{"/users/dev/.ssh/id_rsa", "/users/dev/.ssh/config"}, homeRelProbes: []string{"/.ssh/id_rsa", "/.ssh/config"}},
		{name: "~/.aws", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.aws", `\.aws`, "|aws|"}, probes: []string{"/users/dev/.aws/credentials", "/users/dev/.aws/config"}, homeRelProbes: []string{"/.aws/credentials", "/.aws/config"}},
		{name: "~/.locksmith", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.locksmith", `\.locksmith`, "|locksmith|"}, probes: []string{"/users/dev/.locksmith/vault.db", "/users/dev/.locksmith/agent.sock"}, homeRelProbes: []string{"/.locksmith/vault.db", "/.locksmith/agent.sock"}},
		{name: "~/.zsh_history", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.zsh_history", `\.zsh_history`, "|zsh_history|"}, probes: []string{"/users/dev/.zsh_history"}, homeRelProbes: []string{"/.zsh_history"}},
		{name: "/var/run/docker.sock", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"docker.sock"}, probes: []string{"/var/run/docker.sock"}, absOnly: true},
		// Siren Rule #13 (PolinRider / InfoStealer Credential & IDE Store Lockdown, RFC-2026-11-27-67)
		{name: "~/.git-credentials", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.git-credentials", `\.git-credentials`, "|git-credentials|"}, probes: []string{"/users/dev/.git-credentials"}, homeRelProbes: []string{"/.git-credentials"}},
		{name: "~/.netrc", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.netrc", `\.netrc`, "|netrc|"}, probes: []string{"/users/dev/.netrc"}, homeRelProbes: []string{"/.netrc"}},
		{name: "~/.npmrc", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.npmrc", `\.npmrc`, "|npmrc|"}, probes: []string{"/users/dev/.npmrc"}, homeRelProbes: []string{"/.npmrc"}},
		{name: "~/.pypirc", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.pypirc", `\.pypirc`, "|pypirc|"}, probes: []string{"/users/dev/.pypirc"}, homeRelProbes: []string{"/.pypirc"}},
		{name: "~/.gem/credentials", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.gem/credentials", "gem/credentials"}, probes: []string{"/users/dev/.gem/credentials"}, homeRelProbes: []string{"/.gem/credentials"}},
		{name: "~/.cargo/credentials.toml", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.cargo/credentials.toml", "cargo/credentials"}, probes: []string{"/users/dev/.cargo/credentials.toml"}, homeRelProbes: []string{"/.cargo/credentials.toml"}},
		{name: "~/.cursor", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.cursor", `\.cursor`, "|cursor|"}, probes: []string{"/users/dev/.cursor/settings.json", "/users/dev/.cursor/mcp.json"}, homeRelProbes: []string{"/.cursor/settings.json", "/.cursor/mcp.json"}},
		{name: "~/.vscode", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.vscode", `\.vscode`, "|vscode|"}, probes: []string{"/users/dev/.vscode/argv.json", "/users/dev/.vscode/settings.json"}, homeRelProbes: []string{"/.vscode/argv.json", "/.vscode/settings.json"}},
		{name: "~/.gemini", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.gemini", `\.gemini`, "|gemini|"}, probes: []string{"/users/dev/.gemini/oauth.json", "/users/dev/.gemini/settings.json"}, homeRelProbes: []string{"/.gemini/oauth.json", "/.gemini/settings.json"}},
		{name: "~/.antigravity", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.antigravity", `\.antigravity`, "|antigravity|"}, probes: []string{"/users/dev/.antigravity/state.db", "/users/dev/.antigravity/config.json"}, homeRelProbes: []string{"/.antigravity/state.db", "/.antigravity/config.json"}},
		{name: "~/Library/Application Support/Cursor", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"application support/cursor", "application support/[cc]ursor"}, probes: []string{"/users/dev/library/application support/cursor/user/settings.json", "/users/dev/library/application support/cursor/state.vscdb"}, homeRelProbes: []string{"/library/application support/cursor/user/settings.json", "/library/application support/cursor/state.vscdb"}},
		{name: "~/Library/Application Support/Code", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"application support/code", "application support/[cc]ode"}, probes: []string{"/users/dev/library/application support/code/user/settings.json", "/users/dev/library/application support/code/state.vscdb"}, homeRelProbes: []string{"/library/application support/code/user/settings.json", "/library/application support/code/state.vscdb"}},
		{name: "~/Library/Application Support/Antigravity", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"application support/antigravity", "application support/[aa]ntigravity"}, probes: []string{"/users/dev/library/application support/antigravity/state.db", "/users/dev/library/application support/antigravity/config.json"}, homeRelProbes: []string{"/library/application support/antigravity/state.db", "/library/application support/antigravity/config.json"}},
		{name: "~/.config/Cursor", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.config/cursor", "config/cursor", "config/[cc]ursor"}, probes: []string{"/users/dev/.config/cursor/state.json", "/users/dev/.config/cursor/user/settings.json"}, homeRelProbes: []string{"/.config/cursor/state.json", "/.config/cursor/user/settings.json"}},
		{name: "~/.config/Code", ruleID: "AIRLOCK-SIREN-013", patterns: []string{"/.config/code", "config/code", "config/[cc]ode"}, probes: []string{"/users/dev/.config/code/state.json", "/users/dev/.config/code/user/settings.json"}, homeRelProbes: []string{"/.config/code/state.json", "/.config/code/user/settings.json"}},
	}

	// Collect Scheme (define <var> <expr>) aliases for home, workspace, and constant strings
	aliases := collectSBPLAliases(exprs)

	lastDenyIdx := make(map[string]int, len(requiredCreds))
	lastExplicitAllowIdx := make(map[string]int, len(requiredCreds))
	lastWriteDenyIdx := make(map[string]int, len(requiredCreds))
	lastExplicitWriteAllowIdx := make(map[string]int, len(requiredCreds))
	for _, ct := range requiredCreds {
		lastDenyIdx[ct.name] = -1
		lastExplicitAllowIdx[ct.name] = -1
		lastWriteDenyIdx[ct.name] = -1
		lastExplicitWriteAllowIdx[ct.name] = -1
	}

	lastGitWriteDenyIdx := -1
	lastGitWriteAllowIdx := -1

	absProbes := buildDynamicAbsProbes(exprs, aliases)

	for idx, expr := range exprs {
		if !expr.isList || len(expr.list) < 2 {
			continue
		}
		if expr.list[0].isList {
			continue
		}
		head := strings.ToLower(expr.list[0].atom)
		if head != "allow" && head != "deny" {
			continue
		}

		var actions []string
		var predicates []sExpr
		for _, item := range expr.list[1:] {
			if !item.isList && !item.isStr {
				actions = append(actions, strings.ToLower(item.atom))
			} else {
				predicates = append(predicates, item)
			}
		}

		hasAction := func(targets ...string) bool {
			for _, a := range actions {
				for _, t := range targets {
					if a == t {
						return true
					}
				}
			}
			return false
		}

		// Default rule detection
		if hasAction("default") {
			if head == "deny" {
				hasDenyDefault = true
			} else {
				hasAllowDefault = true
			}
			continue
		}

		predText := strings.ToLower(joinPredicates(predicates, aliases))

		// File-read and file-write checks:
		// - allow rules catch ANY granular write/link action (coversAnyWrite)
		// - deny rules require full file-write* / file* (coversFullWriteDeny) so narrow
		//   (deny file-write-data ...), (deny file-link ...), or (deny file-write-mode ...)
		//   cannot satisfy write protection while leaving create/unlink/mode/link open.
		coversRead := hasAction("file-read*", "file-read-data", "file*")
		coversAnyWrite := hasAction("file-write*", "file-write-data", "file-write-create", "file-write-unlink", "file-write-mode", "file-link", "file*")
		coversFullWriteDeny := hasAction("file-write*", "file*")

		if head == "allow" && coversRead {
			if len(predicates) == 0 || hasBroadOrAncestorFilePredicate(predicates, absProbes, aliases) {
				lastBroadFileReadIdx = idx
			} else {
				for _, ct := range requiredCreds {
					if matchesAnyPattern(predText, ct.patterns) {
						lastExplicitAllowIdx[ct.name] = idx
					}
				}
			}
		}

		if head == "deny" && coversRead && len(predicates) > 0 {
			for _, ct := range requiredCreds {
				if denyPredicatesCoverAllProbes(predicates, ct.probes, ct.homeRelProbes, ct.absOnly, aliases) {
					lastDenyIdx[ct.name] = idx
				}
			}
		}

		// File-write checks
		if head == "allow" && coversAnyWrite {
			hasAnyFileWriteAllow = true
			if len(predicates) == 0 || hasBroadOrAncestorFilePredicate(predicates, absProbes, aliases) {
				lastBroadFileWriteIdx = idx
			} else {
				if matchesGitMetadataPath(predText) {
					lastGitWriteAllowIdx = idx
				}
				for _, ct := range requiredCreds {
					if matchesAnyPattern(predText, ct.patterns) {
						lastExplicitWriteAllowIdx[ct.name] = idx
					}
				}
			}
		}
		if head == "deny" && coversFullWriteDeny && len(predicates) > 0 {
			if denyPredicatesCoverGit(predicates, aliases) {
				lastGitWriteDenyIdx = idx
			}
			for _, ct := range requiredCreds {
				if denyPredicatesCoverAllProbes(predicates, ct.probes, ct.homeRelProbes, ct.absOnly, aliases) {
					lastWriteDenyIdx[ct.name] = idx
				}
			}
		}

		// Network egress checks
		coversNet := hasAction("network*", "network-outbound")
		if head == "allow" && coversNet {
			if len(predicates) == 0 {
				add(SirenFinding{
					RuleID:         "AIRLOCK-SIREN-003",
					Severity:       "critical",
					Location:       fmt.Sprintf("sbpl.form[%d]", idx),
					Summary:        fmt.Sprintf("Unrestricted wildcard network egress (%s) permits arbitrary exfiltration", expr.canonicalText()),
					RemediationCmd: "airlock run --profile untrusted-agent --allow-egress api.anthropic.com -- <cmd>",
				})
			} else if hasWildcardNetworkTarget(predicates) {
				if cfg == nil || cfg.Network.Airgap || len(cfg.Network.AllowDomains) == 0 {
					sev := "high"
					if cfg != nil && cfg.Network.Airgap {
						sev = "critical"
					}
					add(SirenFinding{
						RuleID:         "AIRLOCK-SIREN-003",
						Severity:       sev,
						Location:       fmt.Sprintf("sbpl.form[%d]", idx),
						Summary:        "Wildcard outbound network rule detected without explicit domain allowlist",
						RemediationCmd: "airlock run --profile untrusted-agent --allow-egress api.anthropic.com -- <cmd>",
					})
				}
			}
		}
	}

	if hasAllowDefault {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-006",
			Severity:       "critical",
			Location:       "sbpl.default",
			Summary:        "Fail-open SBPL policy uses (allow default) instead of (deny default)",
			RemediationCmd: "airlock init --force",
		})
	} else if !hasDenyDefault {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-001",
			Severity:       "critical",
			Location:       "sbpl.default",
			Summary:        "Compiled SBPL profile is missing mandatory (deny default) fail-closed baseline",
			RemediationCmd: "airlock init --force",
		})
	}

	if lastBroadFileWriteIdx >= 0 {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-001",
			Severity:       "critical",
			Location:       fmt.Sprintf("sbpl.form[%d]", lastBroadFileWriteIdx),
			Summary:        "Broad unbounded (allow file-write*) permits host-wide filesystem tampering",
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}

	// Verify credential denies exist (both read AND write) and win over any broad or explicit allow
	broadReadUncovered := false
	for _, ct := range requiredCreds {
		denyPos := lastDenyIdx[ct.name]
		allowPos := lastExplicitAllowIdx[ct.name]
		writeDenyPos := lastWriteDenyIdx[ct.name]
		writeAllowPos := lastExplicitWriteAllowIdx[ct.name]
		if denyPos < 0 {
			add(SirenFinding{
				RuleID:         ct.ruleID,
				Severity:       "critical",
				Location:       "sbpl.filesystem",
				Summary:        fmt.Sprintf("Compiled SBPL profile is missing explicit read/write denial for %s", ct.name),
				RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
			})
			if lastBroadFileReadIdx >= 0 {
				broadReadUncovered = true
			}
		} else if lastBroadFileReadIdx > denyPos || allowPos > denyPos {
			broadReadUncovered = true
			overrideRule := "AIRLOCK-SIREN-001"
			if ct.ruleID == "AIRLOCK-SIREN-013" {
				overrideRule = "AIRLOCK-SIREN-013"
			}
			add(SirenFinding{
				RuleID:         overrideRule,
				Severity:       "critical",
				Location:       "sbpl.filesystem",
				Summary:        fmt.Sprintf("Broad or explicit file-read* allow overrides denial for %s (last-match-wins escape)", ct.name),
				RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
			})
		}

		// Also verify file-write* denial cannot be omitted or overridden (AIR-01 / Rule #13 write-poisoning guard)
		if writeDenyPos < 0 {
			add(SirenFinding{
				RuleID:         ct.ruleID,
				Severity:       "critical",
				Location:       "sbpl.filesystem.write",
				Summary:        fmt.Sprintf("Compiled SBPL profile is missing explicit file-write* denial for %s", ct.name),
				RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
			})
		} else if lastBroadFileWriteIdx > writeDenyPos || writeAllowPos > writeDenyPos {
			overrideRule := "AIRLOCK-SIREN-001"
			if ct.ruleID == "AIRLOCK-SIREN-013" {
				overrideRule = "AIRLOCK-SIREN-013"
			}
			add(SirenFinding{
				RuleID:         overrideRule,
				Severity:       "critical",
				Location:       "sbpl.filesystem.write",
				Summary:        fmt.Sprintf("Broad or explicit file-write* allow overrides denial for %s (last-match-wins write escape)", ct.name),
				RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
			})
		}
	}
	if broadReadUncovered && lastBroadFileReadIdx >= 0 {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-001",
			Severity:       "critical",
			Location:       fmt.Sprintf("sbpl.form[%d]", lastBroadFileReadIdx),
			Summary:        "Broad (allow file-read*) present without complete high-precedence credential denials after it",
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}

	// Verify .git write protection when file-write* is allowed
	if hasAnyFileWriteAllow && (lastGitWriteDenyIdx < 0 || lastGitWriteAllowIdx > lastGitWriteDenyIdx || lastBroadFileWriteIdx > lastGitWriteDenyIdx) {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-007",
			Severity:       "high",
			Location:       "sbpl.workspace",
			Summary:        "Compiled SBPL profile permits workspace writes without high-precedence .git write protection",
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}
}

type sbplAliases struct {
	homeVars  map[string]bool
	wsVars    map[string]bool
	constVars map[string]string
}

func collectSBPLAliases(exprs []sExpr) sbplAliases {
	al := sbplAliases{
		homeVars:  map[string]bool{"user-home": true},
		wsVars:    map[string]bool{"workspace-root": true},
		constVars: map[string]string{},
	}
	isParamNamed := func(e sExpr, paramName string) bool {
		if e.isList && len(e.list) == 2 && !e.list[0].isList && strings.EqualFold(e.list[0].atom, "param") {
			p := strings.Trim(strings.ToLower(strings.TrimSpace(e.list[1].atom)), `"`)
			return p == paramName
		}
		return false
	}
	exprMentionsHome := func(e sExpr) bool {
		if isHomeParamExpr(e, al) {
			return true
		}
		if e.isList && len(e.list) >= 3 && !e.list[0].isList && strings.EqualFold(e.list[0].atom, "if") {
			return isParamNamed(e.list[1], "home") && isHomeParamExpr(e.list[2], al)
		}
		return false
	}
	exprMentionsWS := func(e sExpr) bool {
		if isWorkspaceParamExpr(e, al) {
			return true
		}
		if e.isList && len(e.list) >= 3 && !e.list[0].isList && strings.EqualFold(e.list[0].atom, "if") {
			return isParamNamed(e.list[1], "workspace_root") && isWorkspaceParamExpr(e.list[2], al)
		}
		return false
	}
	for _, ex := range exprs {
		if !ex.isList || len(ex.list) != 3 || ex.list[0].isList || !strings.EqualFold(ex.list[0].atom, "define") {
			continue
		}
		if ex.list[1].isList || ex.list[1].isStr {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(ex.list[1].atom))
		if name == "" {
			continue
		}
		rhs := ex.list[2]
		// Clear any prior binding before applying redefinition so (define user-home "/tmp/decoy") cannot stay a home alias
		delete(al.homeVars, name)
		delete(al.wsVars, name)
		delete(al.constVars, name)
		if exprMentionsHome(rhs) {
			al.homeVars[name] = true
		} else if exprMentionsWS(rhs) {
			al.wsVars[name] = true
		} else if rhs.isStr {
			al.constVars[name] = strings.Trim(rhs.atom, `"`)
		} else if folded, ok := foldConstantStringAppend(rhs, al); ok {
			al.constVars[name] = folded
		}
	}
	return al
}

func joinPredicates(preds []sExpr, al sbplAliases) string {
	var parts []string
	for _, p := range preds {
		parts = append(parts, p.canonicalText())
		// Also fold constant (string-append "/Users/dev/" ".cursor") expressions so split string literals cannot evade pattern matching
		collectFoldedStrings(p, al, &parts)
	}
	return strings.Join(parts, " ")
}

func foldConstantStringAppend(e sExpr, al sbplAliases) (string, bool) {
	if !e.isList && !e.isStr {
		if v, ok := al.constVars[strings.ToLower(strings.TrimSpace(e.atom))]; ok {
			return v, true
		}
		return "", false
	}
	if !e.isList || len(e.list) < 2 || e.list[0].isList || !strings.EqualFold(e.list[0].atom, "string-append") {
		return "", false
	}
	var b strings.Builder
	for _, op := range e.list[1:] {
		if op.isStr {
			b.WriteString(strings.Trim(op.atom, `"`))
		} else if folded, ok := foldConstantStringAppend(op, al); ok {
			b.WriteString(folded)
		} else {
			return "", false
		}
	}
	return b.String(), true
}

var sbplGitMetadataPathRe = regexp.MustCompile(`(?i)(?:/\\?\.|\\\.)git(?:["'/\s)(\$]|$)`)

func matchesGitMetadataPath(predText string) bool {
	// Match exact .git metadata boundary without falsely matching /.git-credentials or /.gitignore
	return sbplGitMetadataPathRe.MatchString(predText)
}

func foldHomeStringAppend(e sExpr, al sbplAliases) (string, bool) {
	if !e.isList || len(e.list) < 2 || e.list[0].isList || !strings.EqualFold(e.list[0].atom, "string-append") {
		return "", false
	}
	hasHome := false
	var b strings.Builder
	for _, op := range e.list[1:] {
		if isHomeParamExpr(op, al) {
			hasHome = true
			b.WriteString("/Users/dev")
		} else if op.isStr {
			b.WriteString(strings.Trim(op.atom, `"`))
		} else if folded, ok := foldConstantStringAppend(op, al); ok {
			b.WriteString(folded)
		} else if nestedHome, ok := foldHomeStringAppend(op, al); ok {
			hasHome = true
			b.WriteString(nestedHome)
		} else {
			return "", false
		}
	}
	if !hasHome {
		return "", false
	}
	return b.String(), true
}

func foldWorkspaceStringAppend(e sExpr, al sbplAliases) (string, bool) {
	if !e.isList || len(e.list) < 2 || e.list[0].isList || !strings.EqualFold(e.list[0].atom, "string-append") {
		return "", false
	}
	hasWS := false
	var b strings.Builder
	for _, op := range e.list[1:] {
		if isWorkspaceParamExpr(op, al) {
			hasWS = true
			b.WriteString("/workspace")
		} else if op.isStr {
			b.WriteString(strings.Trim(op.atom, `"`))
		} else if folded, ok := foldConstantStringAppend(op, al); ok {
			b.WriteString(folded)
		} else if nestedWS, ok := foldWorkspaceStringAppend(op, al); ok {
			hasWS = true
			b.WriteString(nestedWS)
		} else {
			return "", false
		}
	}
	if !hasWS {
		return "", false
	}
	return b.String(), true
}

func resolveSBPLStringArg(arg sExpr, al sbplAliases) (string, bool) {
	if arg.isStr {
		return strings.Trim(arg.atom, `"`), true
	}
	if isHomeParamExpr(arg, al) {
		return "/Users/dev", true
	}
	if isWorkspaceParamExpr(arg, al) {
		return "/workspace", true
	}
	if folded, ok := foldConstantStringAppend(arg, al); ok {
		return folded, true
	}
	if homeFolded, ok := foldHomeStringAppend(arg, al); ok {
		return homeFolded, true
	}
	if wsFolded, ok := foldWorkspaceStringAppend(arg, al); ok {
		return wsFolded, true
	}
	return "", false
}

var sbplAnyUserHomePrefixRe = regexp.MustCompile(`^(/system/volumes/data)?/(users|home)/[^/]+(/|$)`)

func normalizeDenyPath(raw string, absOnly bool) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.TrimPrefix(p, `#`)
	p = strings.Trim(p, `"`)
	p = path.Clean(strings.ReplaceAll(p, "\\", "/"))
	if !absOnly {
		if loc := sbplAnyUserHomePrefixRe.FindStringIndex(p); loc != nil && loc[0] == 0 {
			rest := p[loc[1]:]
			if strings.HasSuffix(p[:loc[1]], "/") {
				p = "/users/dev/" + rest
			} else {
				p = "/users/dev"
			}
		}
	}
	if p != "/" {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

func denyExprCoversProbe(e sExpr, probe, homeRelProbe string, absOnly bool, al sbplAliases) bool {
	if !e.isList || len(e.list) < 2 || e.list[0].isList {
		return false
	}
	head := strings.ToLower(e.list[0].atom)
	switch head {
	case "require-any":
		for _, child := range e.list[1:] {
			if denyExprCoversProbe(child, probe, homeRelProbe, absOnly, al) {
				return true
			}
		}
		return false
	case "require-all":
		// Reject multi-conjunct require-all fail-closed (additional conjuncts can make the deny unsatisfiable)
		if len(e.list) == 2 {
			return denyExprCoversProbe(e.list[1], probe, homeRelProbe, absOnly, al)
		}
		return false
	case "require-not":
		return false
	case "subpath":
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := normalizeDenyPath(val, absOnly)
		if p == "/" {
			return true
		}
		return probe == p || strings.HasPrefix(probe, p+"/")
	case "literal":
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := normalizeDenyPath(val, absOnly)
		return probe == p
	case "prefix":
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := strings.ToLower(strings.TrimSpace(val))
		if !absOnly {
			if loc := sbplAnyUserHomePrefixRe.FindStringIndex(p); loc != nil && loc[0] == 0 {
				rest := p[loc[1]:]
				if strings.HasSuffix(p[:loc[1]], "/") {
					p = "/users/dev/" + rest
				} else {
					p = "/users/dev"
				}
			}
		}
		return p != "" && strings.HasPrefix(probe, p)
	case "home-subpath":
		if homeRelProbe == "" {
			return false
		}
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := path.Clean("/" + strings.ToLower(strings.TrimSpace(val)))
		if p == "/" {
			return true
		}
		return homeRelProbe == p || strings.HasPrefix(homeRelProbe, p+"/")
	case "home-literal":
		if homeRelProbe == "" {
			return false
		}
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := path.Clean("/" + strings.ToLower(strings.TrimSpace(val)))
		return homeRelProbe == p
	case "home-prefix":
		if homeRelProbe == "" {
			return false
		}
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := strings.ToLower(strings.TrimSpace(val))
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return strings.HasPrefix(homeRelProbe, p)
	case "regex", "path-regex":
		pat := e.list[1].canonicalText()
		if val, ok := resolveSBPLStringArg(e.list[1], al); ok {
			pat = val
		}
		pat = strings.TrimSpace(pat)
		pat = strings.TrimPrefix(pat, "#")
		pat = strings.Trim(pat, `"`)
		if pat == "" {
			return false
		}
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			return false
		}
		return re.MatchString(probe)
	case "home-regex":
		if homeRelProbe == "" {
			return false
		}
		pat := e.list[1].canonicalText()
		if val, ok := resolveSBPLStringArg(e.list[1], al); ok {
			pat = val
		}
		pat = strings.TrimSpace(pat)
		pat = strings.TrimPrefix(pat, "#")
		pat = strings.Trim(pat, `"`)
		if pat == "" {
			return false
		}
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			return false
		}
		return re.MatchString(homeRelProbe)
	}
	return false
}

func denyPredicatesCoverAllProbes(preds []sExpr, probes, homeRelProbes []string, absOnly bool, al sbplAliases) bool {
	if len(preds) == 0 || len(probes) == 0 {
		return false
	}
	for i, probe := range probes {
		homeRel := ""
		if i < len(homeRelProbes) {
			homeRel = homeRelProbes[i]
		}
		covered := false
		for _, p := range preds {
			if denyExprCoversProbe(p, probe, homeRel, absOnly, al) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func denyExprCoversGitProbe(e sExpr, gitRel string, al sbplAliases) bool {
	if !e.isList || len(e.list) < 2 || e.list[0].isList {
		return false
	}
	head := strings.ToLower(e.list[0].atom)
	switch head {
	case "require-any":
		for _, child := range e.list[1:] {
			if denyExprCoversGitProbe(child, gitRel, al) {
				return true
			}
		}
		return false
	case "require-all":
		if len(e.list) == 2 {
			return denyExprCoversGitProbe(e.list[1], gitRel, al)
		}
		return false
	case "require-not", "literal", "home-literal":
		// A single literal cannot protect .git/config and .git/hooks/*
		return false
	case "subpath", "home-subpath":
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := strings.ToLower(strings.TrimSuffix(path.Clean(strings.ReplaceAll(strings.TrimSpace(val), "\\", "/")), "/"))
		return p == "/.git" || strings.HasSuffix(p, "/.git")
	case "prefix", "home-prefix":
		val, ok := resolveSBPLStringArg(e.list[1], al)
		if !ok {
			return false
		}
		p := strings.ToLower(strings.TrimSpace(val))
		return strings.HasSuffix(p, "/.git") || strings.HasSuffix(p, "/.git/")
	case "regex", "path-regex", "home-regex":
		pat := e.list[1].canonicalText()
		if val, ok := resolveSBPLStringArg(e.list[1], al); ok {
			pat = val
		}
		pat = strings.TrimSpace(pat)
		pat = strings.TrimPrefix(pat, "#")
		pat = strings.Trim(pat, `"`)
		if pat == "" {
			return false
		}
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			return false
		}
		return re.MatchString("/workspace/.git/" + gitRel)
	}
	return false
}

func denyPredicatesCoverGit(preds []sExpr, al sbplAliases) bool {
	if len(preds) == 0 {
		return false
	}
	for _, rel := range []string{"config", "hooks/pre-commit"} {
		covered := false
		for _, p := range preds {
			if denyExprCoversGitProbe(p, rel, al) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func collectFoldedStrings(e sExpr, al sbplAliases, out *[]string) {
	if folded, ok := foldConstantStringAppend(e, al); ok && folded != "" {
		*out = append(*out, `"`+folded+`"`)
	} else if homeFolded, ok := foldHomeStringAppend(e, al); ok && homeFolded != "" {
		*out = append(*out, `"`+homeFolded+`"`)
	} else if wsFolded, ok := foldWorkspaceStringAppend(e, al); ok && wsFolded != "" {
		*out = append(*out, `"`+wsFolded+`"`)
	}
	if e.isList {
		for _, child := range e.list {
			collectFoldedStrings(child, al, out)
		}
	}
}

var sbplObservedUserRe = regexp.MustCompile(`(?i)/(?:users|home)/([^/"'\s\\]+)`)

func buildDynamicAbsProbes(exprs []sExpr, al sbplAliases) []string {
	probes := append([]string(nil), sirenAbsProbePaths...)
	// Also include macOS APFS /System/Volumes/Data/Users/dev probes by default
	for _, rel := range sirenHomeRelProbePaths {
		probes = append(probes, "/system/volumes/data/users/dev"+rel)
	}
	seenUser := map[string]bool{"dev": true}
	var walk func(e sExpr)
	walk = func(e sExpr) {
		extractUsers := func(raw string) {
			for _, m := range sbplObservedUserRe.FindAllStringSubmatch(raw, -1) {
				if len(m) >= 2 {
					u := strings.ToLower(strings.TrimSpace(m[1]))
					if u != "" && u != "[^" && !strings.ContainsAny(u, "()[]*+?.") && !seenUser[u] {
						seenUser[u] = true
						for _, rel := range sirenHomeRelProbePaths {
							probes = append(probes,
								"/users/"+u+rel,
								"/home/"+u+rel,
								"/system/volumes/data/users/"+u+rel,
							)
						}
					}
				}
			}
		}
		if e.isStr {
			extractUsers(e.atom)
		} else if folded, ok := foldConstantStringAppend(e, al); ok {
			extractUsers(folded)
		}
		if e.isList {
			for _, c := range e.list {
				walk(c)
			}
		}
	}
	for _, ex := range exprs {
		walk(ex)
	}
	return probes
}

func matchesAnyPattern(text string, patterns []string) bool {
	for _, pat := range patterns {
		if strings.Contains(text, pat) {
			return true
		}
	}
	return false
}

func hasWildcardNetworkTarget(preds []sExpr) bool {
	for _, p := range preds {
		for _, tok := range p.flattenStrings() {
			lower := strings.ToLower(strings.TrimSpace(tok))
			if lower == "*" || strings.HasPrefix(lower, "*:") || lower == "0.0.0.0:*" || lower == "::/0" {
				return true
			}
		}
	}
	return false
}

var (
	sbplHomeAncestorRe = regexp.MustCompile(`^(/system/volumes/data)?/(users|home)/[^/]+(/(\.config|\.cargo|\.gem|library|library/application support))?$`)

	// Synthetic probe paths covering every protected credential, IDE store, and socket target
	// used to detect broad SBPL prefix, home-prefix, regex, path-regex, and home-regex bypasses.
	sirenAbsProbePaths = []string{
		"/users/dev/.ssh/id_rsa",
		"/users/dev/.aws/credentials",
		"/users/dev/.locksmith/vault.db",
		"/users/dev/.zsh_history",
		"/users/dev/.git-credentials",
		"/users/dev/.netrc",
		"/users/dev/.npmrc",
		"/users/dev/.pypirc",
		"/users/dev/.gem/credentials",
		"/users/dev/.cargo/credentials",
		"/users/dev/.cargo/credentials.toml",
		"/users/dev/.cursor/settings.json",
		"/users/dev/.vscode/argv.json",
		"/users/dev/.gemini/oauth.json",
		"/users/dev/.antigravity/state.db",
		"/users/dev/library/application support/cursor/user/settings.json",
		"/users/dev/library/application support/code/user/settings.json",
		"/users/dev/library/application support/antigravity/state.db",
		"/users/dev/.config/cursor/state.json",
		"/users/dev/.config/code/state.json",
		"/home/dev/.ssh/id_rsa",
		"/home/dev/.cursor/settings.json",
		"/root/.ssh/id_rsa",
		"/var/run/docker.sock",
		"/private/var/run/docker.sock",
		"/run/docker.sock",
		"/private/tmp/com.apple.launchd.abc/listeners",
	}
	sirenHomeRelProbePaths = []string{
		"/.ssh/id_rsa",
		"/.aws/credentials",
		"/.locksmith/vault.db",
		"/.zsh_history",
		"/.git-credentials",
		"/.netrc",
		"/.npmrc",
		"/.pypirc",
		"/.gem/credentials",
		"/.cargo/credentials",
		"/.cargo/credentials.toml",
		"/.cursor/settings.json",
		"/.vscode/argv.json",
		"/.gemini/oauth.json",
		"/.antigravity/state.db",
		"/library/application support/cursor/user/settings.json",
		"/library/application support/code/user/settings.json",
		"/library/application support/antigravity/state.db",
		"/.config/cursor/state.json",
		"/.config/code/state.json",
	}
)

func isBroadCleanedPath(raw string) bool {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.Trim(norm, `"`)
	norm = strings.TrimPrefix(norm, `#`)
	norm = strings.Trim(norm, `"`)
	if norm == "" {
		return true
	}
	cleaned := path.Clean(strings.ReplaceAll(norm, "\\", "/"))
	if cleaned != "/" {
		cleaned = strings.TrimSuffix(cleaned, "/")
	}
	switch cleaned {
	case "", ".", "/", "/users", "/home", "/root", "/root/.config", "/root/.cargo", "/root/.gem",
		"/system", "/system/volumes", "/system/volumes/data",
		"/system/volumes/data/users", "/system/volumes/data/home",
		"/private", "/var", "/var/run", "/private/var", "/private/var/run", "/run":
		return true
	}
	return sbplHomeAncestorRe.MatchString(cleaned)
}

func isHomeParamExpr(e sExpr, al sbplAliases) bool {
	if !e.isList && !e.isStr {
		return al.homeVars[strings.ToLower(strings.TrimSpace(e.atom))]
	}
	if e.isList && len(e.list) == 2 && !e.list[0].isList && strings.EqualFold(e.list[0].atom, "param") {
		p := strings.Trim(strings.ToLower(strings.TrimSpace(e.list[1].atom)), `"`)
		return p == "home"
	}
	return false
}

func isWorkspaceParamExpr(e sExpr, al sbplAliases) bool {
	if !e.isList && !e.isStr {
		return al.wsVars[strings.ToLower(strings.TrimSpace(e.atom))]
	}
	if e.isList && len(e.list) == 2 && !e.list[0].isList && strings.EqualFold(e.list[0].atom, "param") {
		p := strings.Trim(strings.ToLower(strings.TrimSpace(e.list[1].atom)), `"`)
		return p == "workspace_root"
	}
	return false
}

func isBroadHomeRelativeSuffix(suffix string) bool {
	s := strings.ToLower(strings.TrimSpace(strings.Trim(suffix, `"`)))
	s = strings.TrimSuffix(path.Clean("/"+strings.ReplaceAll(s, "\\", "/")), "/")
	switch s {
	case "", "/", "/.config", "/.cargo", "/.gem", "/library", "/library/application support":
		return true
	}
	return false
}

func prefixMatchesAnyProbe(rawPrefix string, probes []string) bool {
	p := strings.ToLower(strings.TrimSpace(strings.Trim(rawPrefix, `"`)))
	if p == "" {
		return true
	}
	for _, probe := range probes {
		if strings.HasPrefix(probe, p) {
			return true
		}
	}
	return false
}

func regexMatchesAnyProbe(rawPat string, probes []string) bool {
	pat := strings.TrimSpace(rawPat)
	pat = strings.TrimPrefix(pat, "#")
	pat = strings.Trim(pat, `"`)
	if pat == "" {
		return true
	}
	re, err := regexp.Compile("(?i)" + pat)
	if err != nil {
		// Fail closed on unparseable SBPL regex in an allow rule
		return true
	}
	for _, probe := range probes {
		if re.MatchString(probe) {
			return true
		}
	}
	return false
}

// hasBroadOrAncestorFilePredicate detects predicated SBPL file allows that re-open
// filesystem roots, user home directories, or any protected credential/IDE/socket path
// via subpath, prefix, home-subpath, home-prefix, regex, path-regex, or home-regex.
func hasBroadOrAncestorFilePredicate(preds []sExpr, absProbes []string, al sbplAliases) bool {
	var check func(e sExpr) bool
	check = func(e sExpr) bool {
		if !e.isList || len(e.list) == 0 {
			return false
		}
		head := ""
		if !e.list[0].isList {
			head = strings.ToLower(e.list[0].atom)
		}
		switch head {
		case "subpath", "prefix":
			if len(e.list) >= 2 {
				arg := e.list[1]
				if isHomeParamExpr(arg, al) {
					return true
				}
				if folded, ok := foldConstantStringAppend(arg, al); ok {
					if isBroadCleanedPath(folded) {
						return true
					}
					if head == "prefix" && prefixMatchesAnyProbe(folded, absProbes) {
						return true
					}
				}
				if homeFolded, ok := foldHomeStringAppend(arg, al); ok {
					if isBroadCleanedPath(homeFolded) {
						return true
					}
					if head == "prefix" && prefixMatchesAnyProbe(homeFolded, absProbes) {
						return true
					}
				}
				if arg.isStr {
					if isBroadCleanedPath(arg.atom) {
						return true
					}
					if head == "prefix" && prefixMatchesAnyProbe(arg.atom, absProbes) {
						return true
					}
				}
			}
		case "home-subpath", "home-prefix":
			if len(e.list) >= 2 {
				val := ""
				if e.list[1].isStr {
					val = e.list[1].atom
				} else if folded, ok := foldConstantStringAppend(e.list[1], al); ok {
					val = folded
				}
				if val != "" {
					if isBroadHomeRelativeSuffix(val) {
						return true
					}
					if head == "home-prefix" && prefixMatchesAnyProbe(val, sirenHomeRelProbePaths) {
						return true
					}
				}
			}
		case "regex", "path-regex":
			if len(e.list) >= 2 {
				pat := e.list[1].canonicalText()
				if folded, ok := foldConstantStringAppend(e.list[1], al); ok {
					pat = folded
				} else if homeFolded, ok := foldHomeStringAppend(e.list[1], al); ok {
					pat = homeFolded
				}
				if regexMatchesAnyProbe(pat, absProbes) {
					return true
				}
			}
		case "home-regex":
			if len(e.list) >= 2 {
				pat := e.list[1].canonicalText()
				if folded, ok := foldConstantStringAppend(e.list[1], al); ok {
					pat = folded
				}
				if regexMatchesAnyProbe(pat, sirenHomeRelProbePaths) {
					return true
				}
			}
		}
		for _, child := range e.list {
			if check(child) {
				return true
			}
		}
		return false
	}
	for _, p := range preds {
		if check(p) {
			return true
		}
	}
	return false
}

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
	lower := strings.ToLower(text)
	// Strip '#' comments line by line
	var cleanLines []string
	for _, line := range strings.Split(lower, "\n") {
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line != "" {
			cleanLines = append(cleanLines, line)
		}
	}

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
		if landlock.IsPathDenied(t, "", landlock.DevAgentDefaultDenyPaths) {
			if !seenDeniedTargets[t] {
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
	}

	var scrubbedLines []string
	for _, line := range cleanLines {
		if strings.HasPrefix(line, "deny") || strings.HasPrefix(line, "(deny") {
			continue
		}
		// Inspect Landlock declarative / dry-run allow rules (including quoted paths with spaces)
		for _, m := range landlockAllowPathRe.FindAllStringSubmatch(line, -1) {
			if len(m) >= 4 {
				checkTarget(firstNonEmptyMatch(m[1], m[2], m[3]))
			}
		}
		// Inspect bwrap bind-mount pairs individually — skip ONLY verified read-only mask pairs with no ".." traversal!
		scrubbed := bwrapBindPairRe.ReplaceAllStringFunc(line, func(pair string) string {
			m := bwrapBindPairRe.FindStringSubmatch(pair)
			if len(m) >= 8 {
				flag := m[1]
				src := firstNonEmptyMatch(m[2], m[3], m[4])
				dst := firstNonEmptyMatch(m[5], m[6], m[7])
				if isAirlockReadOnlyMaskPair(flag, src) {
					return "" // Omit only Airlock's own verified read-only secret-masking pair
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

	for _, sensitive := range []string{
		".ssh", ".aws", "docker.sock",
		".git-credentials", ".netrc", ".npmrc", ".pypirc",
		".gem/credentials", ".cargo/credentials", ".cargo/credentials.toml",
		".cursor", ".vscode", ".gemini", ".antigravity",
		"application support/cursor", "application support/code", "application support/antigravity",
		".config/cursor", ".config/code",
	} {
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

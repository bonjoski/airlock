package vet

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/bonjoski/airlock/pkg/config"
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
	lintConfigModeAndVetting(cfg, add)
	lintConfigFilesystem(cfg, add)
	lintConfigNetwork(cfg, add)
	lintConfigEnv(cfg, add)
}

func lintConfigModeAndVetting(cfg *config.Config, add func(SirenFinding)) {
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
}

func lintConfigFilesystem(cfg *config.Config, add func(SirenFinding)) {
	checkPaths := func(paths []string, loc, broadMsg, forbiddenMsg string) {
		for _, p := range paths {
			clean := strings.TrimSpace(p)
			if clean == "/" || clean == "/*" || clean == "~" || clean == "$HOME" {
				add(SirenFinding{
					RuleID:         "AIRLOCK-SIREN-001",
					Severity:       "critical",
					Location:       loc,
					Summary:        fmt.Sprintf(broadMsg, p),
					RemediationCmd: "airlock config validate",
				})
				continue
			}
			if config.IsForbiddenPath(clean) {
				add(SirenFinding{
					RuleID:         "AIRLOCK-SIREN-002",
					Severity:       "critical",
					Location:       loc,
					Summary:        fmt.Sprintf(forbiddenMsg, p),
					RemediationCmd: "airlock config validate",
				})
			}
		}
	}
	checkPaths(cfg.Filesystem.AllowRead, "config.filesystem.allow_read",
		"Unbounded broad read allowance %q exposes host credentials",
		"Config grants read access to protected credential/socket path %q")
	checkPaths(cfg.Filesystem.AllowWrite, "config.filesystem.allow_write",
		"Unbounded broad write allowance %q allows host persistence",
		"Config grants write access to protected path %q")
}

func lintConfigNetwork(cfg *config.Config, add func(SirenFinding)) {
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
}

func lintConfigEnv(cfg *config.Config, add func(SirenFinding)) {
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

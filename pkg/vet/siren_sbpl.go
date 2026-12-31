package vet

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
)

type sirenCredTarget struct {
	name          string
	ruleID        string
	patterns      []string
	probes        []string
	homeRelProbes []string
	absOnly       bool
}

func requiredSirenCredTargets() []sirenCredTarget {
	return []sirenCredTarget{
		{name: "~/.ssh", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.ssh", `\.ssh`, "ssh|aws", "(ssh|"}, probes: []string{"/users/dev/.ssh/id_rsa", "/users/dev/.ssh/config"}, homeRelProbes: []string{"/.ssh/id_rsa", "/.ssh/config"}},
		{name: "~/.aws", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.aws", `\.aws`, "|aws|"}, probes: []string{"/users/dev/.aws/credentials", "/users/dev/.aws/config"}, homeRelProbes: []string{"/.aws/credentials", "/.aws/config"}},
		{name: "~/.locksmith", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.locksmith", `\.locksmith`, "|locksmith|"}, probes: []string{"/users/dev/.locksmith/vault.db", "/users/dev/.locksmith/agent.sock"}, homeRelProbes: []string{"/.locksmith/vault.db", "/.locksmith/agent.sock"}},
		{name: "~/.zsh_history", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"/.zsh_history", `\.zsh_history`, "|zsh_history|"}, probes: []string{"/users/dev/.zsh_history"}, homeRelProbes: []string{"/.zsh_history"}},
		{name: "/var/run/docker.sock", ruleID: "AIRLOCK-SIREN-002", patterns: []string{"docker.sock"}, probes: []string{"/var/run/docker.sock"}, absOnly: true},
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
}

type sbplLintState struct {
	hasDenyDefault         bool
	hasAllowDefault        bool
	lastBroadFileReadIdx   int
	lastBroadFileWriteIdx  int
	hasAnyFileWriteAllow   bool
	lastGitWriteDenyIdx    int
	lastGitWriteAllowIdx   int
	lastDenyIdx            map[string]int
	lastExplicitAllowIdx   map[string]int
	lastWriteDenyIdx       map[string]int
	lastExplicitWriteAllow map[string]int
}

func newSBPLLintState(creds []sirenCredTarget) *sbplLintState {
	st := &sbplLintState{
		lastBroadFileReadIdx:   -1,
		lastBroadFileWriteIdx:  -1,
		lastGitWriteDenyIdx:    -1,
		lastGitWriteAllowIdx:   -1,
		lastDenyIdx:            make(map[string]int, len(creds)),
		lastExplicitAllowIdx:   make(map[string]int, len(creds)),
		lastWriteDenyIdx:       make(map[string]int, len(creds)),
		lastExplicitWriteAllow: make(map[string]int, len(creds)),
	}
	for _, ct := range creds {
		st.lastDenyIdx[ct.name] = -1
		st.lastExplicitAllowIdx[ct.name] = -1
		st.lastWriteDenyIdx[ct.name] = -1
		st.lastExplicitWriteAllow[ct.name] = -1
	}
	return st
}

func lintSBPLAST(cfg *config.Config, exprs []sExpr, add func(SirenFinding)) {
	requiredCreds := requiredSirenCredTargets()
	aliases := collectSBPLAliases(exprs)
	absProbes := buildDynamicAbsProbes(exprs, aliases)
	st := newSBPLLintState(requiredCreds)

	for idx, expr := range exprs {
		lintSBPLForm(cfg, idx, expr, requiredCreds, aliases, absProbes, st, add)
	}
	verifySBPLCredCoverage(st, requiredCreds, add)
}

func lintSBPLForm(cfg *config.Config, idx int, expr sExpr, requiredCreds []sirenCredTarget, aliases sbplAliases, absProbes []string, st *sbplLintState, add func(SirenFinding)) {
	if !expr.isList || len(expr.list) < 2 || expr.list[0].isList {
		return
	}
	head := strings.ToLower(expr.list[0].atom)
	if head != "allow" && head != "deny" {
		return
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

	if hasAction("default") {
		if head == "deny" {
			st.hasDenyDefault = true
		} else {
			st.hasAllowDefault = true
		}
		return
	}

	predText := strings.ToLower(joinPredicates(predicates, aliases))
	coversRead := hasAction("file-read*", "file-read-data", "file*")
	coversAnyWrite := hasAction("file-write*", "file-write-data", "file-write-create", "file-write-unlink", "file-write-mode", "file-link", "file*")
	coversFullWriteDeny := hasAction("file-write*", "file*")

	if head == "allow" && coversRead {
		if len(predicates) == 0 || hasBroadOrAncestorFilePredicate(predicates, absProbes, aliases) {
			st.lastBroadFileReadIdx = idx
		} else {
			for _, ct := range requiredCreds {
				if matchesAnyPattern(predText, ct.patterns) {
					st.lastExplicitAllowIdx[ct.name] = idx
				}
			}
		}
	}
	if head == "deny" && coversRead && len(predicates) > 0 {
		for _, ct := range requiredCreds {
			if denyPredicatesCoverAllProbes(predicates, ct.probes, ct.homeRelProbes, ct.absOnly, aliases) {
				st.lastDenyIdx[ct.name] = idx
			}
		}
	}

	if head == "allow" && coversAnyWrite {
		st.hasAnyFileWriteAllow = true
		if len(predicates) == 0 || hasBroadOrAncestorFilePredicate(predicates, absProbes, aliases) {
			st.lastBroadFileWriteIdx = idx
		} else {
			if matchesGitMetadataPath(predText) {
				st.lastGitWriteAllowIdx = idx
			}
			for _, ct := range requiredCreds {
				if matchesAnyPattern(predText, ct.patterns) {
					st.lastExplicitWriteAllow[ct.name] = idx
				}
			}
		}
	}
	if head == "deny" && coversFullWriteDeny && len(predicates) > 0 {
		if denyPredicatesCoverGit(predicates, aliases) {
			st.lastGitWriteDenyIdx = idx
		}
		for _, ct := range requiredCreds {
			if denyPredicatesCoverAllProbes(predicates, ct.probes, ct.homeRelProbes, ct.absOnly, aliases) {
				st.lastWriteDenyIdx[ct.name] = idx
			}
		}
	}

	if head == "allow" && hasAction("network*", "network-outbound") {
		lintSBPLNetworkAllow(cfg, idx, expr, predicates, add)
	}
}

func lintSBPLNetworkAllow(cfg *config.Config, idx int, expr sExpr, predicates []sExpr, add func(SirenFinding)) {
	if len(predicates) == 0 {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-003",
			Severity:       "critical",
			Location:       fmt.Sprintf("sbpl.form[%d]", idx),
			Summary:        fmt.Sprintf("Unrestricted wildcard network egress (%s) permits arbitrary exfiltration", expr.canonicalText()),
			RemediationCmd: "airlock run --profile untrusted-agent --allow-egress api.anthropic.com -- <cmd>",
		})
		return
	}
	if hasWildcardNetworkTarget(predicates) {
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

func verifySBPLCredCoverage(st *sbplLintState, requiredCreds []sirenCredTarget, add func(SirenFinding)) {
	if st.hasAllowDefault {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-006",
			Severity:       "critical",
			Location:       "sbpl.default",
			Summary:        "Fail-open SBPL policy uses (allow default) instead of (deny default)",
			RemediationCmd: "airlock init --force",
		})
	} else if !st.hasDenyDefault {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-001",
			Severity:       "critical",
			Location:       "sbpl.default",
			Summary:        "Compiled SBPL profile is missing mandatory (deny default) fail-closed baseline",
			RemediationCmd: "airlock init --force",
		})
	}

	if st.lastBroadFileWriteIdx >= 0 {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-001",
			Severity:       "critical",
			Location:       fmt.Sprintf("sbpl.form[%d]", st.lastBroadFileWriteIdx),
			Summary:        "Broad unbounded (allow file-write*) permits host-wide filesystem tampering",
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}

	broadReadUncovered := false
	for _, ct := range requiredCreds {
		if verifySBPLCredTarget(st, ct, add) {
			broadReadUncovered = true
		}
	}
	if broadReadUncovered && st.lastBroadFileReadIdx >= 0 {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-001",
			Severity:       "critical",
			Location:       fmt.Sprintf("sbpl.form[%d]", st.lastBroadFileReadIdx),
			Summary:        "Broad (allow file-read*) present without complete high-precedence credential denials after it",
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}

	if st.hasAnyFileWriteAllow && (st.lastGitWriteDenyIdx < 0 || st.lastGitWriteAllowIdx > st.lastGitWriteDenyIdx || st.lastBroadFileWriteIdx > st.lastGitWriteDenyIdx) {
		add(SirenFinding{
			RuleID:         "AIRLOCK-SIREN-007",
			Severity:       "high",
			Location:       "sbpl.workspace",
			Summary:        "Compiled SBPL profile permits workspace writes without high-precedence .git write protection",
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}
}

func verifySBPLCredTarget(st *sbplLintState, ct sirenCredTarget, add func(SirenFinding)) bool {
	broadReadUncovered := false
	denyPos := st.lastDenyIdx[ct.name]
	allowPos := st.lastExplicitAllowIdx[ct.name]
	writeDenyPos := st.lastWriteDenyIdx[ct.name]
	writeAllowPos := st.lastExplicitWriteAllow[ct.name]

	if denyPos < 0 {
		add(SirenFinding{
			RuleID: ct.ruleID, Severity: "critical", Location: "sbpl.filesystem",
			Summary:        fmt.Sprintf("Compiled SBPL profile is missing explicit read/write denial for %s", ct.name),
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
		if st.lastBroadFileReadIdx >= 0 {
			broadReadUncovered = true
		}
	} else if st.lastBroadFileReadIdx > denyPos || allowPos > denyPos {
		broadReadUncovered = true
		overrideRule := "AIRLOCK-SIREN-001"
		if ct.ruleID == "AIRLOCK-SIREN-013" {
			overrideRule = "AIRLOCK-SIREN-013"
		}
		add(SirenFinding{
			RuleID: overrideRule, Severity: "critical", Location: "sbpl.filesystem",
			Summary:        fmt.Sprintf("Broad or explicit file-read* allow overrides denial for %s (last-match-wins escape)", ct.name),
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}

	if writeDenyPos < 0 {
		add(SirenFinding{
			RuleID: ct.ruleID, Severity: "critical", Location: "sbpl.filesystem.write",
			Summary:        fmt.Sprintf("Compiled SBPL profile is missing explicit file-write* denial for %s", ct.name),
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	} else if st.lastBroadFileWriteIdx > writeDenyPos || writeAllowPos > writeDenyPos {
		overrideRule := "AIRLOCK-SIREN-001"
		if ct.ruleID == "AIRLOCK-SIREN-013" {
			overrideRule = "AIRLOCK-SIREN-013"
		}
		add(SirenFinding{
			RuleID: overrideRule, Severity: "critical", Location: "sbpl.filesystem.write",
			Summary:        fmt.Sprintf("Broad or explicit file-write* allow overrides denial for %s (last-match-wins write escape)", ct.name),
			RemediationCmd: "airlock run --profile untrusted-agent -- <cmd>",
		})
	}
	return broadReadUncovered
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

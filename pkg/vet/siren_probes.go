package vet

import (
	"path"
	"regexp"
	"strings"
)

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
		if len(e.list) == 2 {
			return denyExprCoversProbe(e.list[1], probe, homeRelProbe, absOnly, al)
		}
		return false
	case "require-not":
		return false
	case "subpath", "literal", "prefix":
		return denyExprCoversAbsPath(head, e.list[1], probe, absOnly, al)
	case "home-subpath", "home-literal", "home-prefix":
		return denyExprCoversHomePath(head, e.list[1], homeRelProbe, al)
	case "regex", "path-regex":
		return matchSBPLRegexExpr(e.list[1], probe, al)
	case "home-regex":
		if homeRelProbe == "" {
			return false
		}
		return matchSBPLRegexExpr(e.list[1], homeRelProbe, al)
	}
	return false
}

func denyExprCoversAbsPath(head string, arg sExpr, probe string, absOnly bool, al sbplAliases) bool {
	val, ok := resolveSBPLStringArg(arg, al)
	if !ok {
		return false
	}
	switch head {
	case "subpath":
		p := normalizeDenyPath(val, absOnly)
		return p == "/" || probe == p || strings.HasPrefix(probe, p+"/")
	case "literal":
		return probe == normalizeDenyPath(val, absOnly)
	case "prefix":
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
	}
	return false
}

func denyExprCoversHomePath(head string, arg sExpr, homeRelProbe string, al sbplAliases) bool {
	if homeRelProbe == "" {
		return false
	}
	val, ok := resolveSBPLStringArg(arg, al)
	if !ok {
		return false
	}
	switch head {
	case "home-subpath":
		p := path.Clean("/" + strings.ToLower(strings.TrimSpace(val)))
		return p == "/" || homeRelProbe == p || strings.HasPrefix(homeRelProbe, p+"/")
	case "home-literal":
		p := path.Clean("/" + strings.ToLower(strings.TrimSpace(val)))
		return homeRelProbe == p
	case "home-prefix":
		p := strings.ToLower(strings.TrimSpace(val))
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return strings.HasPrefix(homeRelProbe, p)
	}
	return false
}

func matchSBPLRegexExpr(arg sExpr, target string, al sbplAliases) bool {
	pat := arg.canonicalText()
	if val, ok := resolveSBPLStringArg(arg, al); ok {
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
	return re.MatchString(target)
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

package seatbelt

import (
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
)

func resolveSeatbeltBestEffort(target string) string {
	if target == "" {
		return target
	}
	if runtime.GOOS == "windows" {
		return path.Clean(filepath.ToSlash(target))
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

func expandRawSBPLPaths(rawUserHome string, paths []string) ([]string, error) {
	var out []string
	for _, raw := range paths {
		if _, err := ValidateParamValue(raw); err != nil {
			return nil, err
		}
		cleaned := strings.TrimSpace(raw)
		if cleaned == "" {
			continue
		}
		if cleaned == "~" {
			cleaned = filepath.ToSlash(rawUserHome)
		} else if strings.HasPrefix(cleaned, "~/") {
			if strings.Contains(cleaned, "\\") {
				return nil, fmt.Errorf("seatbelt: tilde path %q contains disallowed backslash separator", raw)
			}
			for _, seg := range strings.Split(cleaned[2:], "/") {
				if seg == ".." {
					return nil, fmt.Errorf("seatbelt: tilde path traversal %q rejected fail-closed", raw)
				}
			}
			cleaned = path.Join(filepath.ToSlash(rawUserHome), cleaned[2:])
		}
		out = append(out, cleaned)
	}
	return out, nil
}

func escapeSBPLPaths(paths []string) ([]string, error) {
	var out []string
	for _, cleaned := range paths {
		escaped, err := EscapeSBPLString(cleaned)
		if err != nil {
			return nil, err
		}
		out = append(out, escaped)
	}
	return out, nil
}

func expandAndEscapeSBPLPaths(rawUserHome string, paths []string) ([]string, error) {
	expanded, err := expandRawSBPLPaths(rawUserHome, paths)
	if err != nil {
		return nil, err
	}
	return escapeSBPLPaths(expanded)
}

func expandSBPLDenyPaths(rawUserHome string, paths []string) ([]string, error) {
	base, err := expandRawSBPLPaths(rawUserHome, paths)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := make(map[string]bool, len(base)*3)
	addVariant := func(candidate string) {
		if candidate == "" || seen[candidate] {
			return
		}
		seen[candidate] = true
		out = append(out, candidate)
	}
	for _, p0 := range base {
		addVariant(p0)
		res := resolveSeatbeltBestEffort(p0)
		addVariant(res)
		if runtime.GOOS == "darwin" {
			for _, c := range []string{p0, res} {
				if strings.HasPrefix(c, "/Users/") {
					addVariant(path.Join("/System/Volumes/Data", filepath.ToSlash(c)))
				} else if strings.HasPrefix(c, "/System/Volumes/Data/Users/") {
					addVariant(strings.TrimPrefix(filepath.ToSlash(c), "/System/Volumes/Data"))
				}
			}
		}
	}
	return out, nil
}

func isSBPLAncestorOrEqual(cand, target string) bool {
	if cand == "" || target == "" {
		return false
	}
	c := strings.ToLower(strings.TrimSuffix(path.Clean(filepath.ToSlash(cand)), "/"))
	t := strings.ToLower(strings.TrimSuffix(path.Clean(filepath.ToSlash(target)), "/"))
	if c == "" {
		c = "/"
	}
	return c == t || strings.HasPrefix(t, c+"/")
}

func validateAndPrepareSBPLPaths(p *Params, rawUserHome, rawUserHomeData, rawWorkspaceRoot string) error {
	rawExtraRead, err := expandRawSBPLPaths(rawUserHome, p.ExtraAllowRead)
	if err != nil {
		return err
	}
	rawExtraWrite, err := expandRawSBPLPaths(rawUserHome, p.ExtraAllowWrite)
	if err != nil {
		return err
	}
	rawExtraDenyRead, err := expandSBPLDenyPaths(rawUserHome, p.ExtraDenyRead)
	if err != nil {
		return err
	}
	rawExtraDenyWrite, err := expandSBPLDenyPaths(rawUserHome, p.ExtraDenyWrite)
	if err != nil {
		return err
	}
	if p.ExtraDenyRead, err = escapeSBPLPaths(rawExtraDenyRead); err != nil {
		return err
	}
	if p.ExtraDenyWrite, err = escapeSBPLPaths(rawExtraDenyWrite); err != nil {
		return err
	}
	rawAllowedSockets, err := expandRawSBPLPaths(rawUserHome, p.AllowedUnixSockets)
	if err != nil {
		return err
	}

	effectiveDenies := append([]string(nil), landlock.DevAgentDefaultDenyPaths...)
	effectiveDenies = append(effectiveDenies,
		"~/Library/LaunchAgents",
		"~/Library/LaunchDaemons",
		"~/Library/Application Scripts",
		"~/Library/Group Containers",
		"/Library/LaunchAgents",
		"/Library/LaunchDaemons",
		"/System/Library/LaunchAgents",
		"/System/Library/LaunchDaemons",
		"/private/var/run/docker.sock",
	)
	effectiveDenies = append(effectiveDenies, rawExtraDenyRead...)
	effectiveDenies = append(effectiveDenies, rawExtraDenyWrite...)

	expandedAllowedSockets, err := validateSBPLUnixSockets(rawAllowedSockets, rawUserHome, rawUserHomeData, rawWorkspaceRoot, p.ScratchDir, p.Profile, effectiveDenies)
	if err != nil {
		return err
	}

	isUntrustedProfile := config.IsUntrustedOrSkillInstallProfile(p.Profile)
	resolvedHome := resolveSeatbeltBestEffort(rawUserHome)
	for _, extra := range rawExtraRead {
		if vErr := validateSBPLExtraAllow(extra, false, isUntrustedProfile, rawUserHome, rawUserHomeData, resolvedHome, effectiveDenies); vErr != nil {
			return vErr
		}
	}
	for _, extra := range rawExtraWrite {
		if vErr := validateSBPLExtraAllow(extra, true, isUntrustedProfile, rawUserHome, rawUserHomeData, resolvedHome, effectiveDenies); vErr != nil {
			return vErr
		}
	}
	if p.ExtraAllowRead, err = escapeSBPLPaths(rawExtraRead); err != nil {
		return err
	}
	if p.ExtraAllowWrite, err = escapeSBPLPaths(rawExtraWrite); err != nil {
		return err
	}
	p.AllowedUnixSockets, err = escapeSBPLPaths(expandedAllowedSockets)
	return err
}

func validateSBPLUnixSockets(rawAllowedSockets []string, rawUserHome, rawUserHomeData, rawWorkspaceRoot, scratchDir, profileName string, effectiveDenies []string) ([]string, error) {
	isUntrustedProfile := config.IsUntrustedOrSkillInstallProfile(profileName)
	resolvedHome := resolveSeatbeltBestEffort(rawUserHome)
	resolvedWS := resolveSeatbeltBestEffort(rawWorkspaceRoot)
	resolvedScratch := resolveSeatbeltBestEffort(scratchDir)

	checkAllowedSocket := func(sock string) error {
		if !isSeatbeltAbs(sock) {
			return fmt.Errorf("seatbelt: relative unix socket path %q rejected fail-closed", sock)
		}
		candidates := []string{sock}
		if res := resolveSeatbeltBestEffort(sock); res != sock {
			candidates = append(candidates, res)
		}
		for _, c := range candidates {
			normSock := strings.ToLower(strings.TrimSuffix(path.Clean(filepath.ToSlash(c)), "/"))
			if normSock == "/tmp" || normSock == "/private/tmp" ||
				strings.Contains(normSock, "com.apple.launchd.") ||
				config.IsForbiddenPath(c) ||
				landlock.IsPathDenied(c, rawUserHome, effectiveDenies) ||
				landlock.IsPathDenied(c, resolvedHome, effectiveDenies) ||
				isSBPLAncestorOrEqual(c, rawUserHome) ||
				isSBPLAncestorOrEqual(c, rawUserHomeData) ||
				isSBPLAncestorOrEqual(c, resolvedHome) ||
				isSBPLAncestorOrEqual(c, rawWorkspaceRoot) ||
				isSBPLAncestorOrEqual(c, resolvedWS) ||
				isSBPLAncestorOrEqual(c, scratchDir) ||
				isSBPLAncestorOrEqual(c, resolvedScratch) {
				return fmt.Errorf("seatbelt: forbidden unix socket path %q rejected fail-closed", sock)
			}
			if isUntrustedProfile && (normSock == "/etc" || strings.HasPrefix(normSock, "/etc/") || normSock == "/private/etc" || strings.HasPrefix(normSock, "/private/etc/")) {
				return fmt.Errorf("seatbelt: forbidden untrusted-agent unix socket path %q rejected fail-closed", sock)
			}
		}
		return nil
	}

	expanded := make([]string, 0, len(rawAllowedSockets)*2)
	seen := make(map[string]bool, len(rawAllowedSockets)*2)
	for _, sock := range rawAllowedSockets {
		if err := checkAllowedSocket(sock); err != nil {
			return nil, err
		}
		if !seen[sock] {
			seen[sock] = true
			expanded = append(expanded, sock)
		}
		if res := resolveSeatbeltBestEffort(sock); res != "" && !seen[res] {
			if err := checkAllowedSocket(res); err != nil {
				return nil, err
			}
			seen[res] = true
			expanded = append(expanded, res)
		}
	}
	return expanded, nil
}

func validateSBPLExtraAllow(raw string, isWrite, isUntrustedProfile bool, rawUserHome, rawUserHomeData, resolvedHome string, effectiveDenies []string) error {
	if !isSeatbeltAbs(raw) {
		return fmt.Errorf("seatbelt: relative extra allow path %q rejected fail-closed", raw)
	}
	candidates := []string{raw}
	if res := resolveSeatbeltBestEffort(raw); res != raw {
		candidates = append(candidates, res)
	}
	for _, c := range candidates {
		normC := strings.ToLower(strings.TrimSuffix(path.Clean(filepath.ToSlash(c)), "/"))
		if config.IsForbiddenPath(c) ||
			landlock.IsPathDenied(c, rawUserHome, effectiveDenies) ||
			landlock.IsPathDenied(c, resolvedHome, effectiveDenies) ||
			isSBPLAncestorOrEqual(c, rawUserHome) ||
			isSBPLAncestorOrEqual(c, rawUserHomeData) ||
			isSBPLAncestorOrEqual(c, resolvedHome) {
			return fmt.Errorf("seatbelt: forbidden extra allow path %q rejected fail-closed", raw)
		}
		if isUntrustedProfile && isWrite && (normC == "/etc" || strings.HasPrefix(normC, "/etc/") || normC == "/private/etc" || strings.HasPrefix(normC, "/private/etc/")) {
			return fmt.Errorf("seatbelt: forbidden untrusted-agent write path %q rejected fail-closed", raw)
		}
	}
	return nil
}

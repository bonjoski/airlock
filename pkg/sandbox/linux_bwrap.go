package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/scratch"
)

type bwrapPathValidator struct {
	opts            Options
	userHome        string
	effectiveDenies []string
	isUntrusted     bool
	resolvedWS      string
	normWS          string
	normResolvedWS  string
	scRoot          string
	resolvedScRoot  string
}

func newBwrapPathValidator(opts Options, sc scratch.Manager, userHome string) *bwrapPathValidator {
	effectiveDenies := append([]string(nil), landlock.DevAgentDefaultDenyPaths...)
	effectiveDenies = append(effectiveDenies, opts.ExtraDenyRead...)
	effectiveDenies = append(effectiveDenies, opts.ExtraDenyWrite...)
	isUntrusted := config.IsUntrustedOrSkillInstallProfile(opts.Profile)
	if isUntrusted {
		effectiveDenies = append(effectiveDenies, profile.UntrustedAgentDefaultDenyPaths()...)
	}
	resolvedWS := resolveBestEffortPath(opts.WorkspaceRoot)
	scRoot := sc.Root()
	return &bwrapPathValidator{
		opts:            opts,
		userHome:        userHome,
		effectiveDenies: effectiveDenies,
		isUntrusted:     isUntrusted,
		resolvedWS:      resolvedWS,
		normWS:          strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(opts.WorkspaceRoot)), "/")),
		normResolvedWS:  strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(resolvedWS)), "/")),
		scRoot:          scRoot,
		resolvedScRoot:  resolveBestEffortPath(scRoot),
	}
}

func resolveBestEffortPath(target string) string {
	if target == "" {
		return target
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

func isPathAncestorOrEqual(cand, target string) bool {
	if cand == "" || target == "" {
		return false
	}
	c := strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(cand)), "/"))
	t := strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(target)), "/"))
	if c == "" {
		c = "/"
	}
	return c == t || strings.HasPrefix(t, c+"/")
}

func hasBwrapPathTraversal(raw string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(raw, "\\", "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (v *bwrapPathValidator) validate(raw, resolved string, isSocket, isWrite bool) error {
	if !filepath.IsAbs(resolved) {
		return fmt.Errorf("sandbox: relative path %q rejected fail-closed", raw)
	}
	candidates := []string{resolved}
	if evalPath := resolveBestEffortPath(resolved); evalPath != resolved {
		candidates = append(candidates, evalPath)
	}
	for _, c := range candidates {
		normC := strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(c)), "/"))
		if isSocket && (normC == "/tmp" || normC == "/private/tmp") {
			return fmt.Errorf("sandbox: forbidden unix socket path %q rejected fail-closed", raw)
		}
		if isSocket && (isPathAncestorOrEqual(c, v.opts.WorkspaceRoot) || isPathAncestorOrEqual(c, v.resolvedWS) ||
			isPathAncestorOrEqual(v.opts.WorkspaceRoot, c) || isPathAncestorOrEqual(v.resolvedWS, c)) {
			return fmt.Errorf("sandbox: forbidden unix socket path %q overlapping workspace rejected fail-closed", raw)
		}
		if !isSocket && normC != v.normWS && normC != v.normResolvedWS &&
			(isPathAncestorOrEqual(c, v.opts.WorkspaceRoot) || isPathAncestorOrEqual(c, v.resolvedWS)) {
			return fmt.Errorf("sandbox: forbidden ancestor path %q of workspace rejected fail-closed", raw)
		}
		if v.scRoot != "" {
			if isPathAncestorOrEqual(c, v.scRoot) || isPathAncestorOrEqual(c, v.resolvedScRoot) ||
				isPathAncestorOrEqual(v.scRoot, c) || isPathAncestorOrEqual(v.resolvedScRoot, c) {
				return fmt.Errorf("sandbox: forbidden path %q overlapping scratch root rejected fail-closed", raw)
			}
		}
		if v.isUntrusted && isWrite && (normC == "/etc" || strings.HasPrefix(normC, "/etc/")) {
			return fmt.Errorf("sandbox: forbidden untrusted-agent write path %q rejected fail-closed", raw)
		}
		if config.IsForbiddenPath(c) || landlock.IsPathDenied(c, v.userHome, v.effectiveDenies) {
			return fmt.Errorf("sandbox: forbidden path %q rejected fail-closed", raw)
		}
	}
	return nil
}

func (v *bwrapPathValidator) isInsideOrEqualWS(p string) bool {
	if v.opts.WorkspaceRoot == "" {
		return false
	}
	for _, c := range []string{p, resolveBestEffortPath(p)} {
		if isPathAncestorOrEqual(v.opts.WorkspaceRoot, c) || isPathAncestorOrEqual(v.resolvedWS, c) {
			return true
		}
	}
	return false
}

// BuildBwrapArgs synthesizes the complete argument list for bubblewrap execution.
func (l *LinuxEngine) BuildBwrapArgs(sc scratch.Manager, seccompFile *os.File, userHome string) ([]string, error) {
	if sc == nil {
		return nil, fmt.Errorf("sandbox: scratch context is required")
	}
	isSkillInstall := config.IsSkillInstallProfile(l.opts.Profile)
	if isSkillInstall && (len(l.opts.AllowEgressHosts) > 0 || strings.TrimSpace(l.opts.KeylessProxyAddr) != "" || len(l.opts.AllowedDomains) > 0 || l.opts.AllowDirectNet) {
		return nil, errors.New("skill-install: network egress, proxies, and allowed domains are forbidden (egress-blocked profile)")
	}

	args := l.buildBwrapBaseArgs(sc, userHome, isSkillInstall)
	val := newBwrapPathValidator(l.opts, sc, userHome)

	unreadableMask, err := ensureUnreadableFileMask(sc.Root())
	if err != nil {
		return nil, err
	}

	args, err = l.appendBwrapSocketsAndToolchains(args, val, userHome)
	if err != nil {
		return nil, err
	}

	args, err = l.appendBwrapExtraAllowMounts(args, val, userHome)
	if err != nil {
		return nil, err
	}

	args, err = l.appendBwrapWorkspaceGuards(args, seccompFile, unreadableMask)
	if err != nil {
		return nil, err
	}

	unreadableDirMask, err := ensureUnreadableDirMask(sc.Root())
	if err != nil {
		return nil, err
	}

	args = l.appendBwrapProfileAndCredentialMasks(args, sc, userHome, unreadableMask, unreadableDirMask, isSkillInstall)
	return append(args, "--die-with-parent", "--"), nil
}

func (l *LinuxEngine) buildBwrapBaseArgs(sc scratch.Manager, userHome string, isSkillInstall bool) []string {
	args := []string{
		"--unshare-user",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-uts",
	}

	if l.shouldUnshareNet(isSkillInstall) {
		args = append(args, "--unshare-net")
	}

	for _, sysDir := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/opt", "/etc"} {
		args = append(args, "--ro-bind-try", sysDir, sysDir)
	}

	if resolvedTarget, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil && resolvedTarget != "/etc/resolv.conf" {
		targetDir := filepath.Dir(resolvedTarget)
		args = append(args, "--ro-bind-try", targetDir, targetDir)
		args = append(args, "--ro-bind-try", resolvedTarget, resolvedTarget)
	}
	args = append(args,
		"--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve",
		"--ro-bind-try", "/run/resolvconf", "/run/resolvconf",
		"--proc", "/proc",
		"--dev", "/dev",
		"--bind", sc.TmpDir(), "/tmp",
		"--dir", sc.HomeDir(),
		"--bind", sc.HomeDir(), sc.HomeDir(),
		"--dir", sc.CacheStagingDir(),
		"--bind", sc.CacheStagingDir(), sc.CacheStagingDir(),
		"--setenv", "HOME", sc.HomeDir(),
		"--setenv", "TMPDIR", "/tmp",
	)

	chdirTarget := l.opts.WorkspaceRoot
	if l.opts.WorkingDir != "" {
		chdirTarget = l.opts.WorkingDir
	}

	wsBindFlag := "--bind"
	wsResolved := resolveBestEffortPath(l.opts.WorkspaceRoot)
	for _, dw := range l.opts.ExtraDenyWrite {
		cleanedDW := expandBwrapTilde(strings.TrimSpace(dw), userHome)
		if cleanedDW == "" {
			continue
		}
		dwRes := resolveBestEffortPath(cleanedDW)
		if dwRes == wsResolved || isSubpath(dwRes, wsResolved) {
			wsBindFlag = "--ro-bind"
			break
		}
	}
	return append(args,
		"--dir", l.opts.WorkspaceRoot,
		wsBindFlag, l.opts.WorkspaceRoot, l.opts.WorkspaceRoot,
		"--chdir", chdirTarget,
	)
}

func (l *LinuxEngine) shouldUnshareNet(isSkillInstall bool) bool {
	if isSkillInstall || l.opts.Airgap || strings.EqualFold(l.opts.Profile, "airgap") {
		return true
	}
	if l.opts.AllowDirectNet {
		return false
	}
	isPermissive := strings.EqualFold(l.opts.Profile, "permissive")
	if l.opts.AntiLoopback || !isPermissive {
		return true
	}
	switch strings.ToLower(l.opts.Profile) {
	case "anti-loopback", "anti_loopback", "agent", "dev-agent", "dev_agent",
		"untrusted-agent", "untrusted_agent", "skill-install", "skill_install",
		"mcp", "mcp-wrap", "mcp_wrap", "mcp-gateway", "mcp_gateway", "strict-agent":
		return true
	}
	return false
}

func expandBwrapTilde(cleaned, userHome string) string {
	if cleaned == "~" && userHome != "" {
		return userHome
	}
	if strings.HasPrefix(cleaned, "~/") && userHome != "" {
		return filepath.Join(userHome, cleaned[2:])
	}
	return cleaned
}

func ensureUnreadableFileMask(scRoot string) (string, error) {
	unreadableMask := filepath.Join(scRoot, ".airlock_secret_mask")
	if f, openErr := os.OpenFile(unreadableMask, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0000); openErr == nil { //nolint:gosec // opens unreadable mask file in private scratch dir
		_ = f.Close()
		if err := os.Chmod(unreadableMask, 0000); err != nil {
			return "", fmt.Errorf("sandbox: failed to enforce 0000 permissions on unreadable file mask: %w", err)
		}
		return unreadableMask, nil
	} else if os.IsExist(openErr) {
		fi, statErr := os.Lstat(unreadableMask)
		if statErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0) {
			return "", fmt.Errorf("sandbox: unreadable file mask path is not a 0000 regular file")
		}
		return unreadableMask, nil
	} else {
		return "", fmt.Errorf("sandbox: failed to create unreadable file mask: %w", openErr)
	}
}

func ensureUnreadableDirMask(scRoot string) (string, error) {
	unreadableDirMask := filepath.Join(scRoot, ".airlock_secret_dir_mask")
	if err := os.Mkdir(unreadableDirMask, 0000); err != nil {
		if !os.IsExist(err) {
			return "", fmt.Errorf("sandbox: failed to create unreadable dir mask: %w", err)
		}
		fi, statErr := os.Lstat(unreadableDirMask)
		if statErr != nil {
			return "", fmt.Errorf("sandbox: unreadable dir mask path failed lstat: %w", statErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0) {
			return "", fmt.Errorf("sandbox: unreadable dir mask path is not a 0000 directory")
		}
		return unreadableDirMask, nil
	}
	if err := os.Chmod(unreadableDirMask, 0000); err != nil {
		return "", fmt.Errorf("sandbox: failed to enforce 0000 permissions on unreadable dir mask: %w", err)
	}
	return unreadableDirMask, nil
}

func (l *LinuxEngine) appendBwrapSocketsAndToolchains(args []string, val *bwrapPathValidator, userHome string) ([]string, error) {
	for _, sock := range l.opts.AllowedUnixSockets {
		cleanedSock := strings.TrimSpace(sock)
		if cleanedSock == "" {
			continue
		}
		if hasBwrapPathTraversal(cleanedSock) {
			return nil, fmt.Errorf("sandbox: unix socket path traversal %q rejected fail-closed", sock)
		}
		cleanedSock = expandBwrapTilde(cleanedSock, userHome)
		if err := val.validate(sock, cleanedSock, true, true); err != nil {
			return nil, err
		}
		args = append(args, "--bind-try", cleanedSock, cleanedSock)
	}

	if !val.isUntrusted && l.cacheMgr != nil && userHome != "" {
		for _, m := range l.cacheMgr.GetHostCacheMounts(userHome) {
			args = append(args, "--dir", m.HostPath, "--ro-bind-try", m.HostPath, m.HostPath)
		}
	}

	if userHome != "" {
		userToolchains := []string{
			filepath.Join(userHome, ".cargo", "bin"),
			filepath.Join(userHome, ".rustup"),
			filepath.Join(userHome, "go", "bin"),
			filepath.Join(userHome, ".nvm"),
			filepath.Join(userHome, ".fnm"),
			filepath.Join(userHome, ".pyenv"),
		}
		if !val.isUntrusted {
			userToolchains = append(userToolchains, filepath.Join(userHome, ".local", "bin"))
		}
		for _, tc := range userToolchains {
			args = append(args, "--dir", tc, "--ro-bind-try", tc, tc)
		}
	}
	return args, nil
}

func (l *LinuxEngine) appendBwrapExtraAllowMounts(args []string, val *bwrapPathValidator, userHome string) ([]string, error) {
	resolvedAllowRead, err := config.ResolveWorkspaceRelativePaths(l.opts.WorkspaceRoot, l.opts.ExtraAllowRead)
	if err != nil {
		return nil, fmt.Errorf("sandbox: invalid extra read paths: %w", err)
	}
	for _, p := range resolvedAllowRead {
		cleaned := expandBwrapTilde(strings.TrimSpace(p), userHome)
		if cleaned == "" {
			continue
		}
		if vErr := val.validate(p, cleaned, false, false); vErr != nil {
			return nil, vErr
		}
		if val.isInsideOrEqualWS(cleaned) {
			continue
		}
		args = append(args, "--dir", cleaned, "--ro-bind-try", cleaned, cleaned)
	}

	if cacheDir := strings.TrimSpace(l.opts.CacheDir); cacheDir != "" {
		if hasBwrapPathTraversal(cacheDir) {
			return nil, fmt.Errorf("sandbox: cache dir path traversal %q rejected fail-closed", l.opts.CacheDir)
		}
		cacheDir = expandBwrapTilde(cacheDir, userHome)
		if vErr := val.validate(l.opts.CacheDir, cacheDir, false, false); vErr != nil {
			return nil, vErr
		}
		if !val.isInsideOrEqualWS(cacheDir) {
			args = append(args, "--dir", cacheDir, "--ro-bind-try", cacheDir, cacheDir)
		}
	}

	resolvedAllowWrite, err := config.ResolveWorkspaceRelativePaths(l.opts.WorkspaceRoot, l.opts.ExtraAllowWrite)
	if err != nil {
		return nil, fmt.Errorf("sandbox: invalid extra write paths: %w", err)
	}
	for _, p := range resolvedAllowWrite {
		cleaned := expandBwrapTilde(strings.TrimSpace(p), userHome)
		if cleaned == "" {
			continue
		}
		if err := val.validate(p, cleaned, false, true); err != nil {
			return nil, err
		}
		if val.isInsideOrEqualWS(cleaned) {
			continue
		}
		args = append(args, "--dir", cleaned, "--bind-try", cleaned, cleaned)
	}
	return args, nil
}

func (l *LinuxEngine) appendBwrapWorkspaceGuards(args []string, seccompFile *os.File, unreadableMask string) ([]string, error) {
	gitDir := filepath.Join(l.opts.WorkspaceRoot, ".git")
	args = append(args, "--ro-bind-try", gitDir, gitDir)

	if l.opts.WorkspaceRoot != "" {
		secrets, err := FindWorkspaceSecrets(l.opts.WorkspaceRoot)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("sandbox: failed to enumerate workspace secrets: %w", err)
		}
		for _, secretPath := range secrets {
			args = append(args, "--ro-bind", unreadableMask, secretPath)
		}
	}

	if seccompFile != nil {
		args = append(args, "--seccomp", "3")
	}
	return args, nil
}

func (l *LinuxEngine) appendBwrapProfileAndCredentialMasks(args []string, sc scratch.Manager, userHome, unreadableMask, unreadableDirMask string, isSkillInstall bool) []string {
	maskTargets := collectLinuxMaskTargets(l.opts.ExtraDenyRead, userHome)

	switch {
	case strings.EqualFold(l.opts.Profile, "mcp") || strings.EqualFold(l.opts.Profile, "mcp-wrap") || strings.EqualFold(l.opts.Profile, "mcp_wrap"):
		args = profile.AugmentBwrapArgsForMCPWithMasks(args, "", unreadableMask, unreadableDirMask)
		maskTargets = append(maskTargets, profile.ExpandHomeDenyTargets(userHome, profile.MCPDefaultDenyPaths)...)
	case strings.EqualFold(l.opts.Profile, "mcp-gateway") || strings.EqualFold(l.opts.Profile, "mcp_gateway"):
		args = profile.AugmentBwrapArgsForMCPGatewayWithMasks(args, "", unreadableMask, unreadableDirMask)
		maskTargets = append(maskTargets, profile.ExpandHomeDenyTargets(userHome, profile.MCPGatewayDefaultDenyPaths)...)
	case strings.EqualFold(l.opts.Profile, "web-worker") || strings.EqualFold(l.opts.Profile, "web_worker"):
		args = profile.AugmentBwrapArgsForWebWorker(args, l.opts.WorkspaceRoot, sc.Root())
	case strings.EqualFold(l.opts.Profile, "dev-agent") || strings.EqualFold(l.opts.Profile, "dev_agent"):
		args = append(args,
			"--cap-drop", "ALL",
			"--tmpfs", "/proc/sys",
			"--ro-bind-try", unreadableMask, "/proc/kcore",
		)
	case config.IsUntrustedOrSkillInstallProfile(l.opts.Profile):
		uaCfg := profile.UntrustedAgentConfig{
			WorkDir:          l.opts.WorkspaceRoot,
			AllowEgressHosts: l.opts.AllowEgressHosts,
			KeylessProxyAddr: l.opts.KeylessProxyAddr,
		}
		if isSkillInstall {
			uaCfg = profile.UntrustedAgentConfig{WorkDir: l.opts.WorkspaceRoot}
		}
		args = profile.AugmentBwrapRuntimeFlagsForUntrustedAgent(args, unreadableMask, uaCfg)
		maskTargets = append(maskTargets, profile.UntrustedAgentSystemDenyTargets()...)
		maskTargets = append(maskTargets, profile.ExpandHomeDenyTargets(userHome, profile.UntrustedAgentDefaultDenyPaths())...)
	}

	var linuxTargets []string
	for _, t := range maskTargets {
		slash := filepath.ToSlash(t)
		if strings.Contains(slash, "/Library/") {
			continue
		}
		if runtime.GOOS == "linux" && strings.HasPrefix(slash, "/etc/cron") {
			if _, statErr := os.Lstat(t); os.IsNotExist(statErr) {
				continue
			}
		}
		linuxTargets = append(linuxTargets, t)
	}
	return profile.AppendBwrapDenyMasks(args, linuxTargets, unreadableMask, unreadableDirMask)
}

func collectLinuxMaskTargets(extraDenyRead []string, userHome string) []string {
	maskTargets := []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
	}
	for _, dr := range extraDenyRead {
		cleaned := expandBwrapTilde(strings.TrimSpace(dr), userHome)
		if cleaned == "" {
			continue
		}
		maskTargets = append(maskTargets, cleaned)
		if resolved := resolveBestEffortPath(cleaned); resolved != "" && resolved != cleaned {
			maskTargets = append(maskTargets, resolved)
		}
	}
	if userHome != "" {
		homeTargets := []string{
			".ssh", ".aws", ".gnupg", ".kube", ".docker", ".fabrial", ".locksmith",
			".npmrc", ".pypirc", ".netrc", ".git-credentials", ".azure", ".terraform.d",
			".vault-token", ".oci", ".pgpass", ".my.cnf", ".s3cfg", ".boto",
			filepath.Join(".cargo", "credentials"), filepath.Join(".cargo", "credentials.toml"),
			filepath.Join(".gem", "credentials"), ".claude", ".codex", ".cursor",
			".vscode", ".gemini", ".antigravity",
			filepath.Join(".config", "gh"), filepath.Join(".config", "gcloud"),
			filepath.Join(".config", "opencode"), filepath.Join(".config", "Cursor"),
			filepath.Join(".config", "Code"), ".zsh_history", ".bash_history",
			".psql_history", ".rediscli_history", ".zshenv", ".zprofile", ".zshrc",
			".bashrc", ".bash_profile", ".profile",
		}
		for _, ht := range homeTargets {
			maskTargets = append(maskTargets, filepath.Join(userHome, ht))
		}
	}
	return maskTargets
}

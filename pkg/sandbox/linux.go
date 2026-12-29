package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/airlock/pkg/cache"
	"github.com/bonjoski/airlock/pkg/config"
	"github.com/bonjoski/airlock/pkg/env"
	"github.com/bonjoski/airlock/pkg/landlock"
	"github.com/bonjoski/airlock/pkg/profile"
	"github.com/bonjoski/airlock/pkg/proxy"
	"github.com/bonjoski/airlock/pkg/pty"
	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/airlock/pkg/seccomp"
	"github.com/bonjoski/airlock/pkg/secrets"
	"github.com/bonjoski/airlock/pkg/vet"
)

var (
	// ErrUsernsDisabled indicates unprivileged user namespaces are restricted on the host (V-07).
	ErrUsernsDisabled = errors.New("unprivileged user namespaces are disabled on host")
	// ErrBwrapNotFound indicates bubblewrap executable was not located.
	ErrBwrapNotFound = errors.New("bubblewrap (bwrap) executable not found on PATH")
)

// LinuxEngine executes commands inside a hardened Bubblewrap container
// backed by unprivileged user namespaces and Seccomp-BPF syscall filters.
type LinuxEngine struct {
	opts                  Options
	cacheMgr              cache.Manager
	seccomp               seccomp.Filter
	detector              pty.Detector
	bwrapPath             string
	nestedVerifiedForTest bool
}

// NewLinuxEngine creates a new Linux sandbox engine using Bubblewrap and user namespaces.
func NewLinuxEngine(opts Options) (*LinuxEngine, error) {
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("sandbox: %w: %w", ErrBwrapNotFound, err)
	}

	eng := &LinuxEngine{
		opts:      opts,
		cacheMgr:  cache.NewManager(),
		seccomp:   seccomp.NewFilter(),
		detector:  pty.NewDetector(),
		bwrapPath: bwrapPath,
	}

	// Verify fail-closed user namespace availability on Linux hosts (V-07)
	if runtime.GOOS == "linux" {
		if err := eng.CheckUserNamespaces(); err != nil {
			return nil, fmt.Errorf("sandbox: fail-closed security abort: %w", err)
		}
	}

	return eng, nil
}

// SetOptionsForTest sets the engine options for unit testing purposes.
func (l *LinuxEngine) SetOptionsForTest(opts Options) {
	l.opts = opts
}

// CheckUserNamespaces inspects host configuration to ensure unprivileged user namespaces
// and process isolation primitives are functional (V-07: prevents unconfined fallback).
func (l *LinuxEngine) CheckUserNamespaces() error {
	// 1. Inspect sysctl parameter if present
	cloneSetting := "/proc/sys/kernel/unprivileged_userns_clone"
	if data, err := os.ReadFile(cloneSetting); err == nil {
		val := strings.TrimSpace(string(data))
		if val == "0" {
			return fmt.Errorf("%w: %s is 0", ErrUsernsDisabled, cloneSetting)
		}
	}

	// 2. Perform a dry-run invocation of bwrap to verify capability
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	dryRunArgs := []string{
		"--unshare-user",
		"--unshare-pid",
		"--ro-bind-try", "/usr", "/usr",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/etc", "/etc",
		"--proc", "/proc",
		"--dev", "/dev",
		"--",
		"true",
	}

	cmd := exec.CommandContext(ctx, l.bwrapPath, dryRunArgs...)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: dry-run user namespace test failed: %w", ErrUsernsDisabled, err)
	}

	return nil
}

// FindWorkspaceSecrets discovers sensitive credential files across the workspace
// and its subdirectories that must be masked from untrusted read/write operations (V-04 / AIR-05).
func FindWorkspaceSecrets(workspaceRoot string) ([]string, error) {
	if _, err := os.Stat(workspaceRoot); err != nil {
		return nil, fmt.Errorf("sandbox: failed to inspect workspace: %w", err)
	}

	var found []string
	err := filepath.WalkDir(workspaceRoot, func(current string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if current == workspaceRoot {
				return walkErr
			}
			return nil
		}
		if current == workspaceRoot {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		// Only bind-mask regular files; symlinks are not followed
		if !d.Type().IsRegular() {
			return nil
		}

		isSecret := strings.HasPrefix(name, ".env") ||
			strings.HasSuffix(name, ".pem") ||
			strings.HasSuffix(name, ".key") ||
			strings.HasPrefix(name, "id_rsa") ||
			strings.HasPrefix(name, "id_ed25519") ||
			strings.HasPrefix(name, "id_ecdsa") ||
			strings.HasPrefix(name, "id_dsa") ||
			name == "secrets.json" ||
			name == "service-account.json"

		if isSecret {
			found = append(found, current)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("sandbox: failed to inspect workspace: %w", err)
	}

	return found, nil
}

// BuildBwrapArgs synthesizes the complete argument list for bubblewrap execution.
func (l *LinuxEngine) BuildBwrapArgs(sc scratch.Manager, seccompFile *os.File, userHome string) ([]string, error) {
	args := []string{
		// Process & Namespace Isolation (V-07, V-09)
		"--unshare-user",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-uts",
	}

	isSkillInstall := config.IsSkillInstallProfile(l.opts.Profile)
	if isSkillInstall && (len(l.opts.AllowEgressHosts) > 0 || strings.TrimSpace(l.opts.KeylessProxyAddr) != "" || len(l.opts.AllowedDomains) > 0 || l.opts.AllowDirectNet) {
		return nil, errors.New("skill-install: network egress, proxies, and allowed domains are forbidden (egress-blocked profile)")
	}

	// Network Namespace Detachment (V-09 / AIR-06: Isolates network when airgapped or when direct network is disabled)
	isPermissive := strings.EqualFold(l.opts.Profile, "permissive")
	if isSkillInstall || l.opts.Airgap || strings.EqualFold(l.opts.Profile, "airgap") ||
		(!l.opts.AllowDirectNet && (l.opts.AntiLoopback || !isPermissive ||
			strings.EqualFold(l.opts.Profile, "anti-loopback") ||
			strings.EqualFold(l.opts.Profile, "anti_loopback") ||
			strings.EqualFold(l.opts.Profile, "agent") ||
			strings.EqualFold(l.opts.Profile, "dev-agent") ||
			strings.EqualFold(l.opts.Profile, "dev_agent") ||
			strings.EqualFold(l.opts.Profile, "untrusted-agent") ||
			strings.EqualFold(l.opts.Profile, "untrusted_agent") ||
			strings.EqualFold(l.opts.Profile, "skill-install") ||
			strings.EqualFold(l.opts.Profile, "skill_install") ||
			strings.EqualFold(l.opts.Profile, "mcp") ||
			strings.EqualFold(l.opts.Profile, "mcp-wrap") ||
			strings.EqualFold(l.opts.Profile, "mcp_wrap") ||
			strings.EqualFold(l.opts.Profile, "mcp-gateway") ||
			strings.EqualFold(l.opts.Profile, "mcp_gateway") ||
			strings.EqualFold(l.opts.Profile, "strict-agent"))) {
		args = append(args, "--unshare-net")
	}

	// Build unified deny list for ExtraAllowRead / ExtraAllowWrite / AllowedUnixSockets validation
	effectiveDenies := append([]string(nil), landlock.DevAgentDefaultDenyPaths...)
	effectiveDenies = append(effectiveDenies, l.opts.ExtraDenyRead...)
	effectiveDenies = append(effectiveDenies, l.opts.ExtraDenyWrite...)
	isUntrustedProfile := config.IsUntrustedOrSkillInstallProfile(l.opts.Profile)
	if isUntrustedProfile {
		effectiveDenies = append(effectiveDenies, profile.UntrustedAgentDefaultDenyPaths...)
	}
	resolveBestEffort := func(target string) string {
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
	isAncestorOrEqual := func(cand, target string) bool {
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
	if sc == nil {
		return nil, fmt.Errorf("sandbox: scratch context is required")
	}
	resolvedWS := resolveBestEffort(l.opts.WorkspaceRoot)
	normWS := strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(l.opts.WorkspaceRoot)), "/"))
	normResolvedWS := strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(resolvedWS)), "/"))
	scRoot := sc.Root()
	resolvedScRoot := resolveBestEffort(scRoot)
	validateExtraPath := func(raw, resolved string, isSocket, isWrite bool) error {
		if !filepath.IsAbs(resolved) {
			return fmt.Errorf("sandbox: relative path %q rejected fail-closed", raw)
		}
		candidates := []string{resolved}
		if evalPath := resolveBestEffort(resolved); evalPath != resolved {
			candidates = append(candidates, evalPath)
		}
		for _, c := range candidates {
			normC := strings.ToLower(strings.TrimSuffix(filepath.ToSlash(filepath.Clean(c)), "/"))
			if isSocket && (normC == "/tmp" || normC == "/private/tmp") {
				return fmt.Errorf("sandbox: forbidden unix socket path %q rejected fail-closed", raw)
			}
			// Reject WorkspaceRoot equal/ancestor/descendant overmounts for sockets (prevents shadowing .git RO & .env masks or binding WorkspaceRoot/.git)
			if isSocket && (isAncestorOrEqual(c, l.opts.WorkspaceRoot) || isAncestorOrEqual(c, resolvedWS) ||
				isAncestorOrEqual(l.opts.WorkspaceRoot, c) || isAncestorOrEqual(resolvedWS, c)) {
				return fmt.Errorf("sandbox: forbidden unix socket path %q overlapping workspace rejected fail-closed", raw)
			}
			if !isSocket && normC != normWS && normC != normResolvedWS &&
				(isAncestorOrEqual(c, l.opts.WorkspaceRoot) || isAncestorOrEqual(c, resolvedWS)) {
				return fmt.Errorf("sandbox: forbidden ancestor path %q of workspace rejected fail-closed", raw)
			}
			// Reject scratch root equal/ancestor/descendant (protects .canaries.json / .lock / masks)
			if scRoot != "" {
				if isAncestorOrEqual(c, scRoot) || isAncestorOrEqual(c, resolvedScRoot) ||
					isAncestorOrEqual(scRoot, c) || isAncestorOrEqual(resolvedScRoot, c) {
					return fmt.Errorf("sandbox: forbidden path %q overlapping scratch root rejected fail-closed", raw)
				}
			}
			if isUntrustedProfile && isWrite && (normC == "/etc" || strings.HasPrefix(normC, "/etc/")) {
				return fmt.Errorf("sandbox: forbidden untrusted-agent write path %q rejected fail-closed", raw)
			}
			if config.IsForbiddenPath(c) || landlock.IsPathDenied(c, userHome, effectiveDenies) {
				return fmt.Errorf("sandbox: forbidden path %q rejected fail-closed", raw)
			}
		}
		return nil
	}

	// System Toolchains & Runtimes (Read-Only)
	systemDirs := []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/opt", "/etc"}
	for _, sysDir := range systemDirs {
		args = append(args, "--ro-bind-try", sysDir, sysDir)
	}

	// Mount DNS stub resolver configurations (e.g. systemd-resolved stub in /run)
	if resolvedTarget, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil && resolvedTarget != "/etc/resolv.conf" {
		targetDir := filepath.Dir(resolvedTarget)
		args = append(args, "--ro-bind-try", targetDir, targetDir)
		args = append(args, "--ro-bind-try", resolvedTarget, resolvedTarget)
	}
	args = append(args,
		"--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve",
		"--ro-bind-try", "/run/resolvconf", "/run/resolvconf",
	)

	// Virtual filesystems
	args = append(args,
		"--proc", "/proc",
		"--dev", "/dev",
	)

	// Ephemeral Scratch Space (V-11: 0700 private directories)
	args = append(args,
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

	// Workspace Root Mount (Read-Write by default, or Read-Only if denied write by policy)
	wsBindFlag := "--bind"
	wsResolved := resolveBestEffort(l.opts.WorkspaceRoot)
	for _, dw := range l.opts.ExtraDenyWrite {
		cleanedDW := strings.TrimSpace(dw)
		if cleanedDW == "" {
			continue
		}
		if cleanedDW == "~" && userHome != "" {
			cleanedDW = userHome
		} else if strings.HasPrefix(cleanedDW, "~/") && userHome != "" {
			cleanedDW = filepath.Join(userHome, cleanedDW[2:])
		}
		dwRes := resolveBestEffort(cleanedDW)
		if dwRes == wsResolved || isSubpath(dwRes, wsResolved) {
			wsBindFlag = "--ro-bind"
			break
		}
	}
	args = append(args,
		"--dir", l.opts.WorkspaceRoot,
		wsBindFlag, l.opts.WorkspaceRoot, l.opts.WorkspaceRoot,
		"--chdir", chdirTarget,
	)

	// Idempotent 0000 unreadable file mask (O_EXCL + Perm()==0 fail-closed against pre-planted symlinks/permissive files)
	unreadableMask := filepath.Join(sc.Root(), ".airlock_secret_mask")
	if f, openErr := os.OpenFile(unreadableMask, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0000); openErr == nil {
		_ = f.Close()
		if err := os.Chmod(unreadableMask, 0000); err != nil {
			return nil, fmt.Errorf("sandbox: failed to enforce 0000 permissions on unreadable file mask: %w", err)
		}
	} else if os.IsExist(openErr) {
		fi, statErr := os.Lstat(unreadableMask)
		if statErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0) {
			return nil, fmt.Errorf("sandbox: unreadable file mask path is not a 0000 regular file")
		}
	} else {
		return nil, fmt.Errorf("sandbox: failed to create unreadable file mask: %w", openErr)
	}

	// Whitelisted Unix Domain Sockets (RW --bind-try; mounted AFTER base /tmp and system dirs,
	// validated with isWrite=true so untrusted-agent /etc/* writes are blocked fail-closed)
	hasPathTraversal := func(raw string) bool {
		for _, seg := range strings.Split(strings.ReplaceAll(raw, "\\", "/"), "/") {
			if seg == ".." {
				return true
			}
		}
		return false
	}
	for _, sock := range l.opts.AllowedUnixSockets {
		cleanedSock := strings.TrimSpace(sock)
		if cleanedSock == "" {
			continue
		}
		if hasPathTraversal(cleanedSock) {
			return nil, fmt.Errorf("sandbox: unix socket path traversal %q rejected fail-closed", sock)
		}
		if strings.HasPrefix(cleanedSock, "~/") && userHome != "" {
			cleanedSock = filepath.Join(userHome, cleanedSock[2:])
		}
		if err := validateExtraPath(sock, cleanedSock, true, true); err != nil {
			return nil, err
		}
		args = append(args, "--bind-try", cleanedSock, cleanedSock)
	}

	// Read-Only Host Package Caches (V-12: Prevents Cold Cache Penalty; omitted for untrusted-agent & skill-install)
	if !isUntrustedProfile && l.cacheMgr != nil && userHome != "" {
		cacheMounts := l.cacheMgr.GetHostCacheMounts(userHome)
		for _, m := range cacheMounts {
			args = append(args, "--dir", m.HostPath, "--ro-bind-try", m.HostPath, m.HostPath)
		}
	}

	// Host user runtime toolchains for Go, Rust, Node, Python (Read-Only)
	// Strictly omit ~/.local/bin (and host user caches above) under untrusted-agent / skill-install.
	if userHome != "" {
		userToolchains := []string{
			filepath.Join(userHome, ".cargo", "bin"),
			filepath.Join(userHome, ".rustup"),
			filepath.Join(userHome, "go", "bin"),
			filepath.Join(userHome, ".nvm"),
			filepath.Join(userHome, ".fnm"),
			filepath.Join(userHome, ".pyenv"),
		}
		if !isUntrustedProfile {
			userToolchains = append(userToolchains, filepath.Join(userHome, ".local", "bin"))
		}
		for _, tc := range userToolchains {
			args = append(args, "--dir", tc, "--ro-bind-try", tc, tc)
		}
	}

	isInsideOrEqualWS := func(p string) bool {
		if l.opts.WorkspaceRoot == "" {
			return false
		}
		for _, c := range []string{p, resolveBestEffort(p)} {
			if isAncestorOrEqual(l.opts.WorkspaceRoot, c) || isAncestorOrEqual(resolvedWS, c) {
				return true
			}
		}
		return false
	}

	// Extra allowed read paths (fail-closed against traversal, symlink escapes, forbidden credentials, sockets, and ancestors)
	resolvedAllowRead, err := config.ResolveWorkspaceRelativePaths(l.opts.WorkspaceRoot, l.opts.ExtraAllowRead)
	if err != nil {
		return nil, fmt.Errorf("sandbox: invalid extra read paths: %w", err)
	}
	for _, p := range resolvedAllowRead {
		cleaned := strings.TrimSpace(p)
		if cleaned == "" {
			continue
		}
		if cleaned == "~" && userHome != "" {
			cleaned = userHome
		} else if strings.HasPrefix(cleaned, "~/") && userHome != "" {
			cleaned = filepath.Join(userHome, cleaned[2:])
		}
		if err := validateExtraPath(p, cleaned, false, false); err != nil {
			return nil, err
		}
		// Skip if raw or symlink-resolved target is equal to or inside workspace root (prevents unmasked alias mounts)
		if isInsideOrEqualWS(cleaned) {
			continue
		}
		args = append(args, "--dir", cleaned, "--ro-bind-try", cleaned, cleaned)
	}

	// Mount CacheDir if provided (trimmed, ~-expanded, and validated fail-closed matching macOS engine)
	if cacheDir := strings.TrimSpace(l.opts.CacheDir); cacheDir != "" {
		if hasPathTraversal(cacheDir) {
			return nil, fmt.Errorf("sandbox: cache dir path traversal %q rejected fail-closed", l.opts.CacheDir)
		}
		if strings.HasPrefix(cacheDir, "~/") && userHome != "" {
			cacheDir = filepath.Join(userHome, cacheDir[2:])
		}
		if err := validateExtraPath(l.opts.CacheDir, cacheDir, false, false); err != nil {
			return nil, err
		}
		// Never remount the workspace (or any symlink alias/descendant of it) read-only via CacheDir
		if !isInsideOrEqualWS(cacheDir) {
			args = append(args, "--dir", cacheDir, "--ro-bind-try", cacheDir, cacheDir)
		}
	}

	// Extra allowed write paths (fail-closed against traversal, symlink escapes, forbidden credentials, sockets, and ancestors)
	resolvedAllowWrite, err := config.ResolveWorkspaceRelativePaths(l.opts.WorkspaceRoot, l.opts.ExtraAllowWrite)
	if err != nil {
		return nil, fmt.Errorf("sandbox: invalid extra write paths: %w", err)
	}
	for _, p := range resolvedAllowWrite {
		cleaned := strings.TrimSpace(p)
		if cleaned == "" {
			continue
		}
		if cleaned == "~" && userHome != "" {
			cleaned = userHome
		} else if strings.HasPrefix(cleaned, "~/") && userHome != "" {
			cleaned = filepath.Join(userHome, cleaned[2:])
		}
		if err := validateExtraPath(p, cleaned, false, true); err != nil {
			return nil, err
		}
		// Skip if raw or symlink-resolved target is equal to or inside workspace root (prevents unmasked RW alias exposing .git/.env)
		if isInsideOrEqualWS(cleaned) {
			continue
		}
		args = append(args, "--dir", cleaned, "--bind-try", cleaned, cleaned)
	}

	// High-Precedence Workspace Protections (placed strictly AFTER all extra/socket mounts so
	// no overmount can ever shadow .git read-only protection or workspace .env secret masks):
	// Git Metadata Protection (V-03: Workspace Poisoning Prevention)
	gitDir := filepath.Join(l.opts.WorkspaceRoot, ".git")
	args = append(args, "--ro-bind-try", gitDir, gitDir)

	// Workspace Secret Masking (V-04: Read Denial via 0000 unreadable file)
	if l.opts.WorkspaceRoot != "" {
		secrets, err := FindWorkspaceSecrets(l.opts.WorkspaceRoot)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("sandbox: failed to enumerate workspace secrets: %w", err)
		}
		for _, secretPath := range secrets {
			args = append(args, "--ro-bind", unreadableMask, secretPath)
		}
	}

	// Seccomp-BPF Syscall Filter Attachment (Target 2 / V-05, V-09)
	// When passed via cmd.ExtraFiles[0], the child FD is always 3.
	if seccompFile != nil {
		args = append(args, "--seccomp", "3")
	}

	// Fail-closed creation of an unreadable 0000 directory mask for directory bind-mounts (prevents ENOTDIR)
	unreadableDirMask := filepath.Join(sc.Root(), ".airlock_secret_dir_mask")
	if err := os.Mkdir(unreadableDirMask, 0000); err != nil {
		if !os.IsExist(err) {
			return nil, fmt.Errorf("sandbox: failed to create unreadable dir mask: %w", err)
		}
		fi, statErr := os.Lstat(unreadableDirMask)
		if statErr != nil {
			return nil, fmt.Errorf("sandbox: unreadable dir mask path failed lstat: %w", statErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0) {
			return nil, fmt.Errorf("sandbox: unreadable dir mask path is not a 0000 directory")
		}
	} else if err := os.Chmod(unreadableDirMask, 0000); err != nil {
		return nil, fmt.Errorf("sandbox: failed to enforce 0000 permissions on unreadable dir mask: %w", err)
	}

	// Host credential & profile deny masking across all profiles (AIR-05 / RFC-2026-11-28-72).
	// Always mask Docker daemon sockets across all profiles (MS_RDONLY does not block AF_UNIX connect),
	// and merge host secrets + profile-specific targets into a single deduplicated list so
	// nested file targets (e.g. ~/.ssh/authorized_keys) are always mounted BEFORE parent
	// read-only 0000 directories (e.g. ~/.ssh), preventing EROFS/EACCES startup failures.
	maskTargets := []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
	}
	for _, dr := range l.opts.ExtraDenyRead {
		cleaned := strings.TrimSpace(dr)
		if cleaned == "" {
			continue
		}
		if cleaned == "~" && userHome != "" {
			cleaned = userHome
		} else if strings.HasPrefix(cleaned, "~/") && userHome != "" {
			cleaned = filepath.Join(userHome, cleaned[2:])
		}
		maskTargets = append(maskTargets, cleaned)
		if resolved := resolveBestEffort(cleaned); resolved != "" && resolved != cleaned {
			maskTargets = append(maskTargets, resolved)
		}
	}
	if userHome != "" {
		maskTargets = append(maskTargets,
			filepath.Join(userHome, ".ssh"),
			filepath.Join(userHome, ".aws"),
			filepath.Join(userHome, ".gnupg"),
			filepath.Join(userHome, ".kube"),
			filepath.Join(userHome, ".docker"),
			filepath.Join(userHome, ".fabrial"),
			filepath.Join(userHome, ".locksmith"),
			filepath.Join(userHome, ".npmrc"),
			filepath.Join(userHome, ".pypirc"),
			filepath.Join(userHome, ".netrc"),
			filepath.Join(userHome, ".git-credentials"),
			filepath.Join(userHome, ".azure"),
			filepath.Join(userHome, ".terraform.d"),
			filepath.Join(userHome, ".vault-token"),
			filepath.Join(userHome, ".oci"),
			filepath.Join(userHome, ".pgpass"),
			filepath.Join(userHome, ".my.cnf"),
			filepath.Join(userHome, ".s3cfg"),
			filepath.Join(userHome, ".boto"),
			filepath.Join(userHome, ".cargo", "credentials"),
			filepath.Join(userHome, ".cargo", "credentials.toml"),
			filepath.Join(userHome, ".gem", "credentials"),
			filepath.Join(userHome, ".claude"),
			filepath.Join(userHome, ".codex"),
			filepath.Join(userHome, ".cursor"),
			filepath.Join(userHome, ".vscode"),
			filepath.Join(userHome, ".gemini"),
			filepath.Join(userHome, ".antigravity"),
			filepath.Join(userHome, ".config", "gh"),
			filepath.Join(userHome, ".config", "gcloud"),
			filepath.Join(userHome, ".config", "opencode"),
			filepath.Join(userHome, ".config", "Cursor"),
			filepath.Join(userHome, ".config", "Code"),
			filepath.Join(userHome, ".zsh_history"),
			filepath.Join(userHome, ".bash_history"),
			filepath.Join(userHome, ".psql_history"),
			filepath.Join(userHome, ".rediscli_history"),
			filepath.Join(userHome, ".zshenv"),
			filepath.Join(userHome, ".zprofile"),
			filepath.Join(userHome, ".zshrc"),
			filepath.Join(userHome, ".bashrc"),
			filepath.Join(userHome, ".bash_profile"),
			filepath.Join(userHome, ".profile"),
		)
	}

	// Profile-specific sandbox hardening, capability dropping & target collection
	switch {
	case strings.EqualFold(l.opts.Profile, "mcp") || strings.EqualFold(l.opts.Profile, "mcp-wrap") || strings.EqualFold(l.opts.Profile, "mcp_wrap"):
		args = profile.AugmentBwrapArgsForMCPWithMasks(args, "", unreadableMask, unreadableDirMask)
		maskTargets = append(maskTargets, profile.ExpandHomeDenyTargets(userHome, profile.MCPDefaultDenyPaths)...)
	case strings.EqualFold(l.opts.Profile, "mcp-gateway") || strings.EqualFold(l.opts.Profile, "mcp_gateway"):
		args = profile.AugmentBwrapArgsForMCPGatewayWithMasks(args, "", unreadableMask, unreadableDirMask)
		maskTargets = append(maskTargets, profile.ExpandHomeDenyTargets(userHome, profile.MCPGatewayDefaultDenyPaths)...)
	case strings.EqualFold(l.opts.Profile, "web-worker") || strings.EqualFold(l.opts.Profile, "web_worker"):
		scratchPath := ""
		if sc != nil {
			scratchPath = sc.Root()
		}
		args = profile.AugmentBwrapArgsForWebWorker(args, l.opts.WorkspaceRoot, scratchPath)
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
		maskTargets = append(maskTargets, profile.ExpandHomeDenyTargets(userHome, profile.UntrustedAgentDefaultDenyPaths)...)
	}

	// Filter out macOS-only ~/Library/... targets and nonexistent /etc/cron* targets on Linux
	// (preventing EROFS inside read-only /etc on minimal Linux distros without cronie).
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
	args = profile.AppendBwrapDenyMasks(args, linuxTargets, unreadableMask, unreadableDirMask)

	// Ensure child terminates when supervisor exits
	args = append(args, "--die-with-parent", "--")

	return args, nil
}

// Execute runs the target command within the Linux Bubblewrap sandbox.
func (l *LinuxEngine) Execute(ctx context.Context, cmdArgs []string) (int, error) {
	if len(cmdArgs) == 0 {
		return 1, errors.New("sandbox: no command specified for execution")
	}

	// 0. Archive Extraction & Zip-Slip Confinement Gate (GHSA-qh76-45cr-8xrc)
	if err := ValidateArchiveCommandConfinement(l.opts.WorkspaceRoot, l.opts.WorkingDir, cmdArgs); err != nil {
		return 1, err
	}

	// 1. Pre-Execution Static Analysis (Argus / vetpkg) — ALWAYS enforced, even when nested (AIR-03)
	inspector := l.opts.Inspector
	if inspector == nil && l.opts.VetEnabled {
		inspector = vet.NewEngine(vet.Config{
			StrictMode:   l.opts.VetStrict,
			ExternalTool: l.opts.VetTool,
			IgnoredRules: l.opts.IgnoredVetRules,
			Logger:       l.opts.AuditLogger,
		})
	}
	if inspector != nil {
		report, err := inspector.Inspect(ctx, cmdArgs, l.opts.WorkspaceRoot)
		if err == nil && report != nil {
			for _, f := range report.Findings {
				fmt.Fprintf(l.resolveStderr(), "airlock [argus]: [%s] %s: %s\n", f.Severity, f.RuleID, f.Description)
			}
			if report.BlockExecution {
				return 1, fmt.Errorf("sandbox: execution blocked by Argus static analysis policy (risk: %s)", report.MaxRisk)
			}
		}
	}

	// 2. Kernel-Verified Recursive Sandbox Detection (V-14 / AIR-03)
	// Never trust caller-supplied __AIRLOCK_ACTIVE=1 unless PR_GET_SECCOMP confirms active confinement.
	if os.Getenv("__AIRLOCK_ACTIVE") == "1" {
		if isKernelSandboxed() || l.nestedVerifiedForTest {
			if l.opts.Airgap || strings.EqualFold(l.opts.Profile, "airgap") {
				return 1, errors.New("sandbox: cannot enforce --airgap inside an already-active nested sandbox session")
			}
			nestedEnv := env.BuildCleanEnvironment(env.Config{
				VirtualHome:        os.Getenv("HOME"),
				ScratchDir:         os.Getenv("TMPDIR"),
				ProxyURL:           os.Getenv("HTTP_PROXY"),
				DNSResolverAddress: os.Getenv("AIRLOCK_DNS"),
				KeepEnv:            l.opts.KeepEnv,
				DenyEnv:            l.opts.DenyEnv,
			}, os.Environ())

			cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
			if l.opts.WorkingDir != "" {
				cmd.Dir = l.opts.WorkingDir
			} else {
				cmd.Dir = l.opts.WorkspaceRoot
			}
			cmd.Env = nestedEnv
			cmd.Stdin = l.resolveStdin()
			cmd.Stdout = l.resolveStdout()
			cmd.Stderr = l.resolveStderr()
			if err := cmd.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					return exitErr.ExitCode(), nil
				}
				return 1, fmt.Errorf("sandbox: nested execution failed: %w", err)
			}
			return 0, nil
		}
		fmt.Fprintf(l.resolveStderr(), "airlock: warning: ignoring unverified __AIRLOCK_ACTIVE=1 in unconfined process\n")
	}

	// 3. Orphan Scavenger (V-11)
	_, _ = scratch.ScavengeOrphans(l.opts.ScratchBase, 24*time.Hour)

	// 4. Ephemeral Scratch Space Allocation (V-11: 0700 perm, advisory flock, optional canaries)
	sc, err := scratch.NewWithOptions(scratch.Options{
		BaseDir:           l.opts.ScratchBase,
		EnableHoneytokens: l.opts.EnableHoneytokens,
		ActiveProfile:     l.opts.Profile,
		SessionID:         l.opts.SessionID,
	})
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to provision ephemeral scratch directory: %w", err)
	}
	defer func() {
		_ = sc.Cleanup()
	}()

	var canaryMatcher proxy.CanaryMatcher
	if l.opts.EnableHoneytokens && len(sc.Canaries()) > 0 {
		canaryMatcher = proxy.NewSessionCanaryMatcher(sc.Canaries())
	}

	// 4. Start Egress Proxy (unless in airgap/skill-install mode or direct network mode)
	isSkillInstall := config.IsSkillInstallProfile(l.opts.Profile)
	if isSkillInstall && (len(l.opts.AllowEgressHosts) > 0 || strings.TrimSpace(l.opts.KeylessProxyAddr) != "" || len(l.opts.AllowedDomains) > 0 || l.opts.AllowDirectNet) {
		return 1, errors.New("skill-install: network egress, proxies, and allowed domains are forbidden (egress-blocked profile)")
	}
	var prx proxy.Proxy
	if !isSkillInstall && !l.opts.Airgap && !l.opts.AllowDirectNet {
		p, err := proxy.NewWithOptions(proxy.Options{
			AllowedDomains: l.opts.AllowedDomains,
			Logger:         l.opts.AuditLogger,
			PromptHandler:  l.opts.PromptHandler,
			ConfigPath:     l.opts.ConfigPath,
			CanaryMatcher:  canaryMatcher,
		})
		if err != nil {
			return 1, fmt.Errorf("sandbox: failed to start egress proxy: %w", err)
		}
		prx = p
		defer func() {
			_ = prx.Close()
		}()
	}

	proxyURL := ""
	dnsAddr := ""
	if prx != nil {
		proxyURL = prx.URL()
		if dp := prx.DNSPort(); dp > 0 {
			dnsAddr = fmt.Sprintf("127.0.0.1:%d", dp)
		}
	}

	// 4b. Static ELF Pre-Pass: inspect binary symbols to prune unneeded network syscalls
	targetBin := cmdArgs[0]
	if resolvedPath, err := exec.LookPath(targetBin); err == nil {
		targetBin = resolvedPath
	}
	if elfRes, err := seccomp.AnalyzeELF(targetBin, runtime.GOARCH); err == nil && elfRes != nil && elfRes.Prunable {
		l.seccomp.PruneSyscalls(elfRes.PrunedSyscallNrs)
		if os.Getenv("AIRLOCK_DEBUG") == "1" || l.opts.Debug {
			fmt.Fprintf(l.resolveStderr(), "airlock: [ELF-Analyze] No network symbols found. Pruned %d socket syscalls from BPF filter.\n", len(elfRes.PrunedSyscallNrs))
		}
	}

	// 5. Generate Seccomp-BPF Filter File (Target 2)
	seccompFile, err := l.seccomp.CreateFilterFile(runtime.GOARCH)
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to generate seccomp filter: %w", err)
	}
	defer func() {
		_ = seccompFile.Close()
		if rmErr := os.Remove(seccompFile.Name()); rmErr != nil && !os.IsNotExist(rmErr) {
			// Non-fatal cleanup warning
		}
	}()

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to resolve user home directory: %w", err)
	}

	// 6. Build Bubblewrap Arguments
	bwrapArgs, err := l.BuildBwrapArgs(sc, seccompFile, homeDir)
	if err != nil {
		return 1, fmt.Errorf("sandbox: failed to synthesize bubblewrap args: %w", err)
	}
	fullArgs := append(bwrapArgs, cmdArgs...)

	// 7. Sanitize Environment (V-07 / AIR-02: Wire DenyEnv matching macos.go)
	envConfig := env.Config{
		VirtualHome:        sc.HomeDir(),
		ScratchDir:         sc.TmpDir(),
		StagingCache:       sc.CacheStagingDir(),
		ProxyURL:           proxyURL,
		DNSResolverAddress: dnsAddr,
		KeepEnv:            l.opts.KeepEnv,
		DenyEnv:            l.opts.DenyEnv,
	}
	sanitizer := env.NewSanitizer(envConfig)
	sanitizedEnv := sanitizer.Sanitize(os.Environ())
	if config.IsUntrustedOrSkillInstallProfile(l.opts.Profile) {
		uaCfg := profile.UntrustedAgentConfig{
			WorkDir:          l.opts.WorkspaceRoot,
			AllowEgressHosts: l.opts.AllowEgressHosts,
			KeylessProxyAddr: l.opts.KeylessProxyAddr,
		}
		if isSkillInstall {
			uaCfg = profile.UntrustedAgentConfig{WorkDir: l.opts.WorkspaceRoot}
		}
		sanitizedEnv, err = profile.BuildUntrustedAgentEnv(sanitizedEnv, uaCfg)
		if err != nil {
			return 1, fmt.Errorf("sandbox: failed to build %s environment: %w", l.opts.Profile, err)
		}
	}

	// 7b. Ephemeral Secret Leasing (ETX / Locksmith Integration)
	if len(l.opts.LeasedSecrets) > 0 {
		lsClient := secrets.NewLocksmithClient(l.opts.LocksmithSocket)
		for _, secretName := range l.opts.LeasedSecrets {
			if env.IsDenied(secretName, l.opts.DenyEnv) {
				return 1, fmt.Errorf("sandbox: refusing to lease denied environment variable %q", secretName)
			}
			resp, cleanup, leaseErr := lsClient.RequestLease(ctx, secretName, 5*time.Minute, l.opts.SessionTicket)
			if leaseErr != nil {
				return 1, fmt.Errorf("sandbox: failed to lease secret %q from Locksmith: %w", secretName, leaseErr)
			}
			defer cleanup()
			sanitizedEnv = append(sanitizedEnv, fmt.Sprintf("%s=%s", secretName, string(resp.SecretValue)))
		}
	}

	// 7c. Injected Extra Environment Variables (e.g. MCP offline configuration)
	for _, envVar := range l.opts.ExtraEnv {
		if idx := strings.Index(envVar, "="); idx != -1 {
			k := envVar[:idx]
			if env.IsDenied(k, l.opts.DenyEnv) {
				continue
			}
			prefix := k + "="
			replaced := false
			for i, existing := range sanitizedEnv {
				if strings.HasPrefix(existing, prefix) {
					sanitizedEnv[i] = envVar
					replaced = true
					break
				}
			}
			if !replaced {
				sanitizedEnv = append(sanitizedEnv, envVar)
			}
		} else {
			sanitizedEnv = append(sanitizedEnv, envVar)
		}
	}

	// 8. Assemble Command Execution via bwrap
	cmd := exec.CommandContext(ctx, l.bwrapPath, fullArgs...)
	if l.opts.WorkingDir != "" {
		cmd.Dir = l.opts.WorkingDir
	} else {
		cmd.Dir = l.opts.WorkspaceRoot
	}
	cmd.Env = sanitizedEnv
	cmd.Stdout = l.resolveStdout()
	cmd.Stderr = l.resolveStderr()
	cmd.ExtraFiles = []*os.File{seccompFile} // Passed as child FD 3

	// 9. Non-Interactive Pipe Handling (V-14)
	detector := l.detector
	if detector == nil {
		detector = pty.NewDetector()
	}
	isInteractive := detector.IsTerminal(os.Stdin) && !l.opts.NonInteractive
	if isInteractive {
		cmd.Stdin = l.resolveStdin()
	} else {
		cmd.Stdin = nil
	}

	// 10. Signal Forwarding
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigChan)

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("sandbox: failed to start sandboxed process: %w", err)
	}

	go func() {
		for sig := range sigChan {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	// 11. Wait for Termination and Forward Exit Code
	err = cmd.Wait()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return 1, fmt.Errorf("sandbox: process wait failed: %w", err)
		}
	}

	// 12. Post-Execution Cache Synchronization (V-12: Zero Cold-Start Performance)
	if exitCode == 0 {
		if syncErr := l.cacheMgr.SyncBack(sc.CacheStagingDir(), homeDir); syncErr != nil {
			// Non-fatal warning on cache sync failure
			fmt.Fprintf(l.resolveStderr(), "airlock: warning: failed to sync staging cache: %v\n", syncErr)
		}
	}

	return exitCode, nil
}

func (l *LinuxEngine) resolveStdout() io.Writer {
	if l.opts.Stdout != nil {
		return l.opts.Stdout
	}
	return os.Stdout
}

func (l *LinuxEngine) resolveStderr() io.Writer {
	if l.opts.Stderr != nil {
		return l.opts.Stderr
	}
	return os.Stderr
}

func (l *LinuxEngine) resolveStdin() io.Reader {
	if l.opts.Stdin != nil {
		return l.opts.Stdin
	}
	return os.Stdin
}

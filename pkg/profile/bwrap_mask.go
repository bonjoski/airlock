package profile

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// IsSecretDirTarget reports whether target matches a known secret/IDE/persistence
// directory name or is a non-symlink directory on disk (via os.Lstat, never following
// symlinks) so Bubblewrap masks directories with a directory mount instead of a regular file.
func IsSecretDirTarget(target string) bool {
	norm := strings.ToLower(filepath.ToSlash(target))
	base := path.Base(norm)
	switch base {
	case ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".fabrial", ".locksmith",
		".azure", ".terraform.d", ".oci", ".claude", ".codex",
		".cursor", ".vscode", ".gemini", ".antigravity",
		"gh", "gcloud", "opencode", "cursor", "code", "antigravity",
		"keychains", "cookies", "safari", "launchagents",
		"cron.d", "cron.daily", "cron.hourly", "cron.weekly", "cron.monthly":
		return true
	}
	if fi, err := os.Lstat(target); err == nil {
		return fi.IsDir()
	}
	return false
}

// AppendBwrapDenyMasks masks a set of deny paths for Bubblewrap, emitting nested file
// targets before directory targets and strictly matching file masks to files and
// directory masks (or --tmpfs fallback) to directories to prevent ENOTDIR/EROFS mount failures.
func AppendBwrapDenyMasks(args []string, targets []string, fileMask, dirMask string) []string {
	var fileTargets, dirTargets []string
	seen := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		if IsSecretDirTarget(t) {
			dirTargets = append(dirTargets, t)
		} else {
			fileTargets = append(fileTargets, t)
		}
	}
	for _, t := range fileTargets {
		if fileMask != "" {
			args = append(args, "--ro-bind-try", fileMask, t)
		}
	}
	for _, t := range dirTargets {
		if dirMask != "" {
			args = append(args, "--ro-bind-try", dirMask, t)
		} else {
			args = append(args, "--tmpfs", t)
		}
	}
	return args
}

// ExpandHomeDenyTargets expands ~/... deny paths against userHome using POSIX slashes.
func ExpandHomeDenyTargets(userHome string, denyPaths []string) []string {
	if userHome == "" {
		return nil
	}
	homeSlash := filepath.ToSlash(userHome)
	var out []string
	for _, deny := range denyPaths {
		if strings.HasPrefix(deny, "~/") {
			out = append(out, path.Join(homeSlash, deny[2:]))
		}
	}
	return out
}

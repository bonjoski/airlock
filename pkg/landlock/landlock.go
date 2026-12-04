// Package landlock provides pure-Go Linux Landlock LSM confinement primitives
// for restricting filesystem and network capabilities in unprivileged processes.
package landlock

import (
	"errors"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Linux Landlock syscall numbers (Linux 5.13+)
const (
	SysLandlockCreateRuleset = 444
	SysLandlockAddRule       = 445
	SysLandlockRestrictSelf  = 446
)

// Landlock rule types (<linux/landlock.h>)
const (
	RuleTypePathBeneath = 1
)

// Landlock create_ruleset flags
const (
	CreateRulesetVersion = 1 << 0
)

// Landlock Access FS flags (<linux/landlock.h>)
const (
	AccessFSExecute    = 1 << 0
	AccessFSWriteFile  = 1 << 1
	AccessFSReadFile   = 1 << 2
	AccessFSReadDir    = 1 << 3
	AccessFSRemoveDir  = 1 << 4
	AccessFSRemoveFile = 1 << 5
	AccessFSMakeChar   = 1 << 6
	AccessFSMakeDir    = 1 << 7
	AccessFSMakeReg    = 1 << 8
	AccessFSMakeSock   = 1 << 9
	AccessFSMakeFifo   = 1 << 10
	AccessFSMakeBlock  = 1 << 11
	AccessFSMakeSym    = 1 << 12
	AccessFSRefer      = 1 << 13
	AccessFSTruncate   = 1 << 14
	AccessFSIoctlDev   = 1 << 15

	AccessFSRead  = AccessFSExecute | AccessFSReadFile | AccessFSReadDir
	AccessFSWrite = AccessFSWriteFile | AccessFSRemoveDir | AccessFSRemoveFile |
		AccessFSMakeChar | AccessFSMakeDir | AccessFSMakeReg | AccessFSMakeSock |
		AccessFSMakeFifo | AccessFSMakeBlock | AccessFSMakeSym | AccessFSRefer | AccessFSTruncate | AccessFSIoctlDev
	AccessFSAll = AccessFSRead | AccessFSWrite
)

// MaskSupportedAccessFS returns the handled access flags supported by the given Landlock ABI version.
// On ABI v1-v4 kernels, flags introduced in later versions (e.g. AccessFSIoctlDev in v5) are masked out
// to avoid ruleset creation failure with -EINVAL while enabling full protection on ABI v5+ kernels.
func MaskSupportedAccessFS(handled uint64, abiVersion int) uint64 {
	if abiVersion <= 0 {
		return 0
	}
	switch abiVersion {
	case 1:
		return handled & ((1 << 13) - 1) &^ AccessFSRefer
	case 2:
		return handled & ((1 << 14) - 1)
	case 3, 4:
		return handled & ((1 << 15) - 1)
	default: // ABI >= 5
		return handled
	}
}

var (
	// ErrLandlockNotSupported indicates that the running kernel does not support Landlock.
	ErrLandlockNotSupported = errors.New("landlock: LSM is not supported on this kernel or platform")
)

// RulesetAttr is struct landlock_ruleset_attr (<linux/landlock.h>).
type RulesetAttr struct {
	HandledAccessFS uint64
}

// PathBeneathAttr is struct landlock_path_beneath_attr (<linux/landlock.h>).
type PathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
}

// PathRule associates a filesystem path with permitted Landlock access flags.
type PathRule struct {
	Path   string
	Access uint64
}

// Ruleset defines the Landlock LSM policy for process isolation.
type Ruleset struct {
	HandledAccessFS uint64
	Rules           []PathRule
	DenyPaths       []string
	WorkspaceRoot   string
	ScratchDir      string
}

// Config specifies input directories for synthesizing a Landlock ruleset.
type Config struct {
	WorkspaceRoot      string
	ScratchDir         string
	UserHome           string
	ExtraAllowRead     []string
	ExtraAllowWrite    []string
	ExtraDenyRead      []string
	AllowedUnixSockets []string
}

// DevAgentDefaultDenyPaths lists credentials and secrets forbidden in dev-agent profile.
var DevAgentDefaultDenyPaths = []string{
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.docker",
	"~/.fabrial",
	"~/.locksmith",
	"~/.azure",
	"~/.terraform.d",
	"~/.oci",
	"~/.claude",
	"~/.codex",
	"~/.config/gh",
	"~/.config/gcloud",
	"~/.config/opencode",
	"~/.vault-token",
	"~/.pgpass",
	"~/.my.cnf",
	"~/.s3cfg",
	"~/.boto",
	"~/.zsh_history",
	"~/.bash_history",
	"~/.psql_history",
	"~/.rediscli_history",
	"~/.git-credentials",
	"~/.netrc",
	"~/.npmrc",
	"~/.pypirc",
	"~/.gem/credentials",
	"~/.cargo/credentials",
	"~/.cargo/credentials.toml",
	"~/.cursor",
	"~/.vscode",
	"~/.gemini",
	"~/.antigravity",
	"~/Library/Application Support/Cursor",
	"~/Library/Application Support/Code",
	"~/Library/Application Support/Antigravity",
	"~/.config/Cursor",
	"~/.config/Code",
	"/var/run/docker.sock",
	"/run/docker.sock",
	".env",
	".env.*",
}

var landlockHomeAncestorRe = regexp.MustCompile(`^(/system/volumes/data)?/(users|home)/[^/]+(/(\.config|\.cargo|\.gem|library|library/application support))?$`)

// IsPathDenied checks fail-closed whether candidate targets or is an ancestor of any
// denied credential, IDE store, .env, traversal, or privileged runtime socket path.
func IsPathDenied(candidate, userHome string, denyPaths []string) bool {
	raw := strings.TrimSpace(candidate)
	if raw == "" {
		return true
	}
	raw = strings.ReplaceAll(raw, "\\", "/")
	// Reject any parent traversal segment before cleaning (prevents ".." / "../foo")
	for _, seg := range strings.Split(strings.ToLower(raw), "/") {
		if seg == ".." || seg == ".env" || strings.HasPrefix(seg, ".env.") {
			return true
		}
	}

	cleanHome := ""
	if trimmed := strings.TrimSpace(userHome); trimmed != "" {
		cleanHome = strings.ToLower(strings.TrimSuffix(path.Clean(strings.ReplaceAll(trimmed, "\\", "/")), "/"))
	}
	if cleanHome != "" {
		if raw == "~" {
			raw = cleanHome
		} else if strings.HasPrefix(raw, "~/") {
			raw = cleanHome + "/" + raw[2:]
		}
	}
	norm := strings.ToLower(path.Clean(raw))
	if norm != "/" {
		norm = strings.TrimSuffix(norm, "/")
	}
	// Reject filesystem root, home root, /root, /private, relative ".", systemd /run & /var/run ancestors, or UserHome ancestors
	switch norm {
	case "", "/", "~", ".", "..", "/users", "/home", "/root", "/root/.config", "/root/.cargo", "/root/.gem",
		"/system", "/system/volumes", "/system/volumes/data",
		"/system/volumes/data/users", "/system/volumes/data/home",
		"/private", "/var", "/var/run", "/var/run/docker.sock", "/private/var", "/private/var/run", "/private/var/run/docker.sock",
		"/run", "/run/docker.sock",
		"~/.config", "~/.cargo", "~/.gem", "~/library", "~/library/application support":
		return true
	}
	if cleanHome != "" && (norm == cleanHome || strings.HasPrefix(cleanHome, norm+"/")) {
		return true
	}
	// Even when userHome is empty, block home roots and direct credential/IDE ancestor dirs
	if landlockHomeAncestorRe.MatchString(norm) {
		return true
	}
	for _, deny := range denyPaths {
		dRaw := strings.ReplaceAll(strings.TrimSpace(deny), "\\", "/")
		if dRaw == "" || dRaw == ".env" || dRaw == ".env.*" {
			continue
		}
		var fullDeny, relDeny string
		if strings.HasPrefix(dRaw, "~/") {
			relDeny = strings.ToLower(strings.TrimPrefix(dRaw, "~/"))
			if cleanHome != "" {
				fullDeny = strings.ToLower(path.Clean(cleanHome + "/" + relDeny))
			}
		} else if strings.HasPrefix(dRaw, "/") {
			fullDeny = strings.ToLower(path.Clean(dRaw))
		} else {
			relDeny = strings.ToLower(dRaw)
		}
		if fullDeny != "" {
			if norm == fullDeny || strings.HasPrefix(norm, fullDeny+"/") || strings.HasPrefix(fullDeny, norm+"/") {
				return true
			}
		}
		if relDeny != "" {
			if norm == relDeny || strings.HasSuffix(norm, "/"+relDeny) || strings.Contains(norm, "/"+relDeny+"/") {
				return true
			}
			if strings.HasPrefix(norm, "~/") {
				candRel := strings.TrimPrefix(norm, "~/")
				if candRel == relDeny || strings.HasPrefix(candRel, relDeny+"/") || strings.HasPrefix(relDeny, candRel+"/") {
					return true
				}
			}
		}
	}
	return false
}

// BuildDevAgentRuleset synthesizes a fail-closed Landlock policy for the dev-agent profile.
// In Landlock's model, any path not explicitly granted access is denied by the kernel.
// Host secrets (~/.ssh, ~/.aws, etc.) are omitted from all rule allowances.
func BuildDevAgentRuleset(cfg Config) *Ruleset {
	denyList := append([]string(nil), DevAgentDefaultDenyPaths...)
	if len(cfg.ExtraDenyRead) > 0 {
		denyList = append(denyList, cfg.ExtraDenyRead...)
	}
	rs := &Ruleset{
		HandledAccessFS: AccessFSAll,
		DenyPaths:       denyList,
		WorkspaceRoot:   cfg.WorkspaceRoot,
		ScratchDir:      cfg.ScratchDir,
	}

	// 1. System toolchains and runtime paths (Read-Only)
	systemDirs := []string{
		"/usr",
		"/lib",
		"/lib64",
		"/bin",
		"/sbin",
		"/opt",
		"/etc",
	}
	for _, sys := range systemDirs {
		rs.Rules = append(rs.Rules, PathRule{
			Path:   sys,
			Access: AccessFSRead,
		})
	}

	// 2. User toolchains (Read-Only)
	if cfg.UserHome != "" {
		toolchains := []string{
			filepath.Join(cfg.UserHome, ".cargo", "bin"),
			filepath.Join(cfg.UserHome, ".rustup"),
			filepath.Join(cfg.UserHome, "go", "bin"),
			filepath.Join(cfg.UserHome, ".nvm"),
			filepath.Join(cfg.UserHome, ".fnm"),
			filepath.Join(cfg.UserHome, ".pyenv"),
			filepath.Join(cfg.UserHome, ".local", "bin"),
		}
		for _, tc := range toolchains {
			rs.Rules = append(rs.Rules, PathRule{
				Path:   tc,
				Access: AccessFSRead,
			})
		}
	}

	// 3. Workspace Root (Read-Write)
	if cfg.WorkspaceRoot != "" {
		rs.Rules = append(rs.Rules, PathRule{
			Path:   cfg.WorkspaceRoot,
			Access: AccessFSAll,
		})
	}

	// 4. Ephemeral Scratch Directory & Temp (Read-Write)
	if cfg.ScratchDir != "" {
		rs.Rules = append(rs.Rules, PathRule{
			Path:   cfg.ScratchDir,
			Access: AccessFSAll,
		})
	}
	rs.Rules = append(rs.Rules, PathRule{
		Path:   "/tmp",
		Access: AccessFSAll,
	})

	// 5. Extra allowances (filtered against DenyPaths to prevent privilege escalation,
	// including exact, descendant, ancestor, home/root, traversal, .env.*, and socket bypasses)
	for _, p := range cfg.ExtraAllowRead {
		cleaned := strings.TrimSpace(p)
		if cleaned != "" && !IsPathDenied(cleaned, cfg.UserHome, rs.DenyPaths) {
			rs.Rules = append(rs.Rules, PathRule{
				Path:   cleaned,
				Access: AccessFSRead,
			})
		}
	}
	for _, p := range cfg.ExtraAllowWrite {
		cleaned := strings.TrimSpace(p)
		if cleaned != "" && !IsPathDenied(cleaned, cfg.UserHome, rs.DenyPaths) {
			rs.Rules = append(rs.Rules, PathRule{
				Path:   cleaned,
				Access: AccessFSAll,
			})
		}
	}
	for _, sock := range cfg.AllowedUnixSockets {
		cleaned := strings.TrimSpace(sock)
		if cleaned != "" && !IsPathDenied(cleaned, cfg.UserHome, rs.DenyPaths) {
			rs.Rules = append(rs.Rules, PathRule{
				Path:   cleaned,
				Access: AccessFSAll,
			})
		}
	}

	return rs
}

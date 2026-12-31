// Package env provides zero-trust environment variable sanitization
// for sandboxed process execution.
package env

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// SafeEnvAllowlist defines standard POSIX and Windows environment variables safe to inherit.
// Any environment variable not in this list or explicitly preserved via KeepEnv is dropped.
var SafeEnvAllowlist = map[string]bool{
	"PATH":            true,
	"TERM":            true,
	"TERMINFO":        true,
	"LANG":            true,
	"LC_ALL":          true,
	"LC_CTYPE":        true,
	"LC_MESSAGES":     true,
	"TZ":              true,
	"USER":            true,
	"LOGNAME":         true,
	"SHELL":           true,
	"CI":              true,
	"DEBIAN_FRONTEND": true,
	// Modern Language Runtimes: Go (AIR-08: GOFLAGS, GOPROXY excluded to prevent build/proxy hijacking)
	"GODEBUG":     true,
	"GOROOT":      true,
	"GOPATH":      true,
	"GOCACHE":     true,
	"GOMODCACHE":  true,
	"GONOSUMDB":   true,
	"GOPRIVATE":   true,
	"CGO_ENABLED": true,
	"GOOS":        true,
	"GOARCH":      true,

	// Modern Language Runtimes: Rust
	"CARGO_HOME":       true,
	"RUSTUP_HOME":      true,
	"RUST_LOG":         true,
	"RUST_BACKTRACE":   true,
	"CARGO_TARGET_DIR": true,

	// Modern Language Runtimes: Node / JavaScript (AIR-08: NODE_PATH, NPM_CONFIG_REGISTRY excluded)
	"NODE_ENV": true,

	// Modern Language Runtimes: Python (AIR-08: PYTHONPATH, PIP_INDEX_URL excluded)
	"PYTHONUNBUFFERED":        true,
	"PYTHONDONTWRITEBYTECODE": true,
	"UV_CACHE_DIR":            true,

	// Windows NT System Environment Variables
	"SYSTEMROOT":              true,
	"SYSTEMDRIVE":             true,
	"WINDIR":                  true,
	"PATHEXT":                 true,
	"COMSPEC":                 true,
	"TEMP":                    true,
	"TMP":                     true,
	"USERPROFILE":             true,
	"LOCALAPPDATA":            true,
	"APPDATA":                 true,
	"ALLUSERSPROFILE":         true,
	"PROGRAMDATA":             true,
	"PROGRAMFILES":            true,
	"PROGRAMFILES(X86)":       true,
	"COMMONPROGRAMFILES":      true,
	"COMMONPROGRAMFILES(X86)": true,
	"NUMBER_OF_PROCESSORS":    true,
	"PROCESSOR_ARCHITECTURE":  true,
	"PROCESSOR_IDENTIFIER":    true,
	"PROCESSOR_LEVEL":         true,
	"PROCESSOR_REVISION":      true,
	"OS":                      true,
	"HOMEDRIVE":               true,
	"HOMEPATH":                true,
}

// Config specifies options for environment sanitization.
type Config struct {
	VirtualHome        string   // Path to ephemeral virtual $HOME directory
	ScratchDir         string   // Path to ephemeral scratch space ($TMPDIR)
	StagingCache       string   // Path to isolated cache staging directory
	ProxyURL           string   // Optional proxy URL, e.g. "http://127.0.0.1:18443"
	DNSResolverAddress string   // Optional in-process DNS interceptor address, e.g. "127.0.0.1:5353"
	KeepEnv            []string // Additional variables explicitly allowed by user
	DenyEnv            []string // Variables explicitly denied / scrubbed
}

// Sanitizer provides an interface for environment transformation.
type Sanitizer interface {
	Sanitize(hostEnv []string) []string
}

// DefaultSanitizer implements standard POSIX allowlist sanitization.
type DefaultSanitizer struct {
	config Config
}

// NewSanitizer creates a new environment sanitizer with the given configuration.
func NewSanitizer(cfg Config) *DefaultSanitizer {
	return &DefaultSanitizer{config: cfg}
}

// BuildCleanEnvironment constructs a sanitized, deduplicated environment slice for sandboxed execution.
func BuildCleanEnvironment(cfg Config, hostEnv []string) []string {
	return NewSanitizer(cfg).Sanitize(hostEnv)
}

// IsDenied reports whether key matches any entry in denyList case-insensitively.
func IsDenied(key string, denyList []string) bool {
	trimmedKey := strings.TrimSpace(key)
	if trimmedKey == "" {
		return false
	}
	for _, d := range denyList {
		if td := strings.TrimSpace(d); td != "" && strings.EqualFold(td, trimmedKey) {
			return true
		}
	}
	return false
}

// Sanitize filters host environment variables, purges unsafe relative entries from PATH,
// injects virtual paths, deduplicates keys, and exports the nesting sentinel __AIRLOCK_ACTIVE=1.
func (s *DefaultSanitizer) Sanitize(hostEnv []string) []string {
	denySet, keepSet := buildEnvFilterSets(s.config.DenyEnv, s.config.KeepEnv)
	order := make([]string, 0, len(hostEnv)+24)
	entries := make(map[string]envKVPair, len(hostEnv)+24)

	setEnv := func(key, val string) {
		ck := canonicalEnvKey(key)
		if _, exists := entries[ck]; !exists {
			order = append(order, ck)
		}
		entries[ck] = envKVPair{key: key, val: val}
	}

	filterHostEnv(hostEnv, denySet, keepSet, setEnv)
	s.injectVirtualAndCacheEnv(setEnv)
	s.injectProxyAndTLSEnv(entries, denySet, setEnv)
	setEnv("__AIRLOCK_ACTIVE", "1")

	result := make([]string, 0, len(order))
	for _, ck := range order {
		pair := entries[ck]
		result = append(result, pair.key+"="+pair.val)
	}
	return result
}

type envKVPair struct {
	key string
	val string
}

func canonicalEnvKey(k string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(k)
	}
	return k
}

func buildEnvFilterSets(denyEnv, keepEnv []string) (denySet, keepSet map[string]bool) {
	denySet = make(map[string]bool, len(denyEnv)*2)
	for _, d := range denyEnv {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			denySet[trimmed] = true
			denySet[strings.ToUpper(trimmed)] = true
		}
	}
	keepSet = make(map[string]bool, len(keepEnv))
	for _, k := range keepEnv {
		if trimmed := strings.TrimSpace(k); trimmed != "" && !denySet[trimmed] && !denySet[strings.ToUpper(trimmed)] {
			keepSet[trimmed] = true
		}
	}
	return denySet, keepSet
}

func filterHostEnv(hostEnv []string, denySet, keepSet map[string]bool, setEnv func(key, val string)) {
	for _, entry := range hostEnv {
		idx := strings.Index(entry, "=")
		if idx == -1 {
			continue
		}
		key, val := entry[:idx], entry[idx+1:]
		keyUpper := strings.ToUpper(key)
		if keyUpper == "__AIRLOCK_ACTIVE" || keyUpper == "AIRLOCK_CANARY_MANIFEST" {
			continue
		}
		if denySet[key] || denySet[keyUpper] {
			continue
		}
		if strings.HasPrefix(keyUpper, "GIT_CONFIG_") && !keepSet[key] {
			continue
		}
		if keepSet[key] || (runtime.GOOS == "windows" && keepSet[keyUpper]) {
			if keyUpper == "PATH" {
				val = SanitizePath(val)
			}
			setEnv(key, val)
			continue
		}
		if !SafeEnvAllowlist[key] && !SafeEnvAllowlist[keyUpper] {
			continue
		}
		if keyUpper == "PATH" {
			val = SanitizePath(val)
		}
		if keyUpper == "HOME" || keyUpper == "TMPDIR" || keyUpper == "USERPROFILE" || keyUpper == "TEMP" || keyUpper == "TMP" {
			continue
		}
		setEnv(key, val)
	}
}

func (s *DefaultSanitizer) injectVirtualAndCacheEnv(setEnv func(key, val string)) {
	if s.config.VirtualHome != "" {
		setEnv("HOME", s.config.VirtualHome)
		if runtime.GOOS == "windows" {
			setEnv("USERPROFILE", s.config.VirtualHome)
		}
	}
	if s.config.ScratchDir != "" {
		setEnv("TMPDIR", s.config.ScratchDir)
		if runtime.GOOS == "windows" {
			setEnv("TEMP", s.config.ScratchDir)
			setEnv("TMP", s.config.ScratchDir)
		}
	}
	if s.config.StagingCache == "" {
		return
	}
	cacheVars := [][2]string{
		{"npm_config_cache", filepath.Join(s.config.StagingCache, "npm")},
		{"YARN_CACHE_FOLDER", filepath.Join(s.config.StagingCache, "yarn")},
		{"PIP_CACHE_DIR", filepath.Join(s.config.StagingCache, "pip")},
		{"UV_CACHE_DIR", filepath.Join(s.config.StagingCache, "uv")},
		{"CARGO_TARGET_DIR", filepath.Join(s.config.StagingCache, "cargo-target")},
		{"GOCACHE", filepath.Join(s.config.StagingCache, "go-build")},
		{"GOMODCACHE", filepath.Join(s.config.StagingCache, "go-mod")},
		{"pnpm_config_store_dir", filepath.Join(s.config.StagingCache, "pnpm-store")},
		{"pnpm_config_cache_dir", filepath.Join(s.config.StagingCache, "pnpm-cache")},
		{"PNPM_HOME", filepath.Join(s.config.StagingCache, "pnpm-home")},
		{"GRADLE_USER_HOME", filepath.Join(s.config.StagingCache, "gradle")},
		{"MAVEN_OPTS", "-Dmaven.repo.local=" + filepath.Join(s.config.StagingCache, "m2", "repository")},
		{"NUGET_PACKAGES", filepath.Join(s.config.StagingCache, "nuget", "packages")},
		{"DOTNET_CLI_HOME", filepath.Join(s.config.StagingCache, "dotnet")},
		{"GEM_HOME", filepath.Join(s.config.StagingCache, "gem")},
		{"BUNDLE_PATH", filepath.Join(s.config.StagingCache, "bundle")},
		{"SWIFTPM_CACHE_DIR", filepath.Join(s.config.StagingCache, "swiftpm")},
		{"CP_CACHE_DIR", filepath.Join(s.config.StagingCache, "cocoapods")},
		{"HELM_CACHE_HOME", filepath.Join(s.config.StagingCache, "helm")},
	}
	for _, kv := range cacheVars {
		setEnv(kv[0], kv[1])
	}
}

func (s *DefaultSanitizer) injectProxyAndTLSEnv(entries map[string]envKVPair, denySet map[string]bool, setEnv func(key, val string)) {
	if s.config.ProxyURL != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "npm_config_proxy", "PIP_PROXY"} {
			setEnv(k, s.config.ProxyURL)
		}
	}
	if s.config.DNSResolverAddress != "" {
		setEnv("AIRLOCK_DNS", s.config.DNSResolverAddress)
	}
	if _, hasSSLCert := entries[canonicalEnvKey("SSL_CERT_FILE")]; !hasSSLCert && !denySet["SSL_CERT_FILE"] {
		if _, err := os.Stat("/etc/ssl/cert.pem"); err == nil {
			setEnv("SSL_CERT_FILE", "/etc/ssl/cert.pem")
		}
	}
	if _, hasGODEBUG := entries[canonicalEnvKey("GODEBUG")]; !hasGODEBUG && !denySet["GODEBUG"] {
		setEnv("GODEBUG", "x509usefallbackroots=1")
	}
}

// SanitizePath strips relative directories (e.g. ".", "./bin", "node_modules/.bin")
// from the PATH variable to prevent trojan binary execution.
func SanitizePath(pathVar string) string {
	entries := filepath.SplitList(pathVar)
	cleanEntries := make([]string, 0, len(entries))

	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		// Must be absolute path
		if !filepath.IsAbs(entry) {
			continue
		}

		clean := filepath.Clean(entry)
		if clean == "/" || clean == "\\" || clean == "." {
			continue
		}
		// On Windows, single drive root like "C:\"
		if len(clean) <= 3 && strings.HasSuffix(clean, ":\\") {
			continue
		}

		// Strip .airlock/bin to prevent child processes from calling back into shims
		if strings.HasSuffix(clean, filepath.Join(".airlock", "bin")) {
			continue
		}

		cleanEntries = append(cleanEntries, clean)
	}

	return strings.Join(cleanEntries, string(os.PathListSeparator))
}

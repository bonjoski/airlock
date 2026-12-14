package config

import (
	"fmt"
	"sort"
	"strings"
)

// polyglotEgressPresets maps curated polyglot toolchain preset names to verified
// registry and artifact CDN hostnames for `--egress-preset`.
var polyglotEgressPresets = map[string][]string{
	"node": {
		"registry.npmjs.org",
		"registry.yarnpkg.com",
		"registry.npmmirror.com",
		"nodejs.org",
	},
	"python": {
		"pypi.org",
		"files.pythonhosted.org",
		"bootstrap.pypa.io",
	},
	"rust": {
		"crates.io",
		"static.crates.io",
		"index.crates.io",
	},
	"go": {
		"proxy.golang.org",
		"sum.golang.org",
		"storage.googleapis.com",
	},
	"swift": {
		"cdn.cocoapods.org",
		"github.com",
		"objects.githubusercontent.com",
	},
}

// EgressPresetNames returns the sorted list of built-in `--egress-preset` identifiers.
func EgressPresetNames() []string {
	out := make([]string, 0, len(polyglotEgressPresets))
	for k := range polyglotEgressPresets {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ResolveEgressPresets parses a comma-separated list of preset names (e.g. "node,go")
// and returns the deduplicated slice of registry/CDN hostnames, failing closed on any unknown preset.
func ResolveEgressPresets(spec string) ([]string, error) {
	seen := make(map[string]struct{})
	var hosts []string
	for _, raw := range strings.Split(spec, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		presetHosts, ok := polyglotEgressPresets[name]
		if !ok {
			return nil, fmt.Errorf("unknown egress preset %q (valid presets: %s)", raw, strings.Join(EgressPresetNames(), ", "))
		}
		for _, h := range presetHosts {
			if _, exists := seen[h]; !exists {
				seen[h] = struct{}{}
				hosts = append(hosts, h)
			}
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("empty --egress-preset value (valid presets: %s)", strings.Join(EgressPresetNames(), ", "))
	}
	return hosts, nil
}

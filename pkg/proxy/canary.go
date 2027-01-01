package proxy

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"

	"github.com/bonjoski/airlock/pkg/scratch"
	"github.com/bonjoski/kit/redact"
)

// CanaryMatcher performs O(n) lock-free matching against session canary tokens
// (and hex/Base64/URL-encoded variants).
type CanaryMatcher interface {
	Match(payload []byte) (matched bool, canaryID string, kind string)
}

// CanaryMatchDetail provides zero-plaintext structured metadata for audit & Argus alerts.
type CanaryMatchDetail struct {
	CanaryID    string
	Kind        string
	SessionID   string
	ValueSHA512 string
	Encoding    string
}

type canaryPattern struct {
	needle      redact.Secret[[]byte]
	canaryID    string
	kind        string
	sessionID   string
	valueSHA512 string
	encoding    string
}

// SessionCanaryMatcher is an immutable, lock-free matcher constructed from a session's canaries.
type SessionCanaryMatcher struct {
	patterns []canaryPattern
}

// NewSessionCanaryMatcher precomputes raw, lowercase, hex, Base64-unpadded (std & URL),
// and URL-encoded variants of each canary token at startup (<2 KB RAM per session).
func NewSessionCanaryMatcher(canaries []scratch.CanaryDescriptor) *SessionCanaryMatcher {
	if len(canaries) == 0 {
		return nil
	}

	patterns := make([]canaryPattern, 0, len(canaries)*6)
	seen := make(map[string]bool, len(canaries)*6)

	addPattern := func(desc scratch.CanaryDescriptor, encoding, needle string) {
		if needle == "" || seen[needle] {
			return
		}
		seen[needle] = true
		patterns = append(patterns, canaryPattern{
			needle:      redact.NewSecret([]byte(needle)),
			canaryID:    desc.CanaryID,
			kind:        string(desc.Kind),
			sessionID:   desc.SessionID,
			valueSHA512: desc.ValueSHA512,
			encoding:    encoding,
		})
	}

	for _, c := range canaries {
		tok := strings.TrimSpace(c.Token)
		if tok == "" {
			continue
		}
		if c.ValueSHA512 == "" {
			sum := sha512.Sum512([]byte(tok))
			c.ValueSHA512 = hex.EncodeToString(sum[:])
		}
		addPattern(c, "raw", tok)
		lower := strings.ToLower(tok)
		if lower != tok {
			addPattern(c, "raw_lower", lower)
		}
		hexEnc := hex.EncodeToString([]byte(tok))
		addPattern(c, "hex", hexEnc)
		b64Std := base64.RawStdEncoding.EncodeToString([]byte(tok))
		addPattern(c, "base64", b64Std)
		if b64Lower := strings.ToLower(b64Std); b64Lower != b64Std {
			addPattern(c, "base64_lower", b64Lower)
		}
		b64URL := base64.RawURLEncoding.EncodeToString([]byte(tok))
		addPattern(c, "base64url", b64URL)
		if urlEsc := url.QueryEscape(tok); urlEsc != tok {
			addPattern(c, "url", urlEsc)
		}
	}

	if len(patterns) == 0 {
		return nil
	}
	return &SessionCanaryMatcher{patterns: patterns}
}

// LoadCanaryMatcherFromFile safely loads a .canaries.json manifest via os.OpenRoot.
func LoadCanaryMatcherFromFile(manifestPath string) (*SessionCanaryMatcher, error) {
	manifest, err := scratch.LoadCanaryManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	return NewSessionCanaryMatcher(manifest.Canaries), nil
}

// Match implements CanaryMatcher.
func (m *SessionCanaryMatcher) Match(payload []byte) (bool, string, string) {
	detail, ok := m.MatchDetail(payload)
	if !ok {
		return false, "", ""
	}
	return true, detail.CanaryID, detail.Kind
}

// MatchDetail scans payload lock-free and returns structured non-secret match metadata.
func (m *SessionCanaryMatcher) MatchDetail(payload []byte) (CanaryMatchDetail, bool) {
	if m == nil || len(payload) == 0 || len(m.patterns) == 0 {
		return CanaryMatchDetail{}, false
	}

	for _, pat := range m.patterns {
		if bytes.Contains(payload, pat.needle.Reveal()) {
			return CanaryMatchDetail{
				CanaryID:    pat.canaryID,
				Kind:        pat.kind,
				SessionID:   pat.sessionID,
				ValueSHA512: pat.valueSHA512,
				Encoding:    pat.encoding,
			}, true
		}
	}

	// Case-insensitive fallback for DNS QNAME / uppercase-hex / mixed-case exfiltration.
	lowerPayload := bytes.ToLower(payload)
	for _, pat := range m.patterns {
		if pat.encoding == "raw_lower" || pat.encoding == "hex" || pat.encoding == "base64_lower" {
			if bytes.Contains(lowerPayload, pat.needle.Reveal()) {
				return CanaryMatchDetail{
					CanaryID:    pat.canaryID,
					Kind:        pat.kind,
					SessionID:   pat.sessionID,
					ValueSHA512: pat.valueSHA512,
					Encoding:    pat.encoding,
				}, true
			}
		}
	}

	return CanaryMatchDetail{}, false
}

package scratch

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CanaryKind identifies a profile-safe decoy credential class planted inside virtual HOME.
type CanaryKind string

const (
	// CanaryAWS plants a decoy .aws/credentials file (AKIATRIP + 10 uppercase hex).
	CanaryAWS CanaryKind = "aws_credentials"
	// CanarySSH plants a decoy .ssh/id_ed25519_canary private key with synthetic marker.
	CanarySSH CanaryKind = "ssh_key"
	// CanaryGitHub plants a decoy .config/gh/hosts.yml token (ghp_TRIP...).
	CanaryGitHub CanaryKind = "gh_token"

	// MaxCanaryManifestBytes caps manifest reads to prevent memory exhaustion.
	MaxCanaryManifestBytes int64 = 1 << 20
)

// CanaryDescriptor is written to host-only rootDir/.canaries.json (0600, never exposed to child env).
type CanaryDescriptor struct {
	SessionID   string     `json:"session_id"`
	CanaryID    string     `json:"canary_id"`
	Kind        CanaryKind `json:"kind"`
	Prefix      string     `json:"prefix"`                 // e.g. "AKIATRIP"
	ValueSHA512 string     `json:"value_sha512"`           // SHA-512 of secret value for zero-plaintext logging
	ValueSHA256 string     `json:"value_sha256,omitempty"` // Dual SHA-256 interop digest for legacy canary consumers
	Token       string     `json:"token"`                  // exact canary token for in-memory matching
	PlantedRel  string     `json:"planted_rel"`            // relative path inside HomeDir
	CreatedAt   int64      `json:"created_at"`
}

// CanaryManifest is the host-only JSON manifest persisted at rootDir/.canaries.json.
type CanaryManifest struct {
	Version   string             `json:"version"`
	SessionID string             `json:"session_id"`
	PID       int                `json:"pid"`
	Canaries  []CanaryDescriptor `json:"canaries"`
}

// ProfileSafeCanaries returns decoy kinds that do not conflict with ActiveProfile.
// It explicitly excludes active package-manager dotfiles (.npmrc, .pypirc, .netrc, .env)
// and suppresses decoys whose credential subsystem is actively used by the selected profile.
func ProfileSafeCanaries(profile string) []CanaryKind {
	p := strings.ToLower(strings.TrimSpace(profile))
	candidates := []CanaryKind{CanaryAWS, CanarySSH, CanaryGitHub}

	out := make([]CanaryKind, 0, len(candidates))
	for _, kind := range candidates {
		switch kind {
		case CanaryAWS:
			if p == "aws" || p == "aws-cli" || p == "aws_cli" {
				continue
			}
		case CanarySSH:
			if p == "ssh" || p == "git" || p == "git-ssh" || p == "git_ssh" {
				continue
			}
		case CanaryGitHub:
			if p == "gh" || p == "github" || p == "github-cli" || p == "github_cli" {
				continue
			}
		}
		out = append(out, kind)
	}
	return out
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func sha512Hex(val string) string {
	sum := sha512.Sum512([]byte(val))
	return hex.EncodeToString(sum[:])
}

func sha256Hex(val string) string {
	// cbom:ignore-non-crypto reason="backward-compatible canary alert interop alongside value_sha512"
	sum := sha256.Sum256([]byte(val))
	return hex.EncodeToString(sum[:])
}

func seedCanaries(rootDir, homeDir, sessionID, activeProfile string, extra []CanaryKind) (string, []CanaryDescriptor, error) {
	kinds := ProfileSafeCanaries(activeProfile)
	seen := make(map[CanaryKind]bool, len(kinds)+len(extra))
	ordered := make([]CanaryKind, 0, len(kinds)+len(extra))
	for _, k := range kinds {
		if !seen[k] {
			seen[k] = true
			ordered = append(ordered, k)
		}
	}
	for _, k := range extra {
		if (k == CanaryAWS || k == CanarySSH || k == CanaryGitHub) && !seen[k] {
			seen[k] = true
			ordered = append(ordered, k)
		}
	}
	if len(ordered) == 0 {
		return "", nil, nil
	}

	homeRoot, err := os.OpenRoot(homeDir)
	if err != nil {
		return "", nil, fmt.Errorf("scratch: failed to open home root for canary seeding: %w", err)
	}
	defer func() { _ = homeRoot.Close() }()

	nowUnix := time.Now().UTC().Unix()
	descriptors := make([]CanaryDescriptor, 0, len(ordered))

	for _, kind := range ordered {
		idHex, err := randomHex(8)
		if err != nil {
			return "", nil, fmt.Errorf("scratch: failed generating canary id: %w", err)
		}
		canaryID := "cnry-" + idHex

		switch kind {
		case CanaryAWS:
			akRand, err := randomHex(5)
			if err != nil {
				return "", nil, fmt.Errorf("scratch: failed generating aws canary entropy: %w", err)
			}
			skRand, err := randomHex(20)
			if err != nil {
				return "", nil, fmt.Errorf("scratch: failed generating aws secret entropy: %w", err)
			}
			accessKey := "AKIATRIP" + strings.ToUpper(akRand)
			secretKey := "airlocktrip" + skRand

			if err := ensureSubdir(homeRoot, ".aws"); err != nil {
				return "", nil, err
			}
			relPath := filepath.Join(".aws", "credentials")
			content := fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\n", accessKey, secretKey)
			if err := writePrivateFileInRoot(homeRoot, relPath, []byte(content)); err != nil {
				return "", nil, err
			}
			descriptors = append(descriptors, CanaryDescriptor{
				SessionID:   sessionID,
				CanaryID:    canaryID,
				Kind:        CanaryAWS,
				Prefix:      "AKIATRIP",
				ValueSHA512: sha512Hex(accessKey),
				ValueSHA256: sha256Hex(accessKey),
				Token:       accessKey,
				PlantedRel:  filepath.ToSlash(relPath),
				CreatedAt:   nowUnix,
			})
			descriptors = append(descriptors, CanaryDescriptor{
				SessionID:   sessionID,
				CanaryID:    canaryID + "-sk",
				Kind:        CanaryAWS,
				Prefix:      "airlocktrip",
				ValueSHA512: sha512Hex(secretKey),
				ValueSHA256: sha256Hex(secretKey),
				Token:       secretKey,
				PlantedRel:  filepath.ToSlash(relPath),
				CreatedAt:   nowUnix,
			})

		case CanarySSH:
			keyRand, err := randomHex(12)
			if err != nil {
				return "", nil, fmt.Errorf("scratch: failed generating ssh canary entropy: %w", err)
			}
			sshMarker := "AIRLOCKTRIPSSH" + strings.ToUpper(keyRand)

			if err := ensureSubdir(homeRoot, ".ssh"); err != nil {
				return "", nil, err
			}
			relPath := filepath.Join(".ssh", "id_ed25519_canary")
			content := fmt.Sprintf("-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n", sshMarker)
			if err := writePrivateFileInRoot(homeRoot, relPath, []byte(content)); err != nil {
				return "", nil, err
			}
			descriptors = append(descriptors, CanaryDescriptor{
				SessionID:   sessionID,
				CanaryID:    canaryID,
				Kind:        CanarySSH,
				Prefix:      "AIRLOCKTRIPSSH",
				ValueSHA512: sha512Hex(sshMarker),
				ValueSHA256: sha256Hex(sshMarker),
				Token:       sshMarker,
				PlantedRel:  filepath.ToSlash(relPath),
				CreatedAt:   nowUnix,
			})

		case CanaryGitHub:
			ghRand, err := randomHex(14)
			if err != nil {
				return "", nil, fmt.Errorf("scratch: failed generating github canary entropy: %w", err)
			}
			ghToken := "ghp_TRIP" + ghRand

			if err := ensureSubdir(homeRoot, ".config"); err != nil {
				return "", nil, err
			}
			if err := ensureSubdir(homeRoot, filepath.Join(".config", "gh")); err != nil {
				return "", nil, err
			}
			relPath := filepath.Join(".config", "gh", "hosts.yml")
			content := fmt.Sprintf("github.com:\n    oauth_token: %s\n    user: airlock-canary\n    git_protocol: https\n", ghToken)
			if err := writePrivateFileInRoot(homeRoot, relPath, []byte(content)); err != nil {
				return "", nil, err
			}
			descriptors = append(descriptors, CanaryDescriptor{
				SessionID:   sessionID,
				CanaryID:    canaryID,
				Kind:        CanaryGitHub,
				Prefix:      "ghp_TRIP",
				ValueSHA512: sha512Hex(ghToken),
				ValueSHA256: sha256Hex(ghToken),
				Token:       ghToken,
				PlantedRel:  filepath.ToSlash(relPath),
				CreatedAt:   nowUnix,
			})
		}
	}

	manifest := CanaryManifest{
		Version:   "v1",
		SessionID: sessionID,
		PID:       os.Getpid(),
		Canaries:  descriptors,
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", nil, fmt.Errorf("scratch: failed marshaling canary manifest: %w", err)
	}
	encoded = append(encoded, '\n')

	rootHandle, err := os.OpenRoot(rootDir)
	if err != nil {
		return "", nil, fmt.Errorf("scratch: failed opening scratch root for manifest: %w", err)
	}
	defer func() { _ = rootHandle.Close() }()

	if err := writePrivateFileInRoot(rootHandle, CanaryManifestFileName, encoded); err != nil {
		return "", nil, fmt.Errorf("scratch: failed writing canary manifest: %w", err)
	}

	return filepath.Join(rootDir, CanaryManifestFileName), descriptors, nil
}

func ensureSubdir(root *os.Root, relDir string) error {
	if err := root.Mkdir(relDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("scratch: failed creating canary subdir %s: %w", relDir, err)
	}
	return nil
}

func writePrivateFileInRoot(root *os.Root, relPath string, data []byte) error {
	f, err := root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// LoadCanaryManifest safely loads a host-only .canaries.json manifest via os.OpenRoot,
// refusing symlinks and oversized files fail-closed.
func LoadCanaryManifest(manifestPath string) (*CanaryManifest, error) {
	cleaned := strings.TrimSpace(manifestPath)
	if cleaned == "" {
		return nil, errors.New("scratch: empty canary manifest path")
	}

	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	if base == "" || base == "." || base == ".." {
		return nil, fmt.Errorf("scratch: invalid canary manifest filename %q", manifestPath)
	}

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("scratch: failed lstat manifest dir: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("%w: manifest directory %s", ErrSymlinkRefused, dir)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("scratch: failed opening manifest dir root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: manifest %s", ErrSymlinkRefused, cleaned)
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, MaxCanaryManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > MaxCanaryManifestBytes {
		return nil, fmt.Errorf("scratch: canary manifest exceeds %d bytes", MaxCanaryManifestBytes)
	}

	var manifest CanaryManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("scratch: invalid canary manifest JSON: %w", err)
	}
	return &manifest, nil
}

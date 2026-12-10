package protocol

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// HashFile returns the CNSA 2.0 SHA-512 hash of an executable binary at path.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("peer: failed to open binary %q: %w", path, err)
	}
	defer f.Close()

	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("peer: failed to read binary %q: %w", path, err)
	}
	return "sha512:" + hex.EncodeToString(h.Sum(nil)), nil
}

// HashFileSHA256 returns the legacy SHA-256 hash of an executable binary at path
// for wire compatibility with pre-CNSA-2.0 Locksmith ETX peer attestation daemons.
func HashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("peer: failed to open binary %q: %w", path, err)
	}
	defer f.Close()

	// cbom:ignore-non-crypto reason="wire interop with pre-UNIT-04 locksmith ETX peer attestation alongside sha512"
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("peer: failed to read binary %q: %w", path, err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// ClientIdentity provides verified identity markers for the current Airlock process.
type ClientIdentity struct {
	PID           int
	StartTime     int64
	ExePath       string
	ExeHash       string
	ExeHashSHA512 string
}

// GetCurrentClientIdentity captures the calling process's identity tuple.
func GetCurrentClientIdentity() (*ClientIdentity, error) {
	pid := os.Getpid()
	startTime, err := GetProcessStartTime(pid)
	if err != nil {
		return nil, err
	}

	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("peer: failed to get current executable: %w", err)
	}

	var exeHash, exeHash512 string
	if exePath != "" {
		if h256, err := HashFileSHA256(exePath); err == nil {
			exeHash = h256
		}
		if h512, err := HashFile(exePath); err == nil {
			exeHash512 = h512
		}
	}

	return &ClientIdentity{
		PID:           pid,
		StartTime:     startTime,
		ExePath:       exePath,
		ExeHash:       exeHash,
		ExeHashSHA512: exeHash512,
	}, nil
}

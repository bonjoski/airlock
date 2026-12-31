// Package epvp implements the Project Policy Manifest Specification (PPMS v1),
// Ecosystem Policy Validation Protocol (EPVP v1), and BONJOSKI_POLICY_AIRLOCK
// startup enforcement for Airlock.
//
// Validation is strictly computational (zero network calls, zero filesystem writes,
// zero hardware prompts) and fail-closed on malformed payloads, unknown fields,
// duplicate keys, type confusion, or injection vectors, with redacted errors.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Airlock tool identifier.
	ToolName = "airlock"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_AIRLOCK"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_AIRLOCK at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin payloads at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxItemLength caps per-element string length.
	MaxItemLength = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_AIRLOCK fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_AIRLOCK policy")

// PolicyError wraps a redacted fail-closed validation or enforcement failure.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

var (
	reSyscallName = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	reEnvVarName  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Request is the EPVP v1 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP v1 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Airlock.
type Policy struct {
	ProfileMode         string   `json:"profile_mode"`
	BlockedSyscalls     []string `json:"blocked_syscalls"`
	RestrictedPaths     []string `json:"restricted_paths"`
	AllowedWorktreeDirs []string `json:"allowed_worktree_dirs"`
	BlockLoopbackNet    bool     `json:"block_loopback_net"`
	DenyNetworkEgress   bool     `json:"deny_network_egress"`
	StrictHome          bool     `json:"strict_home"`
	MaxStartupMs        int      `json:"max_startup_ms"`
	StripEnvVars        []string `json:"strip_env_vars"`
}

// DefaultPolicy returns Airlock's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		ProfileMode:         "strict",
		BlockedSyscalls:     []string{"ptrace", "process_vm_writev", "reboot", "sys_chroot", "setuid", "setgid", "kexec_load", "mount"},
		RestrictedPaths:     []string{"~/.ssh", "~/.aws", "~/.gnupg", "~/.kube/config", "~/.docker/config.json", "/etc/shadow", "~/Library/Keychains"},
		AllowedWorktreeDirs: []string{"."},
		BlockLoopbackNet:    true,
		DenyNetworkEgress:   false,
		StrictHome:          false,
		MaxStartupMs:        15,
		StripEnvVars:        []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH"},
	}
}

// RunCheckRequest captures runtime execution parameters validated against Policy.
type RunCheckRequest struct {
	ProfileName       string
	ConfigMode        string
	AllowDirectNet    bool
	HasAllowEgress    bool
	HasEgressPreset   bool
	HasKeylessProxy   bool
	HasLoopbackAllows bool
	NoVet             bool
	KeepEnv           []string
	LeasedSecrets     []string
	WorkspaceRoot     string
	ExplicitWorkspace bool
}

// CheckRun verifies that requested sandbox options comply with Policy fail-closed.
func (p Policy) CheckRun(req RunCheckRequest) error {
	normProf := strings.ToLower(strings.TrimSpace(req.ProfileName))
	normMode := strings.ToLower(strings.TrimSpace(req.ConfigMode))
	if p.ProfileMode == "strict" || p.ProfileMode == "read-only" {
		if normProf == "permissive" || normMode == "permissive" || normMode == "audit" {
			trigger := normMode
			if normProf == "permissive" {
				trigger = normProf
			}
			return &PolicyError{
				Field:   "profile_mode",
				Code:    "POLICY_BLOCK",
				Message: fmt.Sprintf("profile_mode=%s forbids %s execution mode", p.ProfileMode, trigger),
			}
		}
		if req.NoVet {
			return &PolicyError{
				Field:   "profile_mode",
				Code:    "POLICY_BLOCK",
				Message: fmt.Sprintf("profile_mode=%s forbids --no-vet", p.ProfileMode),
			}
		}
	}
	if p.DenyNetworkEgress && (req.AllowDirectNet || req.HasAllowEgress || req.HasEgressPreset || req.HasKeylessProxy) {
		return &PolicyError{
			Field:   "deny_network_egress",
			Code:    "POLICY_BLOCK",
			Message: "deny_network_egress=true forbids --net, --allow-egress, --allow-domain, --egress-preset, and --keyless-proxy",
		}
	}
	if p.BlockLoopbackNet && req.HasLoopbackAllows {
		return &PolicyError{
			Field:   "block_loopback_net",
			Code:    "POLICY_BLOCK",
			Message: "block_loopback_net=true forbids loopback proxies, ports, or unix sockets",
		}
	}
	if err := p.checkStripEnvVars(req.KeepEnv, req.LeasedSecrets); err != nil {
		return err
	}
	return p.checkAllowedWorktreeDirs(req.WorkspaceRoot, req.ExplicitWorkspace)
}

func (p Policy) checkStripEnvVars(keepEnv, leasedSecrets []string) error {
	if len(p.StripEnvVars) == 0 || (len(keepEnv) == 0 && len(leasedSecrets) == 0) {
		return nil
	}
	stripped := make(map[string]struct{}, len(p.StripEnvVars))
	for _, k := range p.StripEnvVars {
		stripped[strings.ToUpper(strings.TrimSpace(k))] = struct{}{}
	}
	for _, k := range keepEnv {
		if _, blocked := stripped[strings.ToUpper(strings.TrimSpace(k))]; blocked {
			return &PolicyError{Field: "strip_env_vars", Code: "POLICY_BLOCK", Message: "cannot preserve an environment variable listed in policy strip_env_vars"}
		}
	}
	for _, k := range leasedSecrets {
		if _, blocked := stripped[strings.ToUpper(strings.TrimSpace(k))]; blocked {
			return &PolicyError{Field: "strip_env_vars", Code: "POLICY_BLOCK", Message: "cannot lease an environment variable listed in policy strip_env_vars"}
		}
	}
	return nil
}

func (p Policy) checkAllowedWorktreeDirs(workspaceRoot string, explicitWorkspace bool) error {
	if p.AllowedWorktreeDirs == nil {
		return nil
	}
	if len(p.AllowedWorktreeDirs) == 0 {
		return &PolicyError{Field: "allowed_worktree_dirs", Code: "POLICY_BLOCK", Message: "allowed_worktree_dirs is empty; no workspaces are permitted"}
	}
	rawWS := strings.TrimSpace(workspaceRoot)
	if rawWS == "" {
		return &PolicyError{Field: "allowed_worktree_dirs", Code: "POLICY_BLOCK", Message: "workspace directory could not be resolved against policy allowed_worktree_dirs"}
	}
	wsAbs, err := filepath.Abs(rawWS)
	if err != nil {
		return &PolicyError{Field: "allowed_worktree_dirs", Code: "POLICY_BLOCK", Message: "workspace directory could not be resolved against policy allowed_worktree_dirs"}
	}
	wsAbs = resolveBestEffortPath(wsAbs)
	cwdAbs := ""
	if cwd, cErr := os.Getwd(); cErr == nil && cwd != "" {
		if absCWD, aErr := filepath.Abs(cwd); aErr == nil {
			cwdAbs = resolveBestEffortPath(absCWD)
		}
	}
	for _, dir := range p.AllowedWorktreeDirs {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			continue
		}
		if trimmed == "." {
			if cwdAbs != "" && (isSameOrSubdir(cwdAbs, wsAbs) || (!explicitWorkspace && wsAbs != "/" && isSameOrSubdir(wsAbs, cwdAbs))) {
				return nil
			}
			continue
		}
		if absDir, aErr := filepath.Abs(expandUserHome(trimmed)); aErr == nil {
			if isSameOrSubdir(resolveBestEffortPath(absDir), wsAbs) {
				return nil
			}
		}
	}
	return &PolicyError{Field: "allowed_worktree_dirs", Code: "POLICY_BLOCK", Message: "workspace directory is outside policy allowed_worktree_dirs"}
}

func resolveBestEffortPath(target string) string {
	cleaned := filepath.Clean(target)
	if r, err := filepath.EvalSymlinks(cleaned); err == nil && r != "" {
		return filepath.Clean(r)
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
			return filepath.Clean(filepath.Join(append([]string{r}, tail...)...))
		}
	}
}

func isSameOrSubdir(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func expandUserHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Airlock's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_AIRLOCK if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	errs, _ := validateAirlockSemantics([]byte(raw))
	if len(errs) > 0 {
		return Policy{}, true, &PolicyError{Field: errs[0].Field, Code: errs[0].Code, Message: errs[0].Message}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Airlock policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// ValidateReader reads an EPVP v1 JSON request from r and validates the Airlock policy block.
// It always returns a structured Response; callers should exit non-zero whenever !resp.Valid.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds maximum size of %d bytes", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	redactUnknownFieldErrors(resp.Errors)
	if len(resp.Errors) > 0 {
		return resp
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode validated EPVP request"})
		resp.Valid = false
		return resp
	}
	extraErrs, extraWarnings := validateAirlockSemantics(req.Policy)
	resp.Errors = append(resp.Errors, extraErrs...)
	resp.Warnings = append(resp.Warnings, extraWarnings...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

// ValidatePolicyBlock strictly validates a raw Airlock policy JSON object against PPMS v1.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	if len(rawPolicy) > MaxEnvPolicyBytes {
		return []ValidationError{{
			Field:   "policy",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes),
		}}, nil
	}
	errs, warnings := validator().ValidatePolicyBlock(rawPolicy)
	redactUnknownFieldErrors(errs)
	if len(errs) > 0 {
		return errs, warnings
	}
	extraErrs, extraWarnings := validateAirlockSemantics(rawPolicy)
	errs = append(errs, extraErrs...)
	warnings = append(warnings, extraWarnings...)
	return errs, warnings
}

func redactUnknownFieldErrors(errs []ValidationError) {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
	}
}

func validateAirlockSemantics(rawPolicy []byte) ([]ValidationError, []string) {
	var pol Policy
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode validated policy object"}}, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(rawPolicy, &obj); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode validated policy object"}}, nil
	}

	var errs []ValidationError
	var warnings []string

	if pol.ProfileMode == "permissive" {
		warnings = append(warnings, "profile_mode=permissive weakens sandbox write isolation; prefer strict")
	}
	if v, ok := obj["block_loopback_net"].(bool); ok && !v {
		warnings = append(warnings, "block_loopback_net=false permits localhost sidecar access")
	}
	for i, s := range pol.BlockedSyscalls {
		if !reSyscallName.MatchString(s) {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("blocked_syscalls[%d]", i), Code: "INVALID_VALUE", Message: "invalid syscall name (must match ^[a-z0-9_]{1,64}$)"})
		}
	}
	for i, s := range pol.RestrictedPaths {
		if strings.TrimSpace(s) == "" {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("restricted_paths[%d]", i), Code: "INVALID_VALUE", Message: "restricted path must not be empty"})
		} else if hasInvisibleControlChar(s) {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("restricted_paths[%d]", i), Code: "INVALID_VALUE", Message: "restricted path must not contain zero-width or BOM characters"})
		} else if containsParentTraversal(s) {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("restricted_paths[%d]", i), Code: "INVALID_VALUE", Message: "restricted path must not contain parent traversal ('..')"})
		}
	}
	for i, s := range pol.AllowedWorktreeDirs {
		if strings.TrimSpace(s) == "" {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("allowed_worktree_dirs[%d]", i), Code: "INVALID_VALUE", Message: "allowed worktree dir must not be empty"})
		} else if hasInvisibleControlChar(s) {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("allowed_worktree_dirs[%d]", i), Code: "INVALID_VALUE", Message: "allowed worktree dir must not contain zero-width or BOM characters"})
		} else if containsParentTraversal(s) {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("allowed_worktree_dirs[%d]", i), Code: "INVALID_VALUE", Message: "allowed worktree dir must not contain parent traversal ('..')"})
		}
	}
	for i, s := range pol.StripEnvVars {
		if !reEnvVarName.MatchString(s) {
			errs = append(errs, ValidationError{Field: fmt.Sprintf("strip_env_vars[%d]", i), Code: "INVALID_VALUE", Message: "invalid environment variable name"})
		}
	}
	return errs, warnings
}

func hasInvisibleControlChar(s string) bool {
	for _, r := range s {
		if r == 0x200b || r == 0xfeff {
			return true
		}
	}
	return false
}

func containsParentTraversal(p string) bool {
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

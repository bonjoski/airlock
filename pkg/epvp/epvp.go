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
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// ToolName is the canonical Airlock tool identifier.
	ToolName = "airlock"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_AIRLOCK"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_AIRLOCK at 64 KiB.
	MaxEnvPolicyBytes = 64 << 10
	// MaxRequestBytes caps incoming EPVP stdin payloads at 64 KiB.
	MaxRequestBytes = MaxEnvPolicyBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = 256
	// MaxItemLength caps per-element string length.
	MaxItemLength = 512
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
	validProfiles = map[string]struct{}{
		"strict":     {},
		"read-only":  {},
		"permissive": {},
	}
	allowedPolicyFields = map[string]struct{}{
		"profile_mode":          {},
		"blocked_syscalls":      {},
		"restricted_paths":      {},
		"allowed_worktree_dirs": {},
		"block_loopback_net":    {},
		"deny_network_egress":   {},
		"strict_home":           {},
		"max_startup_ms":        {},
		"strip_env_vars":        {},
	}
)

// Request is the EPVP v1 validation request envelope.
type Request struct {
	ProtocolVersion string          `json:"protocol_version"`
	Tool            string          `json:"tool"`
	Policy          json.RawMessage `json:"policy"`
}

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the EPVP v1 validation response envelope.
type Response struct {
	ProtocolVersion string            `json:"protocol_version"`
	Tool            string            `json:"tool"`
	Valid           bool              `json:"valid"`
	Errors          []ValidationError `json:"errors,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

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
	if p.DenyNetworkEgress {
		if req.AllowDirectNet || req.HasAllowEgress || req.HasEgressPreset || req.HasKeylessProxy {
			return &PolicyError{
				Field:   "deny_network_egress",
				Code:    "POLICY_BLOCK",
				Message: "deny_network_egress=true forbids --net, --allow-egress, --allow-domain, --egress-preset, and --keyless-proxy",
			}
		}
	}
	if p.BlockLoopbackNet && req.HasLoopbackAllows {
		return &PolicyError{
			Field:   "block_loopback_net",
			Code:    "POLICY_BLOCK",
			Message: "block_loopback_net=true forbids loopback proxies, ports, or unix sockets",
		}
	}
	if len(p.StripEnvVars) > 0 && (len(req.KeepEnv) > 0 || len(req.LeasedSecrets) > 0) {
		stripped := make(map[string]struct{}, len(p.StripEnvVars))
		for _, k := range p.StripEnvVars {
			stripped[strings.ToUpper(strings.TrimSpace(k))] = struct{}{}
		}
		for _, k := range req.KeepEnv {
			if _, blocked := stripped[strings.ToUpper(strings.TrimSpace(k))]; blocked {
				return &PolicyError{
					Field:   "strip_env_vars",
					Code:    "POLICY_BLOCK",
					Message: "cannot preserve an environment variable listed in policy strip_env_vars",
				}
			}
		}
		for _, k := range req.LeasedSecrets {
			if _, blocked := stripped[strings.ToUpper(strings.TrimSpace(k))]; blocked {
				return &PolicyError{
					Field:   "strip_env_vars",
					Code:    "POLICY_BLOCK",
					Message: "cannot lease an environment variable listed in policy strip_env_vars",
				}
			}
		}
	}
	if p.AllowedWorktreeDirs != nil {
		if len(p.AllowedWorktreeDirs) == 0 {
			return &PolicyError{
				Field:   "allowed_worktree_dirs",
				Code:    "POLICY_BLOCK",
				Message: "allowed_worktree_dirs is empty; no workspaces are permitted",
			}
		}
		rawWS := strings.TrimSpace(req.WorkspaceRoot)
		if rawWS == "" {
			return &PolicyError{
				Field:   "allowed_worktree_dirs",
				Code:    "POLICY_BLOCK",
				Message: "workspace directory could not be resolved against policy allowed_worktree_dirs",
			}
		}
		wsAbs, err := filepath.Abs(rawWS)
		if err != nil {
			return &PolicyError{
				Field:   "allowed_worktree_dirs",
				Code:    "POLICY_BLOCK",
				Message: "workspace directory could not be resolved against policy allowed_worktree_dirs",
			}
		}
		wsAbs = resolveBestEffortPath(wsAbs)
		cwdAbs := ""
		if cwd, cErr := os.Getwd(); cErr == nil && cwd != "" {
			if absCWD, aErr := filepath.Abs(cwd); aErr == nil {
				cwdAbs = resolveBestEffortPath(absCWD)
			}
		}
		allowed := false
		for _, dir := range p.AllowedWorktreeDirs {
			trimmed := strings.TrimSpace(dir)
			if trimmed == "" {
				continue
			}
			if trimmed == "." {
				if cwdAbs != "" && (isSameOrSubdir(cwdAbs, wsAbs) || (!req.ExplicitWorkspace && wsAbs != "/" && isSameOrSubdir(wsAbs, cwdAbs))) {
					allowed = true
					break
				}
				continue
			}
			expanded := expandUserHome(trimmed)
			if absDir, aErr := filepath.Abs(expanded); aErr == nil {
				if isSameOrSubdir(resolveBestEffortPath(absDir), wsAbs) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return &PolicyError{
				Field:   "allowed_worktree_dirs",
				Code:    "POLICY_BLOCK",
				Message: "workspace directory is outside policy allowed_worktree_dirs",
			}
		}
	}
	return nil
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

// ManifestBytes returns a copy of Airlock's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedManifest))
	copy(out, embeddedManifest)
	return out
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
	if len(raw) > MaxEnvPolicyBytes {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("%s exceeds %d byte cap", PolicyEnvVar, MaxEnvPolicyBytes),
		}
	}
	if strings.TrimSpace(raw) == "" {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: fmt.Sprintf("%s is set but empty", PolicyEnvVar),
		}
	}

	errs, _ := ValidatePolicyBlock([]byte(raw))
	if len(errs) > 0 {
		return Policy{}, true, &PolicyError{
			Field:   errs[0].Field,
			Code:    errs[0].Code,
			Message: errs[0].Message,
		}
	}

	pol := DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "failed to decode policy object",
		}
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
	resp := Response{
		ProtocolVersion: ProtocolVersion,
		Tool:            ToolName,
		Valid:           false,
	}

	if r == nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: "validation input stream is nil",
		})
		return resp
	}

	limited := io.LimitReader(r, MaxRequestBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "READ_ERROR",
			Message: "failed to read validation request",
		})
		return resp
	}
	if len(raw) == 0 || len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: "empty validation payload",
		})
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("validation payload exceeds maximum size of %d bytes", MaxRequestBytes),
		})
		return resp
	}

	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := Response{
		ProtocolVersion: ProtocolVersion,
		Tool:            ToolName,
		Valid:           false,
	}

	if len(raw) > MaxRequestBytes {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("validation payload exceeds maximum size of %d bytes", MaxRequestBytes),
		})
		return resp
	}

	if err := rejectDuplicateJSONKeys(raw); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "duplicate or malformed JSON keys in EPVP request",
		})
		return resp
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	var req Request
	if err := dec.Decode(&req); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "invalid EPVP request JSON",
		})
		return resp
	}

	// Reject trailing JSON smuggling (e.g. "{...}{...}").
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "TRAILING_DATA",
			Message: "unexpected trailing data after EPVP request JSON object",
		})
		return resp
	}

	if err := validateExactEnvelopeKeys(raw); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "EPVP envelope keys must match canonical lowercase names",
		})
		return resp
	}

	if req.ProtocolVersion != ProtocolVersion {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "protocol_version",
			Code:    "UNSUPPORTED_PROTOCOL",
			Message: fmt.Sprintf("expected protocol_version %q", ProtocolVersion),
		})
	}
	if req.Tool != ToolName {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "tool",
			Code:    "TOOL_MISMATCH",
			Message: fmt.Sprintf("expected tool %q", ToolName),
		})
	}
	trimmedPol := bytes.TrimSpace(req.Policy)
	if len(trimmedPol) == 0 || bytes.Equal(trimmedPol, []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "policy",
			Code:    "REQUIRED_FIELD",
			Message: "policy object is required",
		})
		return resp
	}
	if len(trimmedPol) > MaxEnvPolicyBytes {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "policy",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes),
		})
		return resp
	}

	policyErrs, warnings := ValidatePolicyBlock(req.Policy)
	resp.Errors = append(resp.Errors, policyErrs...)
	resp.Warnings = append(resp.Warnings, warnings...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

// ValidatePolicyBlock strictly validates an Airlock policy JSON object against PPMS v1.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	if len(rawPolicy) > MaxEnvPolicyBytes {
		return []ValidationError{{
			Field:   "policy",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes),
		}}, nil
	}

	if err := rejectDuplicateJSONKeys(rawPolicy); err != nil {
		return []ValidationError{{
			Field:   "policy",
			Code:    "MALFORMED_JSON",
			Message: "duplicate or malformed JSON keys in policy object",
		}}, nil
	}

	var errs []ValidationError
	var warnings []string

	dec := json.NewDecoder(bytes.NewReader(rawPolicy))
	dec.UseNumber()

	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return []ValidationError{{
			Field:   "policy",
			Code:    "INVALID_TYPE",
			Message: "policy must be a valid JSON object",
		}}, nil
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return []ValidationError{{
			Field:   "policy",
			Code:    "TRAILING_DATA",
			Message: "unexpected trailing data in policy object",
		}}, nil
	}

	// Sort keys for deterministic error reporting.
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if _, ok := allowedPolicyFields[k]; !ok {
			errs = append(errs, ValidationError{
				Field:   "$",
				Code:    "UNKNOWN_FIELD",
				Message: "unknown Airlock policy field rejected (additionalProperties=false)",
			})
		}
	}

	// Required field: profile_mode
	rawMode, hasMode := obj["profile_mode"]
	if !hasMode {
		errs = append(errs, ValidationError{
			Field:   "profile_mode",
			Code:    "REQUIRED_FIELD",
			Message: "profile_mode is required (strict, read-only, or permissive)",
		})
	} else {
		mode, ok := rawMode.(string)
		if !ok {
			errs = append(errs, ValidationError{
				Field:   "profile_mode",
				Code:    "INVALID_TYPE",
				Message: "profile_mode must be a string",
			})
		} else if _, valid := validProfiles[mode]; !valid {
			errs = append(errs, ValidationError{
				Field:   "profile_mode",
				Code:    "INVALID_ENUM",
				Message: "profile_mode must be one of: strict, read-only, permissive",
			})
		} else if mode == "permissive" {
			warnings = append(warnings, "profile_mode=permissive weakens sandbox write isolation; prefer strict")
		}
	}

	if v, ok := obj["blocked_syscalls"]; ok {
		errs = append(errs, validateStringList("blocked_syscalls", v, func(s string) string {
			if !reSyscallName.MatchString(s) {
				return "invalid syscall name (must match ^[a-z0-9_]{1,64}$)"
			}
			return ""
		})...)
	}

	if v, ok := obj["restricted_paths"]; ok {
		errs = append(errs, validateStringList("restricted_paths", v, func(s string) string {
			if strings.TrimSpace(s) == "" {
				return "restricted path must not be empty"
			}
			if hasControlChars(s) {
				return "restricted path must not contain NUL or control characters"
			}
			if containsParentTraversal(s) {
				return "restricted path must not contain parent traversal ('..')"
			}
			return ""
		})...)
	}

	if v, ok := obj["allowed_worktree_dirs"]; ok {
		errs = append(errs, validateStringList("allowed_worktree_dirs", v, func(s string) string {
			if strings.TrimSpace(s) == "" {
				return "allowed worktree dir must not be empty"
			}
			if hasControlChars(s) {
				return "allowed worktree dir must not contain NUL or control characters"
			}
			if containsParentTraversal(s) {
				return "allowed worktree dir must not contain parent traversal ('..')"
			}
			return ""
		})...)
	}

	if v, ok := obj["strip_env_vars"]; ok {
		errs = append(errs, validateStringList("strip_env_vars", v, func(s string) string {
			if !reEnvVarName.MatchString(s) {
				return "invalid environment variable name"
			}
			return ""
		})...)
	}

	for _, boolField := range []string{"block_loopback_net", "deny_network_egress", "strict_home"} {
		if v, ok := obj[boolField]; ok {
			b, isBool := v.(bool)
			if !isBool {
				errs = append(errs, ValidationError{
					Field:   boolField,
					Code:    "INVALID_TYPE",
					Message: fmt.Sprintf("%s must be a boolean", boolField),
				})
			} else if boolField == "block_loopback_net" && !b {
				warnings = append(warnings, "block_loopback_net=false permits localhost sidecar access")
			}
		}
	}

	if v, ok := obj["max_startup_ms"]; ok {
		n, errMsg := parseStrictInt(v)
		if errMsg != "" {
			errs = append(errs, ValidationError{
				Field:   "max_startup_ms",
				Code:    "INVALID_TYPE",
				Message: "max_startup_ms " + errMsg,
			})
		} else if n < 5 || n > 500 {
			errs = append(errs, ValidationError{
				Field:   "max_startup_ms",
				Code:    "OUT_OF_RANGE",
				Message: "max_startup_ms must be between 5 and 500",
			})
		}
	}

	return errs, warnings
}

func validateExactEnvelopeKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	for k := range top {
		if k != "protocol_version" && k != "tool" && k != "policy" {
			return fmt.Errorf("non-canonical envelope key")
		}
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return checkDuplicateTokens(dec, 0)
}

func checkDuplicateTokens(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return fmt.Errorf("json nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("expected object key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("duplicate key")
			}
			seen[k] = struct{}{}
			if err := checkDuplicateTokens(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return fmt.Errorf("expected closing brace")
		}
	case '[':
		for dec.More() {
			if err := checkDuplicateTokens(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return fmt.Errorf("expected closing bracket")
		}
	}
	return nil
}

func validateStringList(field string, v any, check func(string) string) []ValidationError {
	arr, ok := v.([]any)
	if !ok {
		return []ValidationError{{
			Field:   field,
			Code:    "INVALID_TYPE",
			Message: fmt.Sprintf("%s must be an array of strings", field),
		}}
	}
	if len(arr) > MaxArrayItems {
		return []ValidationError{{
			Field:   field,
			Code:    "LIMIT_EXCEEDED",
			Message: fmt.Sprintf("%s exceeds maximum length of %d items", field, MaxArrayItems),
		}}
	}
	var errs []ValidationError
	for i, elem := range arr {
		s, ok := elem.(string)
		if !ok {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d]", field, i),
				Code:    "INVALID_TYPE",
				Message: fmt.Sprintf("%s[%d] must be a string", field, i),
			})
			continue
		}
		if len(s) > MaxItemLength {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d]", field, i),
				Code:    "LIMIT_EXCEEDED",
				Message: fmt.Sprintf("%s[%d] exceeds maximum length of %d characters", field, i, MaxItemLength),
			})
			continue
		}
		if msg := check(s); msg != "" {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("%s[%d]", field, i),
				Code:    "INVALID_VALUE",
				Message: msg,
			})
		}
	}
	return errs
}

func parseStrictInt(v any) (int64, string) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, "must be an integer"
	}
	raw := num.String()
	if strings.ContainsAny(raw, ".eE") {
		return 0, "must be an integer (fractional or scientific notation not allowed)"
	}
	n, err := num.Int64()
	if err != nil || n == math.MinInt64 {
		return 0, "must be a valid 64-bit integer"
	}
	return n, ""
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x200b || r == 0xfeff || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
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

// Package epvp implements the Project Policy Manifest Specification (PPMS v1)
// and Ecosystem Policy Validation Protocol (EPVP v1) for Airlock.
//
// Validation is strictly computational (zero network calls, zero filesystem writes,
// zero hardware prompts) and fail-closed on malformed payloads, unknown fields,
// type confusion, or injection vectors.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// ToolName is the canonical Airlock tool identifier.
	ToolName = "airlock"
	// MaxRequestBytes caps incoming EPVP stdin payloads at 1 MiB to prevent DoS.
	MaxRequestBytes = 1 << 20
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = 256
	// MaxItemLength caps per-element string length.
	MaxItemLength = 512
)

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

// ValidationError describes a single fail-closed policy violation.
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

// ManifestBytes returns a copy of Airlock's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedManifest))
	copy(out, embeddedManifest)
	return out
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
			Message: fmt.Sprintf("failed to read validation request: %v", err),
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

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	var req Request
	if err := dec.Decode(&req); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: fmt.Sprintf("invalid EPVP request JSON: %v", err),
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

	if req.ProtocolVersion != ProtocolVersion {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "protocol_version",
			Code:    "UNSUPPORTED_PROTOCOL",
			Message: fmt.Sprintf("expected protocol_version %q, got %q", ProtocolVersion, req.ProtocolVersion),
		})
	}
	if req.Tool != ToolName {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "tool",
			Code:    "TOOL_MISMATCH",
			Message: fmt.Sprintf("expected tool %q, got %q", ToolName, req.Tool),
		})
	}
	if len(bytes.TrimSpace(req.Policy)) == 0 || bytes.Equal(bytes.TrimSpace(req.Policy), []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{
			Field:   "policy",
			Code:    "REQUIRED_FIELD",
			Message: "policy object is required",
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
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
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
				Field:   k,
				Code:    "UNKNOWN_FIELD",
				Message: fmt.Sprintf("unknown Airlock policy field %q (additionalProperties is false)", k),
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
				Message: fmt.Sprintf("profile_mode %q must be one of: strict, read-only, permissive", mode),
			})
		} else if mode == "permissive" {
			warnings = append(warnings, "profile_mode=permissive weakens sandbox write isolation; prefer strict")
		}
	}

	if v, ok := obj["blocked_syscalls"]; ok {
		errs = append(errs, validateStringList("blocked_syscalls", v, func(s string) string {
			if !reSyscallName.MatchString(s) {
				return fmt.Sprintf("invalid syscall name %q (must match ^[a-z0-9_]{1,64}$)", s)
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
				return fmt.Sprintf("allowed worktree dir %q must not contain parent traversal ('..')", s)
			}
			return ""
		})...)
	}

	if v, ok := obj["strip_env_vars"]; ok {
		errs = append(errs, validateStringList("strip_env_vars", v, func(s string) string {
			if !reEnvVarName.MatchString(s) {
				return fmt.Sprintf("invalid environment variable name %q", s)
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
				Message: fmt.Sprintf("max_startup_ms %d must be between 5 and 500", n),
			})
		}
	}

	return errs, warnings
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
		if r < 0x20 || r == 0x7f {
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

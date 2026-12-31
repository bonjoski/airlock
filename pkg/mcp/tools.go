package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"

	"github.com/bonjoski/airlock/pkg/sandbox"
)

// SupportedTools returns the specifications for all MCP tools exposed by Airlock.
func SupportedTools() []Tool {
	return []Tool{
		execToolSpec(),
		vetToolSpec(),
		policyCheckToolSpec(),
	}
}

func execToolSpec() Tool {
	return Tool{
		Name: "airlock_exec",
		Description: "Executes a command safely inside the Airlock zero-trust sandbox confinement. " +
			"Enforces OS-level isolation (Apple Seatbelt / Linux bwrap), fail-closed proxy egress filtering, " +
			"ephemeral scratch staging, environment sanitization, and structured audit logging.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]PropertyDef{
				"command": {
					Type:        "string",
					Description: "The command line or executable to execute inside the sandbox (e.g. 'npm install', 'python build.py').",
				},
				"args": {
					Type:        "array",
					Description: "Optional list of command arguments. If provided alongside 'command', they are appended.",
					Items:       map[string]interface{}{"type": "string"},
				},
				"workspace": {
					Type:        "string",
					Description: "Workspace directory root to isolate. Defaults to current working directory or detected Git root.",
				},
				"config_path": {
					Type:        "string",
					Description: "Optional explicit path to an airlock.yaml declarative policy file.",
				},
				"airgap": {
					Type:        "boolean",
					Description: "Enforce complete offline isolation, denying all outbound network connections.",
					Default:     false,
				},
				"allow_network": {
					Type:        "boolean",
					Description: "Permit direct external outbound networking (development bypass).",
					Default:     false,
				},
				"allow_domains": {
					Type:        "array",
					Description: "Additional external domain names to permit through the egress proxy (e.g. ['api.github.com']).",
					Items:       map[string]interface{}{"type": "string"},
				},
				"keep_env": {
					Type:        "array",
					Description: "Environment variable names to preserve across the sandbox boundary.",
					Items:       map[string]interface{}{"type": "string"},
				},
				"timeout_seconds": {
					Type:        "integer",
					Description: "Maximum execution timeout in seconds. Defaults to 120 seconds.",
					Default:     120,
				},
				"secret_leases": {
					Type:        "array",
					Description: "Opaque Locksmith lease handles (lease_...) redeemed directly inside the sandbox without exposing secret bytes to the LLM.",
					Items:       map[string]interface{}{"type": "string"},
				},
				"session_id": {
					Type:        "string",
					Description: "Optional Fabrial session identifier (sess_...) for opaque lease binding and BLPR-v1 receipt correlation. Defaults to FABRIAL_SESSION_ID.",
				},
				"emit_receipt": {
					Type:        "boolean",
					Description: "Emit a BLPR-v1 DSSE/in-toto receipt under FABRIAL_RECEIPT_DIR. Defaults to true when FABRIAL_SESSION_ID or session_id is set.",
					Default:     true,
				},
			},
			Required: []string{"command"},
		},
	}
}

func vetToolSpec() Tool {
	return Tool{
		Name: "airlock_vet",
		Description: "Performs Argus static analysis to detect supply-chain vulnerabilities, typosquatting packages, " +
			"obfuscated setup.py scripts, and malicious build.rs network logic prior to execution.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]PropertyDef{
				"command": {
					Type:        "string",
					Description: "The package installation or shell command string to inspect for typosquatting and dangerous syntax.",
				},
				"workspace": {
					Type:        "string",
					Description: "Workspace directory to inspect for suspicious setup.py, build.rs, or manifest files.",
				},
				"strict": {
					Type:        "boolean",
					Description: "If true, treat High and Critical security findings as fatal policy violations.",
					Default:     true,
				},
				"session_id": {
					Type:        "string",
					Description: "Optional Fabrial session identifier (sess_...) for BLPR-v1 receipt correlation. Defaults to FABRIAL_SESSION_ID.",
				},
				"emit_receipt": {
					Type:        "boolean",
					Description: "Emit a BLPR-v1 DSSE/in-toto receipt under FABRIAL_RECEIPT_DIR. Defaults to true when FABRIAL_SESSION_ID or session_id is set.",
					Default:     true,
				},
			},
		},
	}
}

func policyCheckToolSpec() Tool {
	return Tool{
		Name: "airlock_policy_check",
		Description: "Checks whether specific domains, filesystem paths, or environment variables comply with " +
			"the active declarative policy (airlock.yaml) and zero-trust invariant guardrails.",
		InputSchema: InputSchema{
			Type: "object",
			Properties: map[string]PropertyDef{
				"workspace": {
					Type:        "string",
					Description: "Workspace directory containing airlock.yaml.",
				},
				"config_path": {
					Type:        "string",
					Description: "Optional explicit path to an airlock.yaml declarative policy file.",
				},
				"domain": {
					Type:        "string",
					Description: "Domain name to test against egress proxy allowlists.",
				},
				"path": {
					Type:        "string",
					Description: "Filesystem path to test against read/write guardrails and policies.",
				},
				"env_var": {
					Type:        "string",
					Description: "Environment variable name to test against sanitization and deny lists.",
				},
			},
		},
	}
}

// ToolHandler defines the interface for handling MCP tool calls.
type ToolHandler interface {
	HandleExec(ctx context.Context, args json.RawMessage) (*CallToolResult, error)
	HandleVet(ctx context.Context, args json.RawMessage) (*CallToolResult, error)
	HandlePolicyCheck(ctx context.Context, args json.RawMessage) (*CallToolResult, error)
}

// DefaultToolHandler implements ToolHandler using standard Airlock libraries.
type DefaultToolHandler struct{}

// NewDefaultToolHandler creates a new default tool handler.
func NewDefaultToolHandler() *DefaultToolHandler {
	return &DefaultToolHandler{}
}

// ExecArgs represents input arguments for airlock_exec.
type ExecArgs struct {
	Command        string   `json:"command"`
	Args           []string `json:"args,omitempty"`
	Workspace      string   `json:"workspace,omitempty"`
	ConfigPath     string   `json:"config_path,omitempty"`
	Airgap         bool     `json:"airgap,omitempty"`
	AllowNetwork   bool     `json:"allow_network,omitempty"`
	AllowDomains   []string `json:"allow_domains,omitempty"`
	KeepEnv        []string `json:"keep_env,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	SecretLeases   []string `json:"secret_leases,omitempty"`
	SessionID      string   `json:"session_id,omitempty"`
	EmitReceipt    *bool    `json:"emit_receipt,omitempty"`
}

// ExecResult represents structured execution output.
type ExecResult = sandbox.ExecResult

type redeemedLease struct {
	envVar string
	secret []byte
}

func resolveSessionID(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID"))
}

func shouldEmitReceipt(explicit *bool, sessionID string) bool {
	if explicit != nil {
		return *explicit
	}
	return sessionID != "" || strings.TrimSpace(os.Getenv("FABRIAL_RECEIPT_DIR")) != ""
}

func kernelBackendName() string {
	switch runtime.GOOS {
	case "darwin":
		return "seatbelt"
	case "linux":
		return "landlock"
	case "windows":
		return "job_object"
	default:
		return runtime.GOOS
	}
}

func detectLeasedSecretLeak(stdout, stderr []byte, leases []redeemedLease) (string, bool) {
	for _, l := range leases {
		if len(l.secret) == 0 {
			continue
		}
		if bytes.Contains(stdout, l.secret) || bytes.Contains(stderr, l.secret) {
			return l.envVar, true
		}
		if len(l.secret) >= 8 {
			encoded := make([]byte, base64.StdEncoding.EncodedLen(len(l.secret)))
			base64.StdEncoding.Encode(encoded, l.secret)
			leaked := bytes.Contains(stdout, encoded) || bytes.Contains(stderr, encoded)
			clear(encoded)
			if leaked {
				return l.envVar, true
			}
		}
	}
	return "", false
}

func isSandboxDenial(execErr error, stderrStr, stdoutStr string) bool {
	combined := strings.ToLower(stderrStr + "\n" + stdoutStr)
	if execErr != nil {
		combined += "\n" + strings.ToLower(execErr.Error())
	}
	signals := []string{
		"operation not permitted",
		"permission denied",
		"read-only file system",
		"sandbox-exec",
		"seatbelt",
		"landlock",
		"seccomp",
		"bwrap",
		"unprivileged user namespaces are disabled",
		"airgap",
		"egress",
		"blocked by zero-trust",
		"proxy refused",
		"403 forbidden",
		"sandbox: ",
	}
	for _, sig := range signals {
		if strings.Contains(combined, sig) {
			return true
		}
	}
	if strings.Contains(combined, "not a directory") || strings.Contains(combined, "no such file or directory") {
		maskedPaths := []string{
			"/.ssh", "/.aws", "/.gnupg", "/.kube", "/.docker",
			"/.config/gcloud", "/.npmrc", "/.netrc", "/.pypirc", "/.git-credentials",
		}
		for _, mp := range maskedPaths {
			if strings.Contains(combined, mp) {
				return true
			}
		}
	}
	return false
}

func receiptErrorResult(rcptErr error) *CallToolResult {
	if errors.Is(rcptErr, ErrReceiptSymlinkPolicy) {
		return NewUBMCPErrorResult(&UBMCPError{
			Code:           "AIRLOCK_RECEIPT_POLICY_DENIED",
			ExitCode:       ExitPolicyDeny,
			Retryable:      false,
			Summary:        "Refused receipt persistence because FABRIAL_RECEIPT_DIR failed non-symlink verification.",
			RemediationCmd: "fabrial doctor --fix",
			Why:            "Receipt directories must be real user-owned directories (O_NOFOLLOW).",
			DeepWhy:        rcptErr.Error(),
		})
	}
	return NewUBMCPErrorResult(&UBMCPError{
		Code:           "AIRLOCK_RECEIPT_SIGNING_FAILED",
		ExitCode:       ExitPolicyDeny,
		Retryable:      false,
		Summary:        "Failed to sign or persist BLPR receipt (fail-closed).",
		RemediationCmd: "locksmith status && fabrial doctor",
		Why:            "When receipt signing is required or a signing downgrade/error occurs, Airlock fails closed rather than dropping audit evidence.",
		DeepWhy:        rcptErr.Error(),
	})
}

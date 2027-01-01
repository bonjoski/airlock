package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"

	"github.com/bonjoski/airlock/pkg/version"
	"github.com/bonjoski/kit/logging"
)

// Server implements an MCP (Model Context Protocol) JSON-RPC 2.0 stdio server.
type Server struct {
	in              io.Reader
	out             io.Writer
	toolHandler     ToolHandler
	resourceHandler ResourceHandler
	promptHandler   PromptHandler
	outMu           sync.Mutex
	version         string
	logger          *slog.Logger
}

// ServerOption configures the MCP server.
type ServerOption func(*Server)

// WithToolHandler customizes the tool handler.
func WithToolHandler(handler ToolHandler) ServerOption {
	return func(s *Server) {
		s.toolHandler = handler
	}
}

// WithResourceHandler customizes the resource handler.
func WithResourceHandler(handler ResourceHandler) ServerOption {
	return func(s *Server) {
		s.resourceHandler = handler
	}
}

// WithPromptHandler customizes the prompt handler.
func WithPromptHandler(handler PromptHandler) ServerOption {
	return func(s *Server) {
		s.promptHandler = handler
	}
}

// WithVersion sets the server version string.
func WithVersion(v string) ServerOption {
	return func(s *Server) {
		s.version = v
	}
}

// WithLogger sets the structured logger (must write to stderr, never stdout).
func WithLogger(l *slog.Logger) ServerOption {
	return func(s *Server) {
		if l != nil {
			s.logger = l
		}
	}
}

// NewServer creates a new MCP server instance.
func NewServer(in io.Reader, out io.Writer, opts ...ServerOption) *Server {
	s := &Server{
		in:              in,
		out:             out,
		toolHandler:     NewDefaultToolHandler(),
		resourceHandler: NewDefaultResourceHandler(),
		promptHandler:   NewDefaultPromptHandler(),
		version:         version.Version,
		logger:          logging.NewStdioMCPLogger(slog.LevelInfo),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Serve reads JSON-RPC requests from the input stream and writes responses to the output stream until EOF or ctx cancel.
func (s *Server) Serve(ctx context.Context) error {
	scanner := bufio.NewScanner(s.in)
	// Allow large messages up to 10MB
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 10*1024*1024)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			s.logger.Warn("invalid JSON-RPC payload", "error", err)
			s.writeError(nil, CodeParseError, fmt.Sprintf("invalid JSON payload: %v", err))
			continue
		}

		s.logger.Debug("handling JSON-RPC request", "method", req.Method)
		s.handleRequest(ctx, &req)
	}

	if err := scanner.Err(); err != nil && err != io.EOF {
		return fmt.Errorf("scanner error: %w", err)
	}
	return nil
}

// HandleMessage handles a single raw JSON-RPC message synchronously (useful for testing or direct piping).
func (s *Server) HandleMessage(ctx context.Context, msg []byte) (*Response, error) {
	var req Request
	if err := json.Unmarshal(msg, &req); err != nil {
		return &Response{
			JSONRPC: "2.0",
			Error: &RPCError{
				Code:    CodeParseError,
				Message: fmt.Sprintf("invalid JSON payload: %v", err),
			},
		}, nil
	}

	return s.processRequest(ctx, &req)
}

func (s *Server) handleRequest(ctx context.Context, req *Request) {
	resp, err := s.processRequest(ctx, req)
	if err != nil {
		s.writeError(req.ID, CodeInternalError, err.Error())
		return
	}
	if resp != nil {
		s.writeResponse(resp)
	}
}

func (s *Server) processRequest(ctx context.Context, req *Request) (*Response, error) {
	switch req.Method {
	case "initialize":
		return s.handleInitialize(req.ID), nil
	case "notifications/initialized", "initialized":
		return nil, nil
	case "ping", "logging/setLevel":
		return &Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]interface{}{}}, nil
	case "tools/list":
		return &Response{JSONRPC: "2.0", ID: req.ID, Result: ListToolsResult{Tools: SupportedTools()}}, nil
	case "tools/call":
		return s.handleToolsCall(ctx, req), nil
	case "resources/list":
		return s.handleResourcesList(ctx, req.ID), nil
	case "resources/read":
		return s.handleResourcesRead(ctx, req), nil
	case "prompts/list":
		return s.handlePromptsList(ctx, req.ID), nil
	case "prompts/get":
		return s.handlePromptsGet(ctx, req), nil
	default:
		if len(req.ID) == 0 {
			return nil, nil
		}
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: CodeMethodNotFound, Message: fmt.Sprintf("unsupported method: %s", req.Method)},
		}, nil
	}
}

func (s *Server) handleInitialize(id json.RawMessage) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Result: InitializeResult{
			ProtocolVersion: "2024-11-05",
			Capabilities: ServerCapabilities{
				Tools:     &ToolsCapability{ListChanged: false},
				Resources: &ResourcesCapability{Subscribe: false, ListChanged: false},
				Prompts:   &PromptsCapability{ListChanged: false},
				Logging:   &LoggingCapability{},
			},
			ServerInfo: ServerInfo{Name: "airlock-mcp", Version: s.version},
		},
	}
}

func (s *Server) handleToolsCall(ctx context.Context, req *Request) *Response {
	var params CallToolParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: fmt.Sprintf("invalid tools/call params: %v", err)}}
	}

	var result *CallToolResult
	var callErr error
	switch params.Name {
	case "airlock_exec":
		result, callErr = s.toolHandler.HandleExec(ctx, params.Arguments)
	case "airlock_vet":
		result, callErr = s.toolHandler.HandleVet(ctx, params.Arguments)
	case "airlock_policy_check":
		result, callErr = s.toolHandler.HandlePolicyCheck(ctx, params.Arguments)
	default:
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeMethodNotFound, Message: fmt.Sprintf("unknown tool: %s", params.Name)}}
	}

	if callErr != nil {
		return &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: NewUBMCPErrorResult(&UBMCPError{
				Code:           "AIRLOCK_TOOL_ERROR",
				ExitCode:       ExitRuntimeErr,
				Retryable:      true,
				Summary:        fmt.Sprintf("Tool '%s' failed: %v", params.Name, callErr),
				RemediationCmd: "airlock doctor",
				Why:            "Verify the MCP tool arguments and local sandbox environment before retrying.",
				References:     []string{"https://github.com/bonjoski/airlock/blob/main/README.md"},
			}),
		}
	}
	return &Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

func (s *Server) handleResourcesList(ctx context.Context, id json.RawMessage) *Response {
	result, err := s.resourceHandler.ListResources(ctx)
	if err != nil {
		return &Response{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: CodeInternalError, Message: fmt.Sprintf("failed to list resources: %v", err)}}
	}
	return &Response{JSONRPC: "2.0", ID: id, Result: result}
}

func (s *Server) handleResourcesRead(ctx context.Context, req *Request) *Response {
	var params ReadResourceParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: fmt.Sprintf("invalid resources/read params: %v", err)}}
	}
	if strings.TrimSpace(params.URI) == "" {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: "missing required 'uri' parameter"}}
	}
	result, err := s.resourceHandler.ReadResource(ctx, params.URI)
	if err != nil {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: err.Error()}}
	}
	return &Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

func (s *Server) handlePromptsList(ctx context.Context, id json.RawMessage) *Response {
	result, err := s.promptHandler.ListPrompts(ctx)
	if err != nil {
		return &Response{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: CodeInternalError, Message: fmt.Sprintf("failed to list prompts: %v", err)}}
	}
	return &Response{JSONRPC: "2.0", ID: id, Result: result}
}

func (s *Server) handlePromptsGet(ctx context.Context, req *Request) *Response {
	var params GetPromptParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: fmt.Sprintf("invalid prompts/get params: %v", err)}}
	}
	if strings.TrimSpace(params.Name) == "" {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: "missing required 'name' parameter"}}
	}
	result, err := s.promptHandler.GetPrompt(ctx, params.Name, params.Arguments)
	if err != nil {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: CodeInvalidParams, Message: err.Error()}}
	}
	return &Response{JSONRPC: "2.0", ID: req.ID, Result: result}
}

func (s *Server) writeResponse(resp *Response) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	s.outMu.Lock()
	defer s.outMu.Unlock()
	_, _ = s.out.Write(data)
	_, _ = s.out.Write([]byte("\n"))
}

func (s *Server) writeError(id json.RawMessage, code int, message string) {
	resp := Response{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
		},
	}
	s.writeResponse(&resp)
}

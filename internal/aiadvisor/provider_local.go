package aiadvisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type OllamaProvider struct {
	baseURL    string
	model      string
	httpClient *http.Client
}

func NewOllamaProvider(baseURL, model string) *OllamaProvider {
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}
	if model == "" {
		model = "qwen2.5-coder:latest"
	}
	return &OllamaProvider{
		baseURL:    strings.TrimRight(baseURL, "/"),
		model:      model,
		httpClient: &http.Client{Timeout: 120 * time.Second},
	}
}

func (o *OllamaProvider) Name() string { return "ollama-local" }

type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatRequest struct {
	Model    string          `json:"model"`
	Messages []ollamaMessage `json:"messages"`
	Stream   bool            `json:"stream"`
}

type ollamaChatResponse struct {
	Model           string        `json:"model"`
	Message         ollamaMessage `json:"message"`
	Done            bool          `json:"done"`
	PromptEvalCount int           `json:"prompt_eval_count"`
	EvalCount       int           `json:"eval_count"`
}

func (o *OllamaProvider) Complete(ctx context.Context, req Request) (*Response, error) {
	if len(req.Messages) == 0 {
		return nil, ErrEmptyPrompt
	}
	model := resolveModel(req.Model, o.model)

	messages := make([]ollamaMessage, 0, len(req.Messages)+1)
	if req.SystemPrompt != "" {
		messages = append(messages, ollamaMessage{Role: RoleSystem, Content: req.SystemPrompt})
	}
	for _, m := range req.Messages {
		messages = append(messages, ollamaMessage(m))
	}

	bodyBytes, err := json.Marshal(ollamaChatRequest{
		Model:    model,
		Messages: messages,
		Stream:   false,
	})
	if err != nil {
		return nil, fmt.Errorf("ollama marshal error: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, o.baseURL+"/api/chat", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("ollama request creation failed: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := o.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to connect to local Ollama daemon at %s: %w", ErrProviderFailed, o.baseURL, err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("ollama read response failed: %w", err)
	}
	if httpResp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w: Ollama HTTP %d", ErrProviderFailed, httpResp.StatusCode)
	}

	var olResp ollamaChatResponse
	if err := json.Unmarshal(respBytes, &olResp); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}

	return &Response{
		Content:      olResp.Message.Content,
		Model:        model,
		FinishReason: "stop",
		Usage: TokenUsage{
			InputTokens:  olResp.PromptEvalCount,
			OutputTokens: olResp.EvalCount,
		},
	}, nil
}

// --- Deterministic Offline Mock Provider ---

// MockProvider provides deterministic responses when no remote/local AI provider is configured.
type MockProvider struct {
	mu            sync.RWMutex
	name          string
	customReplies map[string]string
	defaultReply  string
	callCount     int
}

func NewMockProvider(name, defaultReply string) *MockProvider {
	if name == "" {
		name = "mock"
	}
	if defaultReply == "" {
		defaultReply = "Mock completion successfully processed."
	}
	return &MockProvider{
		name:          name,
		customReplies: make(map[string]string),
		defaultReply:  defaultReply,
	}
}

func (m *MockProvider) Name() string { return m.name }

func (m *MockProvider) SetReply(matchSubstring, reply string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.customReplies[matchSubstring] = reply
}

func (m *MockProvider) CallCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.callCount
}

func (m *MockProvider) Complete(ctx context.Context, req Request) (*Response, error) {
	m.mu.Lock()
	m.callCount++
	m.mu.Unlock()

	if len(req.Messages) == 0 {
		return nil, ErrEmptyPrompt
	}

	lastMsg := req.Messages[len(req.Messages)-1].Content

	m.mu.RLock()
	defer m.mu.RUnlock()

	reply := m.defaultReply
	for match, custom := range m.customReplies {
		if strings.Contains(lastMsg, match) {
			reply = custom
			break
		}
	}

	return &Response{
		Content:      reply,
		Model:        fmt.Sprintf("%s-v1", m.name),
		FinishReason: "stop",
		Usage: TokenUsage{
			InputTokens:  len(lastMsg) / 4,
			OutputTokens: len(reply) / 4,
		},
	}, nil
}

package safellm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"safellm-memory/internal/crypto"
)

// Message represents an OpenAI-compatible chat message sent to safeLLMEngine.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatRequest is sent to safeLLMEngine's /v1/chat/completions endpoint.
type ChatRequest struct {
	Messages    []Message `json:"messages"`
	Temperature float64   `json:"temperature,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Stream      bool      `json:"stream"`
}

// Usage holds token accounting returned by safeLLMEngine / llama-server.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// ChatResponse is the parsed response from safeLLMEngine's /v1/chat/completions endpoint.
type ChatResponse struct {
	Model   string
	Content string
	Usage   Usage
}

// Client abstracts communication with the local safeLLMEngine inference gateway.
type Client interface {
	Health(ctx context.Context) error
	Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error)
}

// UnixClient communicates with safeLLMEngine exclusively over an AF_UNIX socket.
// It uses a dedicated http.Transport that cannot dial TCP/UDP or resolve DNS.
type UnixClient struct {
	socketPath string
	token      string
	httpClient *http.Client
}

// NewUnixClient creates a safeLLMEngine client bound strictly to socketPath.
func NewUnixClient(socketPath, token string, timeout time.Duration) (*UnixClient, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, errors.New("safellm: socket path is required")
	}
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		DisableCompression:    true,
		ResponseHeaderTimeout: timeout,
	}

	return &UnixClient{
		socketPath: socketPath,
		token:      strings.TrimSpace(token),
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

// LoadTokenFromFile reads a bearer token from an owner-only (0600/0400) secret file (e.g., deploy/api.token).
func LoadTokenFromFile(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("safellm: resolve token file failed: %w", err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("safellm: stat token file failed: %w", err)
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("safellm: token file must be a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("safellm: insecure permissions %#o on token file (must be 0600 or 0400)", st.Mode().Perm())
	}
	if st.Size() > 4096 {
		return "", fmt.Errorf("safellm: token file unexpectedly large (%d bytes)", st.Size())
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return "", fmt.Errorf("safellm: read token file failed: %w", err)
	}
	defer crypto.Wipe(raw)
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("safellm: token file is empty")
	}
	return tok, nil
}

// Health pings safeLLMEngine's /v1/health endpoint over the Unix socket.
func (c *UnixClient) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://safellm.internal/v1/health", nil)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("safellm: health check failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("safellm: health returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type rawChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage Usage `json:"usage"`
}

// Chat sends a non-streaming chat completion request to safeLLMEngine over the Unix socket.
func (c *UnixClient) Chat(ctx context.Context, chatReq ChatRequest) (*ChatResponse, error) {
	chatReq.Stream = false
	body, err := json.Marshal(chatReq)
	if err != nil {
		return nil, fmt.Errorf("safellm: marshal chat request failed: %w", err)
	}
	defer crypto.Wipe(body)

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"http://safellm.internal/v1/chat/completions",
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, fmt.Errorf("safellm: build request failed: %w", err)
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("safellm: chat request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("safellm: read response failed: %w", err)
	}
	defer crypto.Wipe(respBytes)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("safellm: upstream returned HTTP %d", resp.StatusCode)
	}

	var parsed rawChatResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("safellm: invalid JSON response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return nil, errors.New("safellm: empty choices in response")
	}

	return &ChatResponse{
		Model:   parsed.Model,
		Content: strings.TrimSpace(parsed.Choices[0].Message.Content),
		Usage:   parsed.Usage,
	}, nil
}

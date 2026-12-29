package memory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"safellm-memory/internal/safellm"
	"safellm-memory/internal/store"
)

// ErrInvalidInput indicates a client validation error.
var ErrInvalidInput = errors.New("invalid input")

// AskRequest is the input payload for POST /v1/ask.
type AskRequest struct {
	UserID      string  `json:"user_id"`
	Question    string  `json:"question"`
	Message     string  `json:"message,omitempty"` // optional alias for question
	TopK        int     `json:"top_k,omitempty"`
	Temperature float64 `json:"temperature,omitempty"`
	MaxTokens   int     `json:"max_tokens,omitempty"`
}

// AskResponse is returned by POST /v1/ask.
type AskResponse struct {
	UserID       string        `json:"user_id"`
	Answer       string        `json:"answer"`
	MemoriesUsed int           `json:"memories_used"`
	Model        string        `json:"model,omitempty"`
	Usage        safellm.Usage `json:"usage,omitempty"`
}

// Service coordinates user-isolated memory retrieval, LLM Q&A via safeLLMEngine,
// and asynchronous background extraction of new personal facts.
type Service struct {
	store             store.Store
	llm               safellm.Client
	defaultTopK       int
	extractionTimeout time.Duration
	extractSem        chan struct{}
	bgWG              sync.WaitGroup
}

// Config configures the memory Service.
type Config struct {
	Store             store.Store
	LLM               safellm.Client
	DefaultTopK       int
	ExtractionTimeout time.Duration
	MaxConcurrentJobs int
}

// NewService constructs a memory Service.
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("memory: store is required")
	}
	if cfg.LLM == nil {
		return nil, errors.New("memory: safeLLMEngine client is required")
	}
	if cfg.DefaultTopK <= 0 {
		cfg.DefaultTopK = 8
	}
	if cfg.ExtractionTimeout <= 0 {
		cfg.ExtractionTimeout = 45 * time.Second
	}
	if cfg.MaxConcurrentJobs <= 0 {
		cfg.MaxConcurrentJobs = 4
	}
	return &Service{
		store:             cfg.Store,
		llm:               cfg.LLM,
		defaultTopK:       cfg.DefaultTopK,
		extractionTimeout: cfg.ExtractionTimeout,
		extractSem:        make(chan struct{}, cfg.MaxConcurrentJobs),
	}, nil
}

// ValidateUserID enforces strict user_id format to prevent injection, whitespace ambiguity,
// or path traversal while supporting common identifiers (UUIDs, emails, handles).
func ValidateUserID(id string) error {
	if len(id) < 1 || len(id) > 128 {
		return fmt.Errorf("%w: user_id must be 1..128 characters", ErrInvalidInput)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' || c == '@'
		if !ok {
			return fmt.Errorf("%w: user_id contains disallowed character", ErrInvalidInput)
		}
	}
	return nil
}

// Ask retrieves memories strictly belonging to req.UserID, queries safeLLMEngine with memory context,
// and triggers asynchronous background extraction to persist any newly stated user facts.
func (s *Service) Ask(ctx context.Context, req AskRequest) (*AskResponse, error) {
	userID := strings.TrimSpace(req.UserID)
	if err := ValidateUserID(userID); err != nil {
		return nil, err
	}

	question := strings.TrimSpace(req.Question)
	if question == "" {
		question = strings.TrimSpace(req.Message)
	}
	if question == "" {
		return nil, fmt.Errorf("%w: question is required", ErrInvalidInput)
	}
	if req.Temperature < 0 || req.Temperature > 2.0 {
		return nil, fmt.Errorf("%w: temperature must be between 0.0 and 2.0", ErrInvalidInput)
	}
	if req.MaxTokens < 0 || req.MaxTokens > 4096 {
		return nil, fmt.Errorf("%w: max_tokens must be between 0 and 4096", ErrInvalidInput)
	}

	topK := req.TopK
	if topK <= 0 {
		topK = s.defaultTopK
	}
	if topK > 30 {
		topK = 30
	}

	memories, err := s.store.SearchMemories(ctx, userID, question, topK)
	if err != nil {
		return nil, fmt.Errorf("memory retrieval failed: %w", err)
	}

	systemPrompt := buildAnswerSystemPrompt(memories)
	chatReq := safellm.ChatRequest{
		Messages: []safellm.Message{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: question},
		},
		Temperature: req.Temperature,
		MaxTokens:   req.MaxTokens,
		Stream:      false,
	}

	chatResp, err := s.llm.Chat(ctx, chatReq)
	if err != nil {
		return nil, fmt.Errorf("llm inference failed: %w", err)
	}

	// Launch background automatic user info extraction without blocking the HTTP response.
	s.enqueueExtraction(userID, question)

	return &AskResponse{
		UserID:       userID,
		Answer:       chatResp.Content,
		MemoriesUsed: len(memories),
		Model:        chatResp.Model,
		Usage:        chatResp.Usage,
	}, nil
}

func (s *Service) enqueueExtraction(userID, userMessage string) {
	// Non-blocking acquire: if extraction queue is saturated, drop gracefully rather than piling up goroutines.
	select {
	case s.extractSem <- struct{}{}:
	default:
		return
	}

	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		defer func() { <-s.extractSem }()

		ctx, cancel := context.WithTimeout(context.Background(), s.extractionTimeout)
		defer cancel()

		existing, _ := s.store.ListMemories(ctx, userID, 50)
		validExisting := make(map[int64]bool, len(existing))
		for _, m := range existing {
			validExisting[m.ID] = true
		}

		facts, err := ExtractFacts(ctx, s.llm, userMessage, existing)
		if err != nil || len(facts) == 0 {
			return
		}
		for _, f := range facts {
			newID, err := s.store.UpsertMemory(ctx, userID, f.Category, f.Fact)
			if err != nil {
				continue
			}
			// If this fact supersedes a conflicting existing memory belonging strictly to this user, remove the old one.
			if f.ReplacesID > 0 && validExisting[f.ReplacesID] && f.ReplacesID != newID {
				_, _ = s.store.DeleteMemory(ctx, userID, f.ReplacesID)
			}
		}
	}()
}

// TriggerExtract validates userID and message and schedules asynchronous background extraction.
func (s *Service) TriggerExtract(userID, message string) error {
	userID = strings.TrimSpace(userID)
	if err := ValidateUserID(userID); err != nil {
		return err
	}
	message = strings.TrimSpace(message)
	if message == "" {
		return fmt.Errorf("%w: message is required", ErrInvalidInput)
	}
	s.enqueueExtraction(userID, message)
	return nil
}

// ListMemories returns all decrypted memories belonging strictly to userID.
func (s *Service) ListMemories(ctx context.Context, userID string, limit int) ([]store.Memory, error) {
	if err := ValidateUserID(userID); err != nil {
		return nil, err
	}
	return s.store.ListMemories(ctx, userID, limit)
}

// SearchMemories retrieves up to topK decrypted memories strictly belonging to userID,
// combining pgvector cosine similarity matches for query with core 'profile' identity facts
// (deduplicated by memory ID and capped strictly at topK).
func (s *Service) SearchMemories(ctx context.Context, userID, query string, topK int) ([]store.Memory, error) {
	userID = strings.TrimSpace(userID)
	if err := ValidateUserID(userID); err != nil {
		return nil, err
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("%w: query is required", ErrInvalidInput)
	}
	if runes := []rune(query); len(runes) > 4096 {
		query = string(runes[:4096])
	}
	if topK <= 0 {
		topK = s.defaultTopK
	}
	if topK > 50 {
		topK = 50
	}

	vecMatches, err := s.store.SearchMemories(ctx, userID, query, topK)
	if err != nil {
		return nil, err
	}

	// Reserve up to min(3, topK/3) slots for core 'profile' identity facts if not already matched,
	// so the assistant retains user identity while surfacing topic-relevant memories via pgvector.
	maxPinnedProfile := topK / 3
	if maxPinnedProfile > 3 {
		maxPinnedProfile = 3
	}
	if maxPinnedProfile <= 0 || len(vecMatches) == 0 {
		return vecMatches, nil
	}

	recent, err := s.store.ListMemories(ctx, userID, 40)
	if err != nil || len(recent) == 0 {
		return vecMatches, nil
	}

	seen := make(map[int64]bool, len(vecMatches))
	for _, m := range vecMatches {
		seen[m.ID] = true
	}

	var pinned []store.Memory
	for _, m := range recent {
		if m.Category == "profile" && !seen[m.ID] {
			pinned = append(pinned, m)
			seen[m.ID] = true
			if len(pinned) >= maxPinnedProfile {
				break
			}
		}
	}
	if len(pinned) == 0 {
		return vecMatches, nil
	}

	keepVec := topK - len(pinned)
	if keepVec < len(vecMatches) {
		vecMatches = vecMatches[:keepVec]
	}
	out := make([]store.Memory, 0, len(pinned)+len(vecMatches))
	out = append(out, pinned...)
	out = append(out, vecMatches...)
	return out, nil
}

// DeleteUserMemories permanently removes all memories for userID.
func (s *Service) DeleteUserMemories(ctx context.Context, userID string) (int64, error) {
	if err := ValidateUserID(userID); err != nil {
		return 0, err
	}
	return s.store.DeleteUserMemories(ctx, userID)
}

// DeleteMemory permanently removes a single memory if it belongs to userID.
func (s *Service) DeleteMemory(ctx context.Context, userID string, memoryID int64) (int64, error) {
	if err := ValidateUserID(userID); err != nil {
		return 0, err
	}
	if memoryID <= 0 {
		return 0, fmt.Errorf("%w: memory_id must be positive", ErrInvalidInput)
	}
	return s.store.DeleteMemory(ctx, userID, memoryID)
}

// PingStore checks database health.
func (s *Service) PingStore(ctx context.Context) error {
	return s.store.Ping(ctx)
}

// PingLLM checks safeLLMEngine health.
func (s *Service) PingLLM(ctx context.Context) error {
	return s.llm.Health(ctx)
}

// WaitBackground waits for in-flight background extraction goroutines to finish or until ctx expires.
func (s *Service) WaitBackground(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func buildAnswerSystemPrompt(memories []store.Memory) string {
	var sb strings.Builder
	sb.WriteString("Sen yerel ve gizlilik odaklı bir asistansın. Kullanıcının sorusunu net, doğru ve yardımcı şekilde yanıtla.")
	if len(memories) > 0 {
		sb.WriteString("\n\nBu kullanıcı hakkında bilinen kalıcı hafıza kayıtları (yalnızca ilgiliyse kullan, başka kullanıcılarla karıştırma):\n")
		for _, m := range memories {
			sb.WriteString("- [")
			sb.WriteString(m.Category)
			sb.WriteString("] ")
			sb.WriteString(m.Fact)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

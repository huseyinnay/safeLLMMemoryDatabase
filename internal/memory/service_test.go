package memory

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"safellm-memory/internal/safellm"
	"safellm-memory/internal/store"
)

type memStore struct {
	mu      sync.Mutex
	nextID  int64
	records map[string][]store.Memory
}

func newMemStore() *memStore {
	return &memStore{records: make(map[string][]store.Memory)}
}

func (m *memStore) UpsertMemory(_ context.Context, userID, category, fact string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, rec := range m.records[userID] {
		if strings.EqualFold(rec.Fact, fact) {
			m.records[userID][i].Category = category
			m.records[userID][i].UpdatedAt = time.Now()
			return rec.ID, nil
		}
	}
	m.nextID++
	now := time.Now()
	m.records[userID] = append(m.records[userID], store.Memory{
		ID:        m.nextID,
		UserID:    userID,
		Category:  category,
		Fact:      fact,
		CreatedAt: now,
		UpdatedAt: now,
	})
	return m.nextID, nil
}

func (m *memStore) SearchMemories(_ context.Context, userID, _ string, topK int) ([]store.Memory, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.records[userID]
	if len(list) > topK {
		list = list[:topK]
	}
	out := make([]store.Memory, len(list))
	copy(out, list)
	return out, nil
}

func (m *memStore) ListMemories(_ context.Context, userID string, _ int) ([]store.Memory, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.Memory, len(m.records[userID]))
	copy(out, m.records[userID])
	return out, nil
}

func (m *memStore) DeleteUserMemories(_ context.Context, userID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := int64(len(m.records[userID]))
	delete(m.records, userID)
	return n, nil
}

func (m *memStore) DeleteMemory(_ context.Context, userID string, memoryID int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.records[userID]
	for i, rec := range list {
		if rec.ID == memoryID {
			m.records[userID] = append(list[:i], list[i+1:]...)
			return 1, nil
		}
	}
	return 0, nil
}

func (m *memStore) Ping(context.Context) error { return nil }
func (m *memStore) Close()                     {}

type fakeLLM struct {
	mu          sync.Mutex
	seenSystems []string
}

func (f *fakeLLM) Health(context.Context) error { return nil }

func (f *fakeLLM) Chat(_ context.Context, req safellm.ChatRequest) (*safellm.ChatResponse, error) {
	sys := req.Messages[0].Content
	user := req.Messages[1].Content

	if strings.Contains(sys, "kişi hafızası çıkarım motorusun") {
		if strings.Contains(user, "İzmir") {
			return &safellm.ChatResponse{
				Model:   "local-gguf",
				Content: `[{"fact":"İzmir'de yaşıyor","category":"profile","replaces_id":2}]`,
			}, nil
		}
		if strings.Contains(user, "Ali") {
			return &safellm.ChatResponse{
				Model:   "local-gguf",
				Content: "```json\n[{\"fact\":\"Adı Ali\",\"category\":\"profile\"},{\"fact\":\"İstanbul'da yaşıyor\",\"category\":\"profile\"},{\"fact\":\"Go geliştiricisi\",\"category\":\"work\"}]\n```",
			}, nil
		}
		return &safellm.ChatResponse{Model: "local-gguf", Content: "[]"}, nil
	}

	f.mu.Lock()
	f.seenSystems = append(f.seenSystems, sys)
	f.mu.Unlock()

	return &safellm.ChatResponse{
		Model:   "local-gguf",
		Content: "Merhaba! Size nasıl yardımcı olabilirim?",
	}, nil
}

func TestParseExtractedFacts(t *testing.T) {
	raw := "İşte bilgiler:\n```json\n[{\"fact\":\"Adı Deniz\",\"category\":\"profile\"},{\"fact\":\"Adı Deniz\",\"category\":\"profile\"},{\"fact\":\"Kahve sever\",\"category\":\"unknown\"}]\n```"
	facts := ParseExtractedFacts(raw)
	if len(facts) != 2 {
		t.Fatalf("got %d facts, want 2: %+v", len(facts), facts)
	}
	if facts[0].Category != "profile" || facts[1].Category != "general" {
		t.Fatalf("unexpected categories: %+v", facts)
	}
}

func TestAskBackgroundExtractionAndUserIsolation(t *testing.T) {
	st := newMemStore()
	llm := &fakeLLM{}
	svc, err := NewService(Config{Store: st, LLM: llm})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	ctx := context.Background()
	resp, err := svc.Ask(ctx, AskRequest{
		UserID:   "alice",
		Question: "Merhaba ben Ali, Go geliştiricisiyim.",
	})
	if err != nil {
		t.Fatalf("Ask failed: %v", err)
	}
	if resp.MemoriesUsed != 0 {
		t.Fatalf("expected 0 memories on first turn, got %d", resp.MemoriesUsed)
	}

	// Wait for background extraction to finish
	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	svc.WaitBackground(waitCtx)

	aliceMems, err := svc.ListMemories(ctx, "alice", 20)
	if err != nil {
		t.Fatalf("ListMemories failed: %v", err)
	}
	if len(aliceMems) != 3 {
		t.Fatalf("expected 3 extracted memories for alice, got %d", len(aliceMems))
	}

	// Bob MUST NOT see Alice's memories
	bobResp, err := svc.Ask(ctx, AskRequest{
		UserID:   "bob",
		Question: "Benim adım ne?",
	})
	if err != nil {
		t.Fatalf("Ask for bob failed: %v", err)
	}
	if bobResp.MemoriesUsed != 0 {
		t.Fatalf("expected 0 memories for bob (strict isolation), got %d", bobResp.MemoriesUsed)
	}

	// Alice's second question SHOULD include her 3 memories
	aliceResp2, err := svc.Ask(ctx, AskRequest{
		UserID:   "alice",
		Question: "Hangi dili kullanıyorum?",
	})
	if err != nil {
		t.Fatalf("second Ask for alice failed: %v", err)
	}
	if aliceResp2.MemoriesUsed != 3 {
		t.Fatalf("expected 3 memories for alice, got %d", aliceResp2.MemoriesUsed)
	}

	// Conflicting update: Alice moves to İzmir -> should replace İstanbul (id=2)
	if _, err := svc.Ask(ctx, AskRequest{
		UserID:   "alice",
		Question: "Artık İzmir'de yaşıyorum.",
	}); err != nil {
		t.Fatalf("conflict update Ask failed: %v", err)
	}
	svc.WaitBackground(waitCtx)

	updatedMems, err := svc.ListMemories(ctx, "alice", 20)
	if err != nil {
		t.Fatalf("ListMemories after update failed: %v", err)
	}
	if len(updatedMems) != 3 {
		t.Fatalf("expected 3 memories after conflict replacement, got %d: %+v", len(updatedMems), updatedMems)
	}
	var sawIzmir, sawIstanbul bool
	for _, m := range updatedMems {
		if strings.Contains(m.Fact, "İzmir") {
			sawIzmir = true
		}
		if strings.Contains(m.Fact, "İstanbul") {
			sawIstanbul = true
		}
	}
	if !sawIzmir || sawIstanbul {
		t.Fatalf("expected İzmir to replace İstanbul, got: %+v", updatedMems)
	}

	// Out-of-bounds temperature / max_tokens must be rejected
	if _, err := svc.Ask(ctx, AskRequest{UserID: "alice", Question: "Test", Temperature: 5.0}); err == nil {
		t.Fatal("expected temperature=5.0 to be rejected")
	}
	if _, err := svc.Ask(ctx, AskRequest{UserID: "alice", Question: "Test", MaxTokens: 99999}); err == nil {
		t.Fatal("expected max_tokens=99999 to be rejected")
	}

	// SearchMemories validation & deduplication check
	if _, err := svc.SearchMemories(ctx, "alice", "   ", 5); err == nil {
		t.Fatal("expected empty query to be rejected")
	}
	if _, err := svc.SearchMemories(ctx, "../evil", "kahve", 5); err == nil {
		t.Fatal("expected path-traversal user_id to be rejected")
	}
	found, err := svc.SearchMemories(ctx, "alice", "İzmir", 2)
	if err != nil || len(found) != 2 {
		t.Fatalf("expected SearchMemories topK=2 to return 2 deduplicated items, got %d (err=%v)", len(found), err)
	}
}

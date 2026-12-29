package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"safellm-memory/internal/memory"
	"safellm-memory/internal/netguard"
	"safellm-memory/internal/safellm"
	"safellm-memory/internal/store"
)

type stubStore struct {
	mu      sync.Mutex
	nextID  int64
	records map[string][]store.Memory
}

func (s *stubStore) UpsertMemory(_ context.Context, userID, category, fact string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	now := time.Now()
	s.records[userID] = append(s.records[userID], store.Memory{
		ID: s.nextID, UserID: userID, Category: category, Fact: fact, CreatedAt: now, UpdatedAt: now,
	})
	return s.nextID, nil
}
func (s *stubStore) SearchMemories(_ context.Context, userID, _ string, _ int) ([]store.Memory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.Memory(nil), s.records[userID]...), nil
}
func (s *stubStore) ListMemories(_ context.Context, userID string, _ int) ([]store.Memory, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.Memory(nil), s.records[userID]...), nil
}
func (s *stubStore) DeleteUserMemories(_ context.Context, userID string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := int64(len(s.records[userID]))
	delete(s.records, userID)
	return n, nil
}
func (s *stubStore) DeleteMemory(_ context.Context, userID string, memoryID int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, m := range s.records[userID] {
		if m.ID == memoryID {
			s.records[userID] = append(s.records[userID][:i], s.records[userID][i+1:]...)
			return 1, nil
		}
	}
	return 0, nil
}
func (s *stubStore) Ping(context.Context) error { return nil }
func (s *stubStore) Close()                     {}

type stubLLM struct{}

func (stubLLM) Health(context.Context) error { return nil }
func (stubLLM) Chat(_ context.Context, req safellm.ChatRequest) (*safellm.ChatResponse, error) {
	if len(req.Messages) > 0 && bytes.Contains([]byte(req.Messages[0].Content), []byte("çıkarım motorusun")) {
		return &safellm.ChatResponse{Content: `[{"fact":"Ankara'da yaşıyor","category":"profile"}]`}, nil
	}
	return &safellm.ChatResponse{Model: "stub", Content: "Yanıt tamam"}, nil
}

func TestHTTPEndpointsAndAuth(t *testing.T) {
	st := &stubStore{records: make(map[string][]store.Memory)}
	svc, err := memory.NewService(memory.Config{Store: st, LLM: stubLLM{}})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ep, _ := netguard.ValidateLocalEndpoint("127.0.0.1:8090")
	srv, err := New(Config{
		Endpoint: ep,
		Service:  svc,
		APIToken: "secret-token",
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	h := srv.Handler()

	// 1. Unauthorized request must fail with 401
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 2. POST /v1/ask with valid token
	body := bytes.NewBufferString(`{"user_id":"user1","question":"Ankara'da yaşıyorum."}`)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/ask", body)
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/ask expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	svc.WaitBackground(waitCtx)

	// 3. GET /v1/users/user1/memories
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/users/user1/memories", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET memories expected 200, got %d", rec.Code)
	}
	var listResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if listResp.Count != 1 {
		t.Fatalf("expected 1 extracted memory, got %d", listResp.Count)
	}

	// 4. DELETE /v1/users/user1/memories
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/v1/users/user1/memories", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE memories expected 200, got %d", rec.Code)
	}
	var delResp struct {
		Deleted int64 `json:"deleted"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &delResp)
	if delResp.Deleted != 1 {
		t.Fatalf("expected deleted=1, got %d", delResp.Deleted)
	}

	// 5. POST /v1/users/user1/extract (used by chat history service)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/users/user1/extract", bytes.NewBufferString(`{"message":"Ankara'da yaşıyorum."}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST extract expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	svc.WaitBackground(waitCtx)
	mems, _ := svc.ListMemories(context.Background(), "user1", 10)
	if len(mems) != 1 {
		t.Fatalf("expected 1 memory after /extract, got %d", len(mems))
	}

	// 6. POST /v1/users/user1/memories/search (pgvector similarity search for chat-service)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/users/user1/memories/search",
		bytes.NewBufferString(`{"query":"Hangi şehirde yaşıyorum?","top_k":5}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST memories/search expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var searchResp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &searchResp); err != nil || searchResp.Count != 1 {
		t.Fatalf("expected search count=1, got %d (err=%v)", searchResp.Count, err)
	}

	// Cross-user isolation on search: user2 MUST see 0 memories
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/users/user2/memories/search",
		bytes.NewBufferString(`{"query":"Ankara","top_k":5}`))
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST user2 memories/search expected 200, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &searchResp)
	if searchResp.Count != 0 {
		t.Fatalf("expected 0 memories for user2, got %d", searchResp.Count)
	}
}

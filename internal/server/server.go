package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"safellm-memory/internal/crypto"
	"safellm-memory/internal/memory"
	"safellm-memory/internal/netguard"
)

// Config configures the zero-egress memory HTTP API server.
type Config struct {
	Endpoint       *netguard.EndpointSpec
	Service        *memory.Service
	APIToken       string
	MaxRequestSize int64
	RequestTimeout time.Duration
}

// Server exposes the local-only, zero-logging memory API.
type Server struct {
	cfg      Config
	httpSrv  *http.Server
	listener net.Listener
}

// New creates a new zero-egress memory API server.
func New(cfg Config) (*Server, error) {
	if cfg.Endpoint == nil {
		return nil, errors.New("server: validated local endpoint is required")
	}
	if cfg.Service == nil {
		return nil, errors.New("server: memory service is required")
	}
	if cfg.MaxRequestSize <= 0 {
		cfg.MaxRequestSize = 1 * 1024 * 1024 // 1 MiB
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 3 * time.Minute
	}

	s := &Server{cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", s.withGuards(s.handleHealth))
	mux.HandleFunc("POST /v1/ask", s.withGuards(s.handleAsk))
	mux.HandleFunc("GET /v1/users/{id}/memories", s.withGuards(s.handleListMemories))
	mux.HandleFunc("POST /v1/users/{id}/memories/search", s.withGuards(s.handleSearchMemories))
	mux.HandleFunc("POST /v1/users/{id}/extract", s.withGuards(s.handleExtract))
	mux.HandleFunc("DELETE /v1/users/{id}/memories", s.withGuards(s.handleDeleteUserMemories))
	mux.HandleFunc("DELETE /v1/users/{id}/memories/{memory_id}", s.withGuards(s.handleDeleteMemory))

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Truly discard internal net/http error logs so user prompts/memories never leak to stderr.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return s, nil
}

// Handler returns the underlying http.Handler (useful for httptest).
func (s *Server) Handler() http.Handler {
	return s.httpSrv.Handler
}

// Start binds the Unix socket (0600 inside 0700 dir) or loopback TCP socket and serves requests.
func (s *Server) Start() error {
	ep := s.cfg.Endpoint
	if ep.Network == "unix" {
		parent := filepath.Dir(ep.Address)
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("server: create socket dir %q failed: %w", parent, err)
		}
		if err := os.Chmod(parent, 0o700); err != nil {
			return fmt.Errorf("server: chmod 0700 on %q failed: %w", parent, err)
		}
		_ = os.Remove(ep.Address)
	}

	ln, err := net.Listen(ep.Network, ep.Address)
	if err != nil {
		return fmt.Errorf("server: listen failed on %s://%s: %w", ep.Network, ep.Address, err)
	}

	if ep.Network == "unix" {
		if err := os.Chmod(ep.Address, 0o600); err != nil {
			_ = ln.Close()
			return fmt.Errorf("server: chmod 0600 on unix socket failed: %w", err)
		}
	}

	s.listener = ln
	err = s.httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server and cleans up any Unix socket file.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpSrv.Shutdown(ctx)
	if s.cfg.Endpoint.Network == "unix" {
		_ = os.Remove(s.cfg.Endpoint.Address)
	}
	return err
}

func (s *Server) withGuards(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")

		if s.cfg.APIToken != "" {
			auth := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(auth, prefix) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			got := strings.TrimPrefix(auth, prefix)
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.APIToken)) != 1 {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}

		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	dbOK := s.cfg.Service.PingStore(ctx) == nil
	llmOK := s.cfg.Service.PingLLM(ctx) == nil
	audit, _ := netguard.InspectNetworkIsolation()

	status := http.StatusOK
	state := "ok"
	if !dbOK || !llmOK {
		status = http.StatusServiceUnavailable
		state = "degraded"
	}

	writeJSON(w, status, map[string]any{
		"status":         state,
		"postgres":       dbOK,
		"safellm":        llmOK,
		"encryption":     "AES-256-GCM",
		"prompt_logging": "disabled",
		"zero_egress":    audit != nil && audit.ZeroEgress,
		"listen_network": s.cfg.Endpoint.Network,
	})
}

func (s *Server) handleAsk(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestSize)
	defer r.Body.Close()

	payload, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request payload invalid or exceeds size limit")
		return
	}
	defer crypto.Wipe(payload)

	var req memory.AskRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body must be valid JSON")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.RequestTimeout)
	defer cancel()

	resp, err := s.cfg.Service.Ask(ctx, req)
	if err != nil {
		if errors.Is(err, memory.ErrInvalidInput) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusBadGateway, "memory or inference backend error")
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleExtract(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestSize)
	defer r.Body.Close()

	payload, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request payload invalid or exceeds size limit")
		return
	}
	defer crypto.Wipe(payload)

	var body struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body must be valid JSON")
		return
	}
	if err := s.cfg.Service.TriggerExtract(userID, body.Message); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":  "accepted",
		"user_id": userID,
	})
}

func (s *Server) handleListMemories(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	limit := 100
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit query parameter")
			return
		}
		limit = parsed
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	items, err := s.cfg.Service.ListMemories(ctx, userID, limit)
	if err != nil {
		if errors.Is(err, memory.ErrInvalidInput) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed retrieving user memories")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":  userID,
		"count":    len(items),
		"memories": items,
	})
}

func (s *Server) handleSearchMemories(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestSize)
	defer r.Body.Close()

	payload, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request payload invalid or exceeds size limit")
		return
	}
	defer crypto.Wipe(payload)

	var body struct {
		Query string `json:"query"`
		TopK  int    `json:"top_k"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body must be valid JSON")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	items, err := s.cfg.Service.SearchMemories(ctx, userID, body.Query, body.TopK)
	if err != nil {
		if errors.Is(err, memory.ErrInvalidInput) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed searching user memories")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":  userID,
		"count":    len(items),
		"memories": items,
	})
}

func (s *Server) handleDeleteUserMemories(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.DeleteUserMemories(ctx, userID)
	if err != nil {
		if errors.Is(err, memory.ErrInvalidInput) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed deleting user memories")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": userID,
		"deleted": deleted,
	})
}

func (s *Server) handleDeleteMemory(w http.ResponseWriter, r *http.Request) {
	userID := r.PathValue("id")
	memID, err := strconv.ParseInt(r.PathValue("memory_id"), 10, 64)
	if err != nil || memID <= 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid memory_id")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	deleted, err := s.cfg.Service.DeleteMemory(ctx, userID, memID)
	if err != nil {
		if errors.Is(err, memory.ErrInvalidInput) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed deleting memory")
		return
	}
	if deleted == 0 {
		writeJSONError(w, http.StatusNotFound, "memory not found")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":   userID,
		"memory_id": memID,
		"deleted":   deleted,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"error": map[string]any{
			"message": msg,
			"code":    code,
		},
	})
}

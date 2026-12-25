package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"safellm-memory/internal/crypto"
	"safellm-memory/internal/embed"
	"safellm-memory/internal/netguard"
)

// Memory represents a decrypted persistent fact belonging strictly to a single user.
type Memory struct {
	ID        int64     `json:"id"`
	UserID    string    `json:"user_id"`
	Category  string    `json:"category"`
	Fact      string    `json:"fact"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Store defines user-isolated persistent memory storage operations.
type Store interface {
	UpsertMemory(ctx context.Context, userID, category, fact string) (int64, error)
	SearchMemories(ctx context.Context, userID, query string, topK int) ([]Memory, error)
	ListMemories(ctx context.Context, userID string, limit int) ([]Memory, error)
	DeleteUserMemories(ctx context.Context, userID string) (int64, error)
	DeleteMemory(ctx context.Context, userID string, memoryID int64) (int64, error)
	Ping(ctx context.Context) error
	Close()
}

// PostgresStore stores AES-256-GCM encrypted user memories with pgvector embeddings.
type PostgresStore struct {
	pool   *pgxpool.Pool
	cipher *crypto.Cipher
}

// NewPostgresStore connects to the internal PostgreSQL+pgvector instance using a
// private-IP-only dialer so connections can never leave the local/internal network.
func NewPostgresStore(ctx context.Context, dsn string, c *crypto.Cipher) (*PostgresStore, error) {
	if c == nil {
		return nil, errors.New("store: cipher is required")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: invalid database DSN: %w", err)
	}
	cfg.MaxConns = 16
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.ConnConfig.DialFunc = netguard.PrivateOnlyDialContext

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: pool creation failed: %w", err)
	}

	s := &PostgresStore{
		pool:   pool,
		cipher: c,
	}
	if err := s.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: database ping failed: %w", err)
	}
	if err := s.EnsureSchema(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: schema initialization failed: %w", err)
	}
	return s, nil
}

// EnsureSchema idempotently initializes pgvector and the user_memories table.
func (s *PostgresStore) EnsureSchema(ctx context.Context) error {
	const ddl = `
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS user_memories (
    id          BIGSERIAL PRIMARY KEY,
    user_id     TEXT        NOT NULL,
    fact_hash   TEXT        NOT NULL,
    category    TEXT        NOT NULL DEFAULT 'general',
    ciphertext  BYTEA       NOT NULL,
    nonce       BYTEA       NOT NULL,
    embedding   vector(256) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_user_memories_user_fact UNIQUE (user_id, fact_hash)
);

CREATE INDEX IF NOT EXISTS idx_user_memories_user_updated
    ON user_memories (user_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_user_memories_embedding_hnsw
    ON user_memories USING hnsw (embedding vector_cosine_ops);
`
	_, err := s.pool.Exec(ctx, ddl)
	return err
}

// Ping verifies PostgreSQL connectivity.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Close closes the underlying connection pool.
func (s *PostgresStore) Close() {
	s.pool.Close()
}

// UpsertMemory encrypts a user fact with AES-256-GCM (AAD = userID), computes a local
// 256-dim vector embedding and per-user HMAC hash, and upserts it into user_memories.
func (s *PostgresStore) UpsertMemory(ctx context.Context, userID, category, fact string) (int64, error) {
	if userID == "" {
		return 0, errors.New("store: userID is required")
	}
	if fact == "" {
		return 0, errors.New("store: fact cannot be empty")
	}
	if category == "" {
		category = "general"
	}

	ct, nonce, err := s.cipher.Encrypt(userID, fact)
	if err != nil {
		return 0, err
	}
	factHash := s.cipher.FactHash(userID, fact)
	vecLit := embed.VectorLiteral(embed.LocalEmbed(fact))

	const q = `
INSERT INTO user_memories (user_id, fact_hash, category, ciphertext, nonce, embedding, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6::vector, NOW(), NOW())
ON CONFLICT (user_id, fact_hash)
DO UPDATE SET
    category   = EXCLUDED.category,
    ciphertext = EXCLUDED.ciphertext,
    nonce      = EXCLUDED.nonce,
    embedding  = EXCLUDED.embedding,
    updated_at = NOW()
RETURNING id
`
	var id int64
	err = s.pool.QueryRow(ctx, q, userID, factHash, category, ct, nonce, vecLit).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("store: upsert memory failed: %w", err)
	}
	return id, nil
}

// SearchMemories retrieves up to topK memories strictly scoped to userID,
// ordered by pgvector cosine similarity to the query and recency.
func (s *PostgresStore) SearchMemories(ctx context.Context, userID, query string, topK int) ([]Memory, error) {
	if userID == "" {
		return nil, errors.New("store: userID is required")
	}
	if topK <= 0 {
		topK = 8
	}
	if topK > 50 {
		topK = 50
	}

	vecLit := embed.VectorLiteral(embed.LocalEmbed(query))

	const q = `
SELECT id, category, ciphertext, nonce, created_at, updated_at
FROM user_memories
WHERE user_id = $1
ORDER BY embedding <=> $2::vector ASC, updated_at DESC
LIMIT $3
`
	rows, err := s.pool.Query(ctx, q, userID, vecLit, topK)
	if err != nil {
		return nil, fmt.Errorf("store: search memories failed: %w", err)
	}
	defer rows.Close()

	var result []Memory
	for rows.Next() {
		var (
			id        int64
			category  string
			ct        []byte
			nonce     []byte
			createdAt time.Time
			updatedAt time.Time
		)
		if err := rows.Scan(&id, &category, &ct, &nonce, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("store: scan memory row failed: %w", err)
		}
		fact, err := s.cipher.Decrypt(userID, ct, nonce)
		if err != nil {
			return nil, fmt.Errorf("store: decrypt memory id=%d failed: %w", id, err)
		}
		result = append(result, Memory{
			ID:        id,
			UserID:    userID,
			Category:  category,
			Fact:      fact,
			CreatedAt: createdAt,
			UpdatedAt: updatedAt,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate memories failed: %w", err)
	}
	return result, nil
}

// ListMemories returns all decrypted memories for userID ordered by most recently updated.
func (s *PostgresStore) ListMemories(ctx context.Context, userID string, limit int) ([]Memory, error) {
	if userID == "" {
		return nil, errors.New("store: userID is required")
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}

	const q = `
SELECT id, category, ciphertext, nonce, created_at, updated_at
FROM user_memories
WHERE user_id = $1
ORDER BY updated_at DESC, id DESC
LIMIT $2
`
	rows, err := s.pool.Query(ctx, q, userID, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list memories failed: %w", err)
	}
	defer rows.Close()

	result := make([]Memory, 0)
	for rows.Next() {
		var (
			id        int64
			category  string
			ct        []byte
			nonce     []byte
			createdAt time.Time
			updatedAt time.Time
		)
		if err := rows.Scan(&id, &category, &ct, &nonce, &createdAt, &updatedAt); err != nil {
			return nil, fmt.Errorf("store: scan memory row failed: %w", err)
		}
		fact, err := s.cipher.Decrypt(userID, ct, nonce)
		if err != nil {
			return nil, fmt.Errorf("store: decrypt memory id=%d failed: %w", id, err)
		}
		result = append(result, Memory{
			ID:        id,
			UserID:    userID,
			Category:  category,
			Fact:      fact,
			CreatedAt: createdAt,
			UpdatedAt: updatedAt,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate memories failed: %w", err)
	}
	return result, nil
}

// DeleteUserMemories deletes all memories belonging to userID and returns the deleted count.
func (s *PostgresStore) DeleteUserMemories(ctx context.Context, userID string) (int64, error) {
	if userID == "" {
		return 0, errors.New("store: userID is required")
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM user_memories WHERE user_id = $1`, userID)
	if err != nil {
		return 0, fmt.Errorf("store: delete user memories failed: %w", err)
	}
	return tag.RowsAffected(), nil
}

// DeleteMemory deletes a single memory row only if it belongs to userID.
func (s *PostgresStore) DeleteMemory(ctx context.Context, userID string, memoryID int64) (int64, error) {
	if userID == "" {
		return 0, errors.New("store: userID is required")
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM user_memories WHERE id = $1 AND user_id = $2`, memoryID, userID)
	if err != nil {
		return 0, fmt.Errorf("store: delete memory failed: %w", err)
	}
	return tag.RowsAffected(), nil
}

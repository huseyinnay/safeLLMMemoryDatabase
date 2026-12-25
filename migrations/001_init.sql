-- Zero-Egress User Memory Database Schema (PostgreSQL + pgvector)
-- Plaintext user facts are NEVER stored in the database.
-- Each fact is encrypted with AES-256-GCM (AAD bound to user_id) and deduplicated via keyed HMAC-SHA256.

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

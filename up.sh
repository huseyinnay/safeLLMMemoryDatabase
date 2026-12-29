#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="$ROOT_DIR/secrets"
export SAFELLM_DIR="${SAFELLM_DIR:-$(cd "$ROOT_DIR/../safeLLMEngine" && pwd)}"
SAFELLM_TOKEN="$SAFELLM_DIR/deploy/api.token"

if [ ! -f "$SAFELLM_TOKEN" ]; then
  echo "[safeLLMMemory] HATA: safeLLMEngine API token bulunamadı: $SAFELLM_TOKEN" >&2
  echo "[safeLLMMemory] Önce safeLLMEngine servisini başlatın (./deploy/up.sh)." >&2
  exit 1
fi

export MEMORY_UID="$(id -u)"
export MEMORY_GID="$(id -g)"

mkdir -p "$ROOT_DIR/run/api" "$SECRETS_DIR"
chmod 700 "$ROOT_DIR/run/api" "$SECRETS_DIR"

umask 077

if [ ! -f "$SECRETS_DIR/db_password.txt" ]; then
  openssl rand -hex 32 > "$SECRETS_DIR/db_password.txt"
  chmod 600 "$SECRETS_DIR/db_password.txt"
  echo "[safeLLMMemory] Yeni PostgreSQL parolası oluşturuldu (0600): $SECRETS_DIR/db_password.txt"
fi

if [ ! -f "$SECRETS_DIR/memory_enc.key" ]; then
  openssl rand -hex 32 > "$SECRETS_DIR/memory_enc.key"
  chmod 600 "$SECRETS_DIR/memory_enc.key"
  echo "[safeLLMMemory] Yeni AES-256-GCM şifreleme anahtarı oluşturuldu (0600): $SECRETS_DIR/memory_enc.key"
fi

if [ ! -f "$SECRETS_DIR/memory_api.token" ]; then
  openssl rand -hex 32 > "$SECRETS_DIR/memory_api.token"
  chmod 600 "$SECRETS_DIR/memory_api.token"
  echo "[safeLLMMemory] Yeni Hafıza API Bearer token oluşturuldu (0600): $SECRETS_DIR/memory_api.token"
fi

echo "[safeLLMMemory] Zero-egress (internal: true) PostgreSQL+pgvector + Go hafıza servisi başlatılıyor..."
exec docker compose -f "$ROOT_DIR/docker-compose.yml" up -d --build "$@"

# safeLLMMemoryDatabase — Sıfır-Dış-Ağ (Zero-Egress) Kalıcı Kişi Hafızası Servisi

`safeLLMMemoryDatabase`, yerel `safeLLMEngine` servisi (`../safeLLMEngine/run/api/api.sock`) ile çalışan, kullanıcı bazlı izole ve **AES-256-GCM** şifreli kalıcı kişi hafızası (`user_memories`) sunan sıfır-dış-ağ Go servisidir.

> Not: Bu servis yalnızca **kalıcı kişi hafızası** (`user_memories`) katmanını içerir; sohbet geçmişi ayrı bir servis/klasörde yönetilecektir.

## Güvenlik ve Gizlilik Mimarisi

1. **Sıfır-Dış-Ağ (`internal: true`)**: Hem `postgres` (`pgvector/pgvector:pg17`) hem `memory-service` (`FROM scratch`) yalnızca `internal: true` Docker köprü ağında çalışır; dış internete yönlendirme (default route) yoktur ve hosta hiçbir TCP portu açılmaz.
2. **Docker Secrets**: PostgreSQL parolası (`db_password`), AES-256-GCM anahtarı (`memory_enc_key`), hafıza API token'ı (`memory_api_token`) ve `safeLLMEngine` token'ı (`safellm_api_token`) dosya tabanlı Docker Secrets (`/run/secrets/...`) üzerinden okunur.
3. **AES-256-GCM + Kriptografik Kullanıcı İzolasyonu**:
   - Veritabanında açık metin (plaintext) kullanıcı bilgisi asla saklanmaz.
   - Her hafıza kaydı rastgele 96-bit nonce ile şifrelenir ve **`user_id` değeri AAD (Additional Authenticated Data)** olarak bağlanır; bir kaydın başka bir `user_id` ile çözülmesi kriptografik olarak imkansızdır.
   - Tekilleştirme (dedup) için domain-ayrımlı anahtarlı `HMAC-SHA256(user_id, normalized_fact)` kullanılır.
4. **Süreç & Ağ Sertleştirmesi**:
   - `http.DefaultTransport` kapatılır, PostgreSQL bağlantıları yalnızca loopback/RFC1918 özel IP'lere kısıtlanır (`PrivateOnlyDialContext`).
   - `RLIMIT_CORE=0` ve `PR_SET_DUMPABLE=0` ile bellek dökümü ve `ptrace` engellenir; prompt veya çözülmüş hafıza loglanmaz.

## Başlatma

Önce `safeLLMEngine` servisinin çalıştığından emin olun, ardından:

```bash
chmod +x ./up.sh
./up.sh
```

`up.sh`, eksikse `./secrets/` altında `0600` izinli 256-bit gizli anahtarları otomatik oluşturur ve servisi `./run/api/memory.sock` üzerinde ayağa kaldırır.

## API Kullanımı

### 1. Sağlık Kontrolü (`GET /v1/health`)
```bash
curl --unix-socket ./run/api/memory.sock \
  -H "Authorization: Bearer $(cat ./secrets/memory_api.token)" \
  http://localhost/v1/health
```

### 2. Hafızalı Soru-Cevap + Arka Planda Otomatik Bilgi Çıkarımı (`POST /v1/ask`)
```bash
curl --unix-socket ./run/api/memory.sock \
  -H "Authorization: Bearer $(cat ./secrets/memory_api.token)" \
  -H "Content-Type: application/json" \
  http://localhost/v1/ask \
  -d '{
    "user_id": "ali",
    "question": "Merhaba, ben Ali. İstanbul'\''da Go backend geliştirici olarak çalışıyorum. Bana kısa bir merhaba de."
  }'
```

### 3. Kullanıcının Hafızalarını Listeleme (`GET /v1/users/{id}/memories`)
```bash
curl --unix-socket ./run/api/memory.sock \
  -H "Authorization: Bearer $(cat ./secrets/memory_api.token)" \
  http://localhost/v1/users/ali/memories
```

### 3b. `pgvector` ile Sorguya En Yakın Hafızaları Arama (`POST /v1/users/{id}/memories/search`)
```bash
curl --unix-socket ./run/api/memory.sock \
  -H "Authorization: Bearer $(cat ./secrets/memory_api.token)" \
  -H "Content-Type: application/json" \
  http://localhost/v1/users/ali/memories/search \
  -d '{"query":"Sabah kahve mi çay mı severim?","top_k":5}'
```

### 4. Kullanıcının Tüm Hafızasını Silme (`DELETE /v1/users/{id}/memories`)
```bash
curl -X DELETE --unix-socket ./run/api/memory.sock \
  -H "Authorization: Bearer $(cat ./secrets/memory_api.token)" \
  http://localhost/v1/users/ali/memories
```

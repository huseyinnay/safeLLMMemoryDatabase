package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"safellm-memory/internal/safellm"
	"safellm-memory/internal/store"
)

// ExtractedFact represents a single durable personal fact extracted from a user message.
// ReplacesID is set when the new fact contradicts or updates an existing memory row.
type ExtractedFact struct {
	Fact       string `json:"fact"`
	Category   string `json:"category"`
	ReplacesID int64  `json:"replaces_id,omitempty"`
}

const extractionSystemPrompt = `Sen bir kişi hafızası çıkarım motorusun.
Görevin, kullanıcının mesajında AÇIKÇA belirttiği TÜM kalıcı kişisel bilgileri (isim, yaşadığı şehir/ülke, meslek, kullandığı teknolojiler, tercihler, hobiler, hedefler vb.) ayrı ayrı kısa gerçekler halinde çıkarmaktır.

Kurallar:
1. Yalnızca geçerli bir JSON dizisi döndür: [{"fact":"...","category":"profile|preference|work|goal|general","replaces_id":0}]
2. Tek cümlede birden fazla bilgi varsa HER BİRİNİ ayrı nesne olarak çıkar.
3. Yeni bilgi mevcut hafızadaki bir kayıtla çelişiyorsa veya onu güncelliyorsa, o kaydın id değerini "replaces_id" alanına yaz; çelişki yoksa "replaces_id" alanını yazma veya 0 yap.
4. Mesaj sadece bir soruysa, selamlaşmaysa veya kalıcı kişisel bilgi içermiyorsa boş dizi döndür: []
5. Varsayım yapma, uydurma, yorum veya açıklama ekleme. Sadece JSON dizisi döndür.

Örnek 1 (çoklu bilgi):
Kullanıcı mesajı: "Merhaba, benim adım Ali. İstanbul'da Go backend geliştirici olarak çalışıyorum ve filtre kahve seviyorum."
Çıktı:
[{"fact":"Adı Ali","category":"profile"},{"fact":"İstanbul'da yaşıyor","category":"profile"},{"fact":"Go backend geliştiricisi","category":"work"},{"fact":"Filtre kahve seviyor","category":"preference"}]

Örnek 2 (çelişen bilgi güncellemesi):
Mevcut hafıza:
- [id=12] İstanbul'da yaşıyor
Kullanıcı mesajı: "Artık İzmir'de yaşıyorum."
Çıktı:
[{"fact":"İzmir'de yaşıyor","category":"profile","replaces_id":12}]

Örnek 3 (kişisel bilgi yok):
Kullanıcı mesajı: "PostgreSQL'de index nasıl çalışır?"
Çıktı:
[]`

var allowedCategories = map[string]bool{
	"profile":    true,
	"preference": true,
	"work":       true,
	"goal":       true,
	"general":    true,
}

var ignoredFacts = map[string]bool{
	"merhaba": true,
	"selam":   true,
	"teşekkür": true,
	"teşekkürler": true,
	"hello":   true,
	"hi":      true,
}

// ExtractFacts asks safeLLMEngine to extract durable personal facts from the user's message,
// optionally identifying existing memory IDs that are superseded by conflicting updates.
func ExtractFacts(ctx context.Context, llm safellm.Client, userMessage string, existing []store.Memory) ([]ExtractedFact, error) {
	var userPrompt strings.Builder
	if len(existing) > 0 {
		userPrompt.WriteString("Mevcut hafıza:\n")
		for _, m := range existing {
			fmt.Fprintf(&userPrompt, "- [id=%d] %s\n", m.ID, m.Fact)
		}
		userPrompt.WriteByte('\n')
	}
	userPrompt.WriteString("Kullanıcı mesajı: ")
	userPrompt.WriteString(userMessage)

	resp, err := llm.Chat(ctx, safellm.ChatRequest{
		Messages: []safellm.Message{
			{Role: "system", Content: extractionSystemPrompt},
			{Role: "user", Content: userPrompt.String()},
		},
		Temperature: 0.0,
		MaxTokens:   512,
		Stream:      false,
	})
	if err != nil {
		return nil, err
	}
	return ParseExtractedFacts(resp.Content), nil
}

// ParseExtractedFacts resiliently parses a JSON array of facts from LLM output,
// tolerating markdown code fences or stray surrounding text.
func ParseExtractedFacts(raw string) []ExtractedFact {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return nil
	}

	// Strip optional ```json ... ``` fences
	if strings.HasPrefix(cleaned, "```") {
		if idx := strings.Index(cleaned, "\n"); idx != -1 {
			cleaned = cleaned[idx+1:]
		}
		if end := strings.LastIndex(cleaned, "```"); end != -1 {
			cleaned = cleaned[:end]
		}
		cleaned = strings.TrimSpace(cleaned)
	}

	// Locate JSON array boundaries if the model added any prose
	start := strings.IndexByte(cleaned, '[')
	end := strings.LastIndexByte(cleaned, ']')
	if start == -1 || end == -1 || end <= start {
		return nil
	}
	slice := cleaned[start : end+1]

	var parsed []ExtractedFact
	if err := json.Unmarshal([]byte(slice), &parsed); err != nil {
		// Fallback: handle plain string array ["Kullanıcı Go geliştiricisidir"]
		var plain []string
		if err2 := json.Unmarshal([]byte(slice), &plain); err2 != nil {
			return nil
		}
		for _, s := range plain {
			parsed = append(parsed, ExtractedFact{Fact: s, Category: "general"})
		}
	}

	out := make([]ExtractedFact, 0, len(parsed))
	seen := make(map[string]struct{}, len(parsed))
	for _, item := range parsed {
		fact := strings.TrimSpace(item.Fact)
		if len(fact) < 3 || len(fact) > 300 {
			continue
		}
		normKey := strings.ToLower(fact)
		if ignoredFacts[normKey] {
			continue
		}
		if _, dup := seen[normKey]; dup {
			continue
		}
		seen[normKey] = struct{}{}

		cat := strings.ToLower(strings.TrimSpace(item.Category))
		if !allowedCategories[cat] {
			cat = "general"
		}
		replacesID := item.ReplacesID
		if replacesID < 0 {
			replacesID = 0
		}
		out = append(out, ExtractedFact{
			Fact:       fact,
			Category:   cat,
			ReplacesID: replacesID,
		})
		if len(out) >= 12 {
			break
		}
	}
	return out
}

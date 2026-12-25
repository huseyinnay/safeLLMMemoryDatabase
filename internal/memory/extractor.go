package memory

import (
	"context"
	"encoding/json"
	"strings"

	"safellm-memory/internal/safellm"
)

// ExtractedFact represents a single durable personal fact extracted from a user message.
type ExtractedFact struct {
	Fact     string `json:"fact"`
	Category string `json:"category"`
}

const extractionSystemPrompt = `Sen bir kişi hafızası çıkarım motorusun.
Görevin, kullanıcının mesajında AÇIKÇA belirttiği kalıcı kişisel bilgileri (isim, meslek, yaşadığı yer, tercihler, hobiler, hedefler, kullandığı teknolojiler, ekip/proje bilgisi vb.) kısa ve tekil gerçekler halinde çıkarmaktır.

Kurallar:
1. Yalnızca geçerli bir JSON dizisi döndür: [{"fact": "...", "category": "profile|preference|work|goal|general"}]
2. Mesaj sadece bir soruysa veya kalıcı kişisel bilgi içermiyorsa kesinlikle boş dizi döndür: []
3. Varsayım yapma, uydurma, yorum veya açıklama ekleme. Sadece JSON döndür.
4. Her "fact" kısa (en fazla 160 karakter), net ve üçüncü tekil şahıs veya doğrudan bilgi formatında olsun.`

var allowedCategories = map[string]bool{
	"profile":    true,
	"preference": true,
	"work":       true,
	"goal":       true,
	"general":    true,
}

// ExtractFacts asks safeLLm to extract durable personal facts from the user's message.
func ExtractFacts(ctx context.Context, llm safellm.Client, userMessage string) ([]ExtractedFact, error) {
	resp, err := llm.Chat(ctx, safellm.ChatRequest{
		Messages: []safellm.Message{
			{Role: "system", Content: extractionSystemPrompt},
			{Role: "user", Content: userMessage},
		},
		Temperature: 0.0,
		MaxTokens:   256,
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
		if _, dup := seen[normKey]; dup {
			continue
		}
		seen[normKey] = struct{}{}

		cat := strings.ToLower(strings.TrimSpace(item.Category))
		if !allowedCategories[cat] {
			cat = "general"
		}
		out = append(out, ExtractedFact{
			Fact:     fact,
			Category: cat,
		})
		if len(out) >= 10 {
			break
		}
	}
	return out
}

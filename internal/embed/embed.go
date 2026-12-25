package embed

import (
	"fmt"
	"hash/fnv"
	"math"
	"strings"
	"unicode"
)

// Dim is the fixed vector dimension stored in PostgreSQL pgvector (vector(256)).
const Dim = 256

// LocalEmbed computes a deterministic, zero-egress, L2-normalized 256-dimensional embedding
// using signed feature hashing over word unigrams, word bigrams, and character 3-grams.
// Supports Turkish and Unicode text without external models or network calls.
func LocalEmbed(text string) []float32 {
	vec := make([]float32, Dim)
	words := tokenize(text)
	if len(words) == 0 {
		return vec
	}

	// Word unigrams (higher weight for exact lexical match)
	for _, w := range words {
		addFeature(vec, "w:"+w, 2.0)
		// Character 3-grams for morphological/Turkish suffix resilience (e.g., "çalışıyorum" ~ "çalışıyor")
		runes := []rune(w)
		if len(runes) >= 3 {
			padded := append([]rune{'^'}, append(runes, '$')...)
			for i := 0; i <= len(padded)-3; i++ {
				addFeature(vec, "c:"+string(padded[i:i+3]), 0.7)
			}
		}
	}

	// Word bigrams for phrase context
	for i := 0; i < len(words)-1; i++ {
		addFeature(vec, "b:"+words[i]+"_"+words[i+1], 1.5)
	}

	// L2 normalize so pgvector cosine distance (<=>) is well-behaved
	var sumSq float64
	for _, v := range vec {
		sumSq += float64(v) * float64(v)
	}
	if sumSq > 0 {
		inv := float32(1.0 / math.Sqrt(sumSq))
		for i := range vec {
			vec[i] *= inv
		}
	}
	return vec
}

// VectorLiteral formats a float32 slice into PostgreSQL pgvector text format: "[0.1,0.2,...]".
func VectorLiteral(vec []float32) string {
	var sb strings.Builder
	sb.Grow(len(vec) * 10)
	sb.WriteByte('[')
	for i, v := range vec {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%.6f", v)
	}
	sb.WriteByte(']')
	return sb.String()
}

func addFeature(vec []float32, feature string, weight float32) {
	h := fnv.New64a()
	_, _ = h.Write([]byte(feature))
	sum := h.Sum64()
	idx := int(sum % uint64(Dim))
	// Use an upper bit for signed hashing to reduce collision bias
	if (sum>>63)&1 == 0 {
		vec[idx] += weight
	} else {
		vec[idx] -= weight
	}
}

func tokenize(text string) []string {
	lower := strings.ToLowerSpecial(unicode.TurkishCase, text)
	var words []string
	var cur []rune
	for _, r := range lower {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur = append(cur, r)
		} else if len(cur) > 0 {
			words = append(words, string(cur))
			cur = cur[:0]
		}
	}
	if len(cur) > 0 {
		words = append(words, string(cur))
	}
	return words
}

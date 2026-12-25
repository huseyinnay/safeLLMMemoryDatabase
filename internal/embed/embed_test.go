package embed

import (
	"math"
	"strings"
	"testing"
)

func cosine(a, b []float32) float64 {
	var dot float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
	}
	return dot
}

func TestLocalEmbedNormalizedAndSemanticOverlap(t *testing.T) {
	v1 := LocalEmbed("İstanbul'da Go backend geliştirici olarak çalışıyorum")
	v2 := LocalEmbed("Go backend geliştirici nerede çalışıyor")
	v3 := LocalEmbed("Kediler süt içmeyi sever")

	if len(v1) != Dim {
		t.Fatalf("got dim %d, want %d", len(v1), Dim)
	}

	var norm float64
	for _, x := range v1 {
		norm += float64(x) * float64(x)
	}
	if math.Abs(math.Sqrt(norm)-1.0) > 1e-4 {
		t.Fatalf("expected L2 norm ~1.0, got %f", math.Sqrt(norm))
	}

	simRelated := cosine(v1, v2)
	simUnrelated := cosine(v1, v3)
	if simRelated <= simUnrelated {
		t.Fatalf("expected related similarity (%f) > unrelated similarity (%f)", simRelated, simUnrelated)
	}

	lit := VectorLiteral(v1)
	if !strings.HasPrefix(lit, "[") || !strings.HasSuffix(lit, "]") {
		t.Fatalf("invalid pgvector literal: %q", lit[:20])
	}
	if strings.Count(lit, ",") != Dim-1 {
		t.Fatalf("expected %d commas in literal, got %d", Dim-1, strings.Count(lit, ","))
	}
}

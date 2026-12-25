package netguard

import (
	"errors"
	"net/http"
	"testing"
)

func TestValidateLocalEndpoint(t *testing.T) {
	valid := []string{
		"unix:///tmp/memory.sock",
		"/tmp/memory.sock",
		"127.0.0.1:8090",
		"[::1]:8090",
	}
	for _, ep := range valid {
		if _, err := ValidateLocalEndpoint(ep); err != nil {
			t.Errorf("expected %q to be valid, got error: %v", ep, err)
		}
	}

	invalid := []string{
		"",
		"0.0.0.0:8090",
		"[::]:8090",
		"192.168.1.10:8090",
		"localhost:8090",
		"127.0.0.1:0",
	}
	for _, ep := range invalid {
		if _, err := ValidateLocalEndpoint(ep); err == nil {
			t.Errorf("expected %q to be rejected", ep)
		}
	}
}

func TestLockdownGoRuntimeBlocksDefaultHTTP(t *testing.T) {
	LockdownGoRuntime()
	_, err := http.DefaultClient.Get("https://example.com")
	if err == nil {
		t.Fatal("expected default HTTP client to be blocked")
	}
	if !errors.Is(err, ErrEgressBlocked) {
		t.Fatalf("expected ErrEgressBlocked, got: %v", err)
	}
}

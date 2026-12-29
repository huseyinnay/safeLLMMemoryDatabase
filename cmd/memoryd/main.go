package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"safellm-memory/internal/crypto"
	"safellm-memory/internal/memory"
	"safellm-memory/internal/netguard"
	"safellm-memory/internal/safellm"
	"safellm-memory/internal/server"
	"safellm-memory/internal/store"
)

func main() {
	// Capture optional fallback API token env var and immediately remove it from process env.
	apiTokenEnv := strings.TrimSpace(os.Getenv("MEMORY_API_TOKEN"))
	_ = os.Unsetenv("MEMORY_API_TOKEN")

	// 1. Immediately lock down Go runtime (disable default HTTP transport, scrub env vars)
	// and fail-closed on process core dumps / ptrace / privilege escalation lock.
	netguard.LockdownGoRuntime()
	if err := netguard.LockdownProcessMemory(); err != nil {
		fatal("process memory lockdown failed: %v", err)
	}

	var (
		listenAddr          = flag.String("listen", envOr("MEMORY_LISTEN", "unix:///run/memory-api/memory.sock"), "Local listen address (unix:///path.sock or 127.0.0.1:port)")
		apiTokenFile        = flag.String("api-token-file", envOr("MEMORY_API_TOKEN_FILE", ""), "Path to Bearer token file for memory API auth")
		encKeyFile          = flag.String("enc-key-file", envOr("MEMORY_ENC_KEY_FILE", "/run/secrets/memory_enc_key"), "Path to 256-bit AES-GCM encryption key file")
		safeLLMSocket       = flag.String("safellm-socket", envOr("SAFELLM_SOCKET", "/run/safellm-api/api.sock"), "Path to safeLLMEngine Unix domain socket")
		safeLLMTokenFile    = flag.String("safellm-token-file", envOr("SAFELLM_TOKEN_FILE", "/run/secrets/safellm_api_token"), "Path to safeLLMEngine Bearer token file")
		dbHost              = flag.String("db-host", envOr("DB_HOST", "postgres"), "Internal PostgreSQL host")
		dbPort              = flag.String("db-port", envOr("DB_PORT", "5432"), "Internal PostgreSQL port")
		dbUser              = flag.String("db-user", envOr("DB_USER", "memory_user"), "PostgreSQL username")
		dbName              = flag.String("db-name", envOr("DB_NAME", "memory_db"), "PostgreSQL database name")
		dbPasswordFile      = flag.String("db-password-file", envOr("DB_PASSWORD_FILE", "/run/secrets/db_password"), "Path to PostgreSQL password secret file")
		requireZeroEgress   = flag.Bool("require-zero-egress", envBool("REQUIRE_ZERO_EGRESS", true), "Refuse to start if a default outbound route exists in /proc/net/route")
		defaultTopK         = flag.Int("top-k", 8, "Default number of memories retrieved per /v1/ask")
		extractionTimeout   = flag.Duration("extraction-timeout", 45*time.Second, "Timeout for background personal fact extraction")
		maxExtractionWorker = flag.Int("max-extraction-workers", 4, "Maximum concurrent background extraction jobs")
	)
	flag.Parse()

	if *requireZeroEgress {
		audit, err := netguard.InspectNetworkIsolation()
		if err != nil {
			fatal("zero-egress route audit failed: %v", err)
		}
		if !audit.ZeroEgress {
			fatal("refusing to start: default outbound route detected (zero-egress policy violated); run inside internal:true network or pass --require-zero-egress=false for local dev")
		}
	}

	endpoint, err := netguard.ValidateLocalEndpoint(*listenAddr)
	if err != nil {
		fatal("invalid --listen endpoint: %v", err)
	}

	// Load AES-256-GCM encryption key from secret file
	encKey, err := crypto.LoadKeyFromFile(*encKeyFile)
	if err != nil {
		fatal("failed loading AES-256-GCM key: %v", err)
	}
	cipher, err := crypto.New(encKey)
	crypto.Wipe(encKey)
	if err != nil {
		fatal("failed initializing AES-256-GCM cipher: %v", err)
	}

	// Load PostgreSQL password from Docker secret
	dbPass, err := readSecretFile(*dbPasswordFile)
	if err != nil {
		fatal("failed loading PostgreSQL password secret: %v", err)
	}
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
		url.QueryEscape(*dbUser),
		url.QueryEscape(dbPass),
		*dbHost,
		*dbPort,
		url.PathEscape(*dbName),
	)

	// Load safeLLMEngine Bearer token
	safeLLMToken, err := safellm.LoadTokenFromFile(*safeLLMTokenFile)
	if err != nil {
		fatal("failed loading safeLLMEngine API token: %v", err)
	}
	llmClient, err := safellm.NewUnixClient(*safeLLMSocket, safeLLMToken, 3*time.Minute)
	if err != nil {
		fatal("failed initializing safeLLMEngine client: %v", err)
	}

	// Load optional memory API Bearer token
	var apiToken string
	if *apiTokenFile != "" {
		apiToken, err = readSecretFile(*apiTokenFile)
		if err != nil {
			fatal("failed loading memory API token: %v", err)
		}
	} else if apiTokenEnv != "" {
		apiToken = apiTokenEnv
	}

	// Connect to PostgreSQL with startup retry loop (handles container boot races cleanly)
	pgStore, err := connectPostgresWithRetry(dsn, cipher, 30*time.Second)
	if err != nil {
		fatal("failed connecting to internal PostgreSQL: %v", err)
	}
	defer pgStore.Close()

	memSvc, err := memory.NewService(memory.Config{
		Store:             pgStore,
		LLM:               llmClient,
		DefaultTopK:       *defaultTopK,
		ExtractionTimeout: *extractionTimeout,
		MaxConcurrentJobs: *maxExtractionWorker,
	})
	if err != nil {
		fatal("failed initializing memory service: %v", err)
	}

	srv, err := server.New(server.Config{
		Endpoint: endpoint,
		Service:  memSvc,
		APIToken: apiToken,
	})
	if err != nil {
		fatal("failed initializing HTTP server: %v", err)
	}

	// Graceful shutdown on SIGINT / SIGTERM
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "[memoryd] started | listen=%s://%s | encryption=AES-256-GCM | prompt_logging=DISABLED | zero_egress=%v\n",
			endpoint.Network, endpoint.Address, *requireZeroEgress)
		errCh <- srv.Start()
	}()

	select {
	case err := <-errCh:
		if err != nil {
			fatal("server exited with error: %v", err)
		}
	case sig := <-sigCh:
		fmt.Fprintf(os.Stderr, "[memoryd] received signal %s; shutting down gracefully...\n", sig)
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		memSvc.WaitBackground(shutCtx)
	}
}

func connectPostgresWithRetry(dsn string, c *crypto.Cipher, maxWait time.Duration) (*store.PostgresStore, error) {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, err := store.NewPostgresStore(ctx, dsn, c)
		cancel()
		if err == nil {
			return st, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(1 * time.Second)
	}
}

func readSecretFile(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve secret file %q failed: %w", path, err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat secret file %q failed: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("secret file %q must be a regular file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("insecure permissions %#o on secret file %q (must be 0600 or 0400)", st.Mode().Perm(), path)
	}
	if st.Size() > 4096 {
		return "", fmt.Errorf("secret file %q unexpectedly large (%d bytes)", path, st.Size())
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return "", err
	}
	defer crypto.Wipe(raw)
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", fmt.Errorf("secret file %q is empty", path)
	}
	return val, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	default:
		return fallback
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[memoryd] FATAL: "+format+"\n", args...)
	os.Exit(1)
}

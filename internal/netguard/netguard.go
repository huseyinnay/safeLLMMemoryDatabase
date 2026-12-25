package netguard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrEgressBlocked is returned whenever code attempts a prohibited outbound network connection.
var ErrEgressBlocked = errors.New("netguard: outbound network access is strictly prohibited (zero-egress policy)")

// EndpointSpec describes a validated local-only listener address.
type EndpointSpec struct {
	Network string // "unix" or "tcp"
	Address string // filesystem path or "127.0.0.1:port" / "[::1]:port"
}

// BlockedEnvPrefixes lists environment variables scrubbed to eliminate proxy/telemetry/cloud leaks.
var BlockedEnvPrefixes = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "no_proxy",
	"HF_TOKEN", "HUGGING_FACE", "HF_HUB",
	"OPENAI_", "ANTHROPIC_", "GEMINI_",
	"AWS_", "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_",
	"OTEL_", "SENTRY_", "TELEMETRY",
	"CURL_", "SSL_CERT_",
}

type blockedTransport struct{}

func (blockedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, ErrEgressBlocked
}

// LockdownGoRuntime disables Go's global HTTP transport/client so no package can accidentally
// perform outbound HTTP requests, and scrubs proxy/cloud/telemetry environment variables.
func LockdownGoRuntime() {
	http.DefaultTransport = blockedTransport{}
	http.DefaultClient = &http.Client{
		Transport: blockedTransport{},
	}
	SanitizeProcessEnv()
}

// SanitizeProcessEnv removes proxy, cloud token, and telemetry variables from the current process.
func SanitizeProcessEnv() {
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		for _, prefix := range BlockedEnvPrefixes {
			if key == prefix || strings.HasPrefix(key, prefix) {
				_ = os.Unsetenv(key)
				break
			}
		}
	}
	_ = os.Setenv("DO_NOT_TRACK", "1")
}

// PrivateOnlyDialContext restricts TCP connections (such as PostgreSQL) to loopback or private
// RFC1918/RFC4193 addresses only, rejecting any publicly routable IP address.
func PrivateOnlyDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "unix", "unixgram", "unixpacket":
		d := &net.Dialer{Timeout: 5 * time.Second}
		return d.DialContext(ctx, network, addr)
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: unsupported network %q", ErrEgressBlocked, network)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid address %q", ErrEgressBlocked, addr)
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("netguard: resolve %q failed: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no IP resolved for %q", ErrEgressBlocked, host)
	}

	var allowed []net.IPAddr
	for _, ipAddr := range ips {
		if ipAddr.IP.IsLoopback() || ipAddr.IP.IsPrivate() {
			allowed = append(allowed, ipAddr)
		}
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%w: target %q resolved only to non-private IP(s)", ErrEgressBlocked, host)
	}

	d := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	var lastErr error
	for _, ipAddr := range allowed {
		conn, dialErr := d.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// ValidateLocalEndpoint enforces that the API server can ONLY bind to a Unix Domain Socket
// or an explicit loopback IP literal (127.0.0.1 / ::1). Wildcards (0.0.0.0, ::) are rejected.
func ValidateLocalEndpoint(listen string) (*EndpointSpec, error) {
	raw := strings.TrimSpace(listen)
	if raw == "" {
		return nil, errors.New("netguard: listen endpoint cannot be empty")
	}

	if strings.HasPrefix(raw, "unix://") {
		return validateUnixPath(strings.TrimPrefix(raw, "unix://"))
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, ".sock") {
		return validateUnixPath(raw)
	}

	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return nil, fmt.Errorf("netguard: invalid listen address %q: %w", raw, err)
	}
	if port == "" || port == "0" {
		return nil, fmt.Errorf("netguard: explicit TCP port required in %q", raw)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("netguard: hostname %q not allowed; use unix:///path.sock or literal 127.0.0.1:<port>", host)
	}
	if ip.IsUnspecified() {
		return nil, fmt.Errorf("netguard: wildcard bind %q is forbidden", host)
	}
	if !ip.IsLoopback() {
		return nil, fmt.Errorf("netguard: non-loopback IP %q is forbidden (only 127.0.0.1 or ::1 allowed)", host)
	}

	return &EndpointSpec{
		Network: "tcp",
		Address: net.JoinHostPort(ip.String(), port),
	}, nil
}

func validateUnixPath(p string) (*EndpointSpec, error) {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" || clean == "." || clean == "/" {
		return nil, fmt.Errorf("netguard: invalid unix socket path %q", p)
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return nil, fmt.Errorf("netguard: cannot resolve unix socket path: %w", err)
	}
	if len(abs) > 104 {
		return nil, fmt.Errorf("netguard: unix socket path %q exceeds 104-byte kernel limit", abs)
	}
	return &EndpointSpec{
		Network: "unix",
		Address: abs,
	}, nil
}

// RouteAudit summarizes zero-packet inspection of the container/host routing table.
type RouteAudit struct {
	ZeroEgress      bool `json:"zero_egress"`
	HasDefaultRoute bool `json:"has_default_route"`
}

// InspectNetworkIsolation checks /proc/net/route without sending any packets.
// Inside a Docker `internal: true` network, there is no default gateway (00000000).
func InspectNetworkIsolation() (*RouteAudit, error) {
	hasDefRoute, err := hasProcDefaultRoute("/proc/net/route")
	if err != nil {
		return nil, err
	}
	return &RouteAudit{
		ZeroEgress:      !hasDefRoute,
		HasDefaultRoute: hasDefRoute,
	}, nil
}

func hasProcDefaultRoute(procRoutePath string) (bool, error) {
	f, err := os.Open(procRoutePath)
	if err != nil {
		return false, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if lineNum == 1 {
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[1] == "00000000" {
			return true, nil
		}
	}
	return false, scanner.Err()
}

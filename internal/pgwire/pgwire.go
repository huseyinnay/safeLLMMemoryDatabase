package pgwire

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrNoRows is returned by QueryRow when a query returns zero rows.
var ErrNoRows = errors.New("pgwire: no rows in result set")

// DialFunc dials the PostgreSQL TCP/Unix endpoint (e.g. netguard.PrivateOnlyDialContext).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config configures a zero-dependency PostgreSQL v3 wire-protocol connection pool.
type Config struct {
	Host     string
	Port     string
	User     string
	Password string
	Database string
	MaxConns int
	DialFunc DialFunc
}

// ParseDSN parses a postgres://user:pass@host:port/db URL into Config.
func ParseDSN(dsn string) (Config, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return Config{}, fmt.Errorf("pgwire: invalid DSN: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return Config{}, fmt.Errorf("pgwire: unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	db := strings.TrimPrefix(u.Path, "/")
	if host == "" || user == "" || db == "" {
		return Config{}, errors.New("pgwire: DSN must include host, user, and database")
	}
	return Config{
		Host:     host,
		Port:     port,
		User:     user,
		Password: pass,
		Database: db,
		MaxConns: 8,
	}, nil
}

// Pool manages a bounded set of authenticated PostgreSQL v3 connections.
type Pool struct {
	cfg    Config
	sem    chan struct{}
	mu     sync.Mutex
	idle   []*conn
	closed bool
}

// NewPool creates a new PostgreSQL connection pool and verifies connectivity with Ping.
func NewPool(ctx context.Context, cfg Config) (*Pool, error) {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 8
	}
	if cfg.DialFunc == nil {
		d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		cfg.DialFunc = d.DialContext
	}
	p := &Pool{
		cfg: cfg,
		sem: make(chan struct{}, cfg.MaxConns),
	}
	if err := p.Ping(ctx); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Close terminates all idle connections and prevents new checkouts.
func (p *Pool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	for _, c := range p.idle {
		c.close()
	}
	p.idle = nil
}

func (p *Pool) acquire(ctx context.Context) (*conn, error) {
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.sem
		return nil, errors.New("pgwire: pool is closed")
	}
	if n := len(p.idle); n > 0 {
		c := p.idle[n-1]
		p.idle = p.idle[:n-1]
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()

	c, err := dialAndAuth(ctx, p.cfg)
	if err != nil {
		<-p.sem
		return nil, err
	}
	return c, nil
}

func (p *Pool) release(c *conn, broken bool) {
	defer func() { <-p.sem }()
	if broken || c == nil {
		if c != nil {
			c.close()
		}
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		c.close()
		return
	}
	p.idle = append(p.idle, c)
	p.mu.Unlock()
}

// Ping verifies PostgreSQL connectivity using SELECT 1.
func (p *Pool) Ping(ctx context.Context) error {
	_, err := p.ExecSimple(ctx, "SELECT 1")
	return err
}

// ExecSimple executes a simple (possibly multi-statement) SQL command without parameters (e.g. DDL).
func (p *Pool) ExecSimple(ctx context.Context, sql string) (int64, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return 0, err
	}
	rowsAffected, broken, err := c.execSimple(ctx, sql)
	p.release(c, broken)
	return rowsAffected, err
}

// Exec executes a parameterized SQL statement ($1, $2, ...) via the Extended Query Protocol.
func (p *Pool) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return 0, err
	}
	_, rowsAffected, broken, err := c.execExtended(ctx, sql, args)
	if broken && err != nil {
		// Retry once on a fresh connection in case an idle socket was closed by PostgreSQL.
		p.release(c, true)
		c, err = p.acquire(ctx)
		if err != nil {
			return 0, err
		}
		_, rowsAffected, broken, err = c.execExtended(ctx, sql, args)
	}
	p.release(c, broken)
	return rowsAffected, err
}

// Query executes a parameterized SQL query and returns all rows as text-encoded byte slices (nil = NULL).
func (p *Pool) Query(ctx context.Context, sql string, args ...any) ([][][]byte, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	rows, _, broken, err := c.execExtended(ctx, sql, args)
	if broken && err != nil {
		p.release(c, true)
		c, err = p.acquire(ctx)
		if err != nil {
			return nil, err
		}
		rows, _, broken, err = c.execExtended(ctx, sql, args)
	}
	p.release(c, broken)
	return rows, err
}

// QueryRow executes a parameterized SQL query expected to return a single row.
func (p *Pool) QueryRow(ctx context.Context, sql string, args ...any) ([][]byte, error) {
	rows, err := p.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNoRows
	}
	return rows[0], nil
}

// DecodeBytea decodes a PostgreSQL hex-encoded bytea text field (`\x...`).
func DecodeBytea(raw []byte) ([]byte, error) {
	if len(raw) >= 2 && raw[0] == '\\' && raw[1] == 'x' {
		return hex.DecodeString(string(raw[2:]))
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, nil
}

// ParseTimestamptz parses PostgreSQL's ISO/RFC3339 TIMESTAMPTZ text output.
func ParseTimestamptz(raw []byte) (time.Time, error) {
	s := string(raw)
	layouts := []string{
		"2006-01-02 15:04:05.999999-07",
		"2006-01-02 15:04:05.999999-07:00",
		"2006-01-02 15:04:05-07",
		"2006-01-02 15:04:05-07:00",
		time.RFC3339Nano,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("pgwire: cannot parse timestamptz %q", s)
}

type conn struct {
	nc net.Conn
	br *bufio.Reader
}

func (c *conn) close() {
	if c.nc != nil {
		// Best-effort Terminate message ('X', length 4)
		_, _ = c.nc.Write([]byte{'X', 0, 0, 0, 4})
		_ = c.nc.Close()
	}
}

func (c *conn) setDeadline(ctx context.Context) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.nc.SetDeadline(dl)
	} else {
		_ = c.nc.SetDeadline(time.Now().Add(30 * time.Second))
	}
}

func dialAndAuth(ctx context.Context, cfg Config) (*conn, error) {
	addr := net.JoinHostPort(cfg.Host, cfg.Port)
	nc, err := cfg.DialFunc(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("pgwire: dial %s failed: %w", addr, err)
	}
	c := &conn{nc: nc, br: bufio.NewReaderSize(nc, 16*1024)}
	c.setDeadline(ctx)

	// StartupMessage: protocol 3.0 (196608)
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int32(196608))
	writeCString(&body, "user")
	writeCString(&body, cfg.User)
	writeCString(&body, "database")
	writeCString(&body, cfg.Database)
	writeCString(&body, "client_encoding")
	writeCString(&body, "UTF8")
	body.WriteByte(0)

	var frame bytes.Buffer
	_ = binary.Write(&frame, binary.BigEndian, int32(4+body.Len()))
	frame.Write(body.Bytes())
	if _, err := c.nc.Write(frame.Bytes()); err != nil {
		c.close()
		return nil, fmt.Errorf("pgwire: startup write failed: %w", err)
	}

	var scram *scramState
	for {
		msgType, payload, err := c.readMsg()
		if err != nil {
			c.close()
			return nil, fmt.Errorf("pgwire: startup read failed: %w", err)
		}
		switch msgType {
		case 'R':
			if len(payload) < 4 {
				c.close()
				return nil, errors.New("pgwire: malformed auth message")
			}
			authType := binary.BigEndian.Uint32(payload[:4])
			switch authType {
			case 0: // AuthenticationOk
			case 3: // CleartextPassword
				if err := c.writeMsg('p', append([]byte(cfg.Password), 0)); err != nil {
					c.close()
					return nil, err
				}
			case 5: // MD5Password
				if len(payload) < 8 {
					c.close()
					return nil, errors.New("pgwire: malformed MD5 salt")
				}
				h1 := md5.Sum([]byte(cfg.Password + cfg.User))
				h2 := md5.Sum(append([]byte(hex.EncodeToString(h1[:])), payload[4:8]...))
				pw := "md5" + hex.EncodeToString(h2[:])
				if err := c.writeMsg('p', append([]byte(pw), 0)); err != nil {
					c.close()
					return nil, err
				}
			case 10: // AuthenticationSASL
				mechs := string(payload[4:])
				if !strings.Contains(mechs, "SCRAM-SHA-256") {
					c.close()
					return nil, fmt.Errorf("pgwire: unsupported SASL mechanisms %q", mechs)
				}
				scram, err = newScramState(cfg.Password)
				if err != nil {
					c.close()
					return nil, err
				}
				clientFirst := scram.clientFirstMessage()
				var resp bytes.Buffer
				writeCString(&resp, "SCRAM-SHA-256")
				_ = binary.Write(&resp, binary.BigEndian, int32(len(clientFirst)))
				resp.WriteString(clientFirst)
				if err := c.writeMsg('p', resp.Bytes()); err != nil {
					c.close()
					return nil, err
				}
			case 11: // AuthenticationSASLContinue
				if scram == nil {
					c.close()
					return nil, errors.New("pgwire: unexpected SASLContinue")
				}
				clientFinal, err := scram.handleServerFirst(string(payload[4:]))
				if err != nil {
					c.close()
					return nil, err
				}
				if err := c.writeMsg('p', []byte(clientFinal)); err != nil {
					c.close()
					return nil, err
				}
			case 12: // AuthenticationSASLFinal
				if scram == nil {
					c.close()
					return nil, errors.New("pgwire: unexpected SASLFinal")
				}
				if err := scram.verifyServerFinal(string(payload[4:])); err != nil {
					c.close()
					return nil, err
				}
			default:
				c.close()
				return nil, fmt.Errorf("pgwire: unsupported auth type %d", authType)
			}
		case 'Z': // ReadyForQuery
			return c, nil
		case 'E':
			c.close()
			return nil, parsePGError(payload)
		case 'S', 'K', 'N':
			// ParameterStatus, BackendKeyData, NoticeResponse
		}
	}
}

func (c *conn) execSimple(ctx context.Context, sql string) (int64, bool, error) {
	c.setDeadline(ctx)
	if err := c.writeMsg('Q', append([]byte(sql), 0)); err != nil {
		return 0, true, err
	}
	var (
		rowsAffected int64
		pgErr        error
	)
	for {
		msgType, payload, err := c.readMsg()
		if err != nil {
			return 0, true, err
		}
		switch msgType {
		case 'C':
			rowsAffected = parseCommandTag(string(bytes.TrimRight(payload, "\x00")))
		case 'E':
			pgErr = parsePGError(payload)
		case 'Z':
			return rowsAffected, false, pgErr
		}
	}
}

func (c *conn) execExtended(ctx context.Context, sql string, args []any) ([][][]byte, int64, bool, error) {
	c.setDeadline(ctx)

	var batch bytes.Buffer
	// 1. Parse ('P')
	var pBuf bytes.Buffer
	pBuf.WriteByte(0) // unnamed statement
	writeCString(&pBuf, sql)
	_ = binary.Write(&pBuf, binary.BigEndian, int16(0)) // let server infer parameter types
	appendMsg(&batch, 'P', pBuf.Bytes())

	// 2. Bind ('B')
	var bBuf bytes.Buffer
	bBuf.WriteByte(0) // unnamed portal
	bBuf.WriteByte(0) // unnamed statement

	_ = binary.Write(&bBuf, binary.BigEndian, int16(len(args)))
	for _, arg := range args {
		if _, isBytes := arg.([]byte); isBytes {
			_ = binary.Write(&bBuf, binary.BigEndian, int16(1)) // binary format for bytea
		} else {
			_ = binary.Write(&bBuf, binary.BigEndian, int16(0)) // text format
		}
	}
	_ = binary.Write(&bBuf, binary.BigEndian, int16(len(args)))
	for _, arg := range args {
		if arg == nil {
			_ = binary.Write(&bBuf, binary.BigEndian, int32(-1))
			continue
		}
		var valBytes []byte
		switch v := arg.(type) {
		case []byte:
			valBytes = v
		case string:
			valBytes = []byte(v)
		case int:
			valBytes = []byte(strconv.Itoa(v))
		case int64:
			valBytes = []byte(strconv.FormatInt(v, 10))
		case float64:
			valBytes = []byte(strconv.FormatFloat(v, 'f', -1, 64))
		case bool:
			if v {
				valBytes = []byte("true")
			} else {
				valBytes = []byte("false")
			}
		default:
			valBytes = []byte(fmt.Sprint(v))
		}
		_ = binary.Write(&bBuf, binary.BigEndian, int32(len(valBytes)))
		bBuf.Write(valBytes)
	}
	// Result column format codes: 1 entry with value 0 => all results in text format.
	_ = binary.Write(&bBuf, binary.BigEndian, int16(1))
	_ = binary.Write(&bBuf, binary.BigEndian, int16(0))
	appendMsg(&batch, 'B', bBuf.Bytes())

	// 3. Execute ('E')
	var eBuf bytes.Buffer
	eBuf.WriteByte(0)
	_ = binary.Write(&eBuf, binary.BigEndian, int32(0)) // fetch all rows
	appendMsg(&batch, 'E', eBuf.Bytes())

	// 4. Sync ('S')
	appendMsg(&batch, 'S', nil)

	if _, err := c.nc.Write(batch.Bytes()); err != nil {
		return nil, 0, true, err
	}

	var (
		rows         [][][]byte
		rowsAffected int64
		pgErr        error
	)
	for {
		msgType, payload, err := c.readMsg()
		if err != nil {
			return nil, 0, true, err
		}
		switch msgType {
		case 'D': // DataRow
			row, parseErr := parseDataRow(payload)
			if parseErr != nil {
				return nil, 0, true, parseErr
			}
			rows = append(rows, row)
		case 'C': // CommandComplete
			rowsAffected = parseCommandTag(string(bytes.TrimRight(payload, "\x00")))
		case 'E': // ErrorResponse
			pgErr = parsePGError(payload)
		case 'Z': // ReadyForQuery
			return rows, rowsAffected, false, pgErr
		}
	}
}

func (c *conn) writeMsg(msgType byte, payload []byte) error {
	var buf bytes.Buffer
	appendMsg(&buf, msgType, payload)
	_, err := c.nc.Write(buf.Bytes())
	return err
}

func appendMsg(dst *bytes.Buffer, msgType byte, payload []byte) {
	dst.WriteByte(msgType)
	_ = binary.Write(dst, binary.BigEndian, int32(4+len(payload)))
	if len(payload) > 0 {
		dst.Write(payload)
	}
}

func (c *conn) readMsg() (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	length := int(binary.BigEndian.Uint32(hdr[1:5]))
	if length < 4 || length > 64*1024*1024 {
		return 0, nil, fmt.Errorf("pgwire: invalid message length %d", length)
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return 0, nil, err
	}
	return msgType, payload, nil
}

func parseDataRow(payload []byte) ([][]byte, error) {
	if len(payload) < 2 {
		return nil, errors.New("pgwire: malformed DataRow")
	}
	numCols := int(binary.BigEndian.Uint16(payload[:2]))
	cols := make([][]byte, numCols)
	off := 2
	for i := 0; i < numCols; i++ {
		if off+4 > len(payload) {
			return nil, errors.New("pgwire: truncated DataRow column length")
		}
		colLen := int(int32(binary.BigEndian.Uint32(payload[off : off+4])))
		off += 4
		if colLen == -1 {
			cols[i] = nil
			continue
		}
		if colLen < 0 || off+colLen > len(payload) {
			return nil, errors.New("pgwire: truncated DataRow column value")
		}
		val := make([]byte, colLen)
		copy(val, payload[off:off+colLen])
		cols[i] = val
		off += colLen
	}
	return cols, nil
}

func parseCommandTag(tag string) int64 {
	fields := strings.Fields(tag)
	if len(fields) == 0 {
		return 0
	}
	n, err := strconv.ParseInt(fields[len(fields)-1], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func parsePGError(payload []byte) error {
	var code, msg string
	i := 0
	for i < len(payload) && payload[i] != 0 {
		fieldType := payload[i]
		i++
		end := bytes.IndexByte(payload[i:], 0)
		if end == -1 {
			break
		}
		val := string(payload[i : i+end])
		i += end + 1
		switch fieldType {
		case 'C':
			code = val
		case 'M':
			msg = val
		}
	}
	if code != "" {
		return fmt.Errorf("pgwire: SQLSTATE %s: %s", code, msg)
	}
	return fmt.Errorf("pgwire: %s", msg)
}

func writeCString(dst *bytes.Buffer, s string) {
	dst.WriteString(s)
	dst.WriteByte(0)
}

// --- SCRAM-SHA-256 (RFC 5802 / RFC 7677) in pure Go stdlib ---

type scramState struct {
	password          string
	clientNonce       string
	clientFirstBare   string
	expectedServerSig []byte
}

func newScramState(password string) (*scramState, error) {
	var rnd [18]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return nil, err
	}
	nonce := base64.StdEncoding.EncodeToString(rnd[:])
	return &scramState{
		password:        password,
		clientNonce:     nonce,
		clientFirstBare: "n=,r=" + nonce,
	}, nil
}

func (s *scramState) clientFirstMessage() string {
	return "n,," + s.clientFirstBare
}

func (s *scramState) handleServerFirst(serverFirst string) (string, error) {
	var (
		serverNonce string
		saltB64     string
		iterStr     string
	)
	for _, part := range strings.Split(serverFirst, ",") {
		if strings.HasPrefix(part, "r=") {
			serverNonce = part[2:]
		} else if strings.HasPrefix(part, "s=") {
			saltB64 = part[2:]
		} else if strings.HasPrefix(part, "i=") {
			iterStr = part[2:]
		}
	}
	if !strings.HasPrefix(serverNonce, s.clientNonce) {
		return "", errors.New("pgwire: SCRAM server nonce mismatch")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return "", fmt.Errorf("pgwire: invalid SCRAM salt: %w", err)
	}
	iterations, err := strconv.Atoi(iterStr)
	if err != nil || iterations < 1 || iterations > 1_000_000 {
		return "", fmt.Errorf("pgwire: invalid SCRAM iterations %q", iterStr)
	}

	saltedPassword := pbkdf2HMACSHA256([]byte(s.password), salt, iterations, 32)
	clientKey := hmacSHA256(saltedPassword, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)

	clientFinalNoProof := "c=biws,r=" + serverNonce
	authMessage := s.clientFirstBare + "," + serverFirst + "," + clientFinalNoProof
	clientSig := hmacSHA256(storedKey[:], []byte(authMessage))

	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSig[i]
	}

	serverKey := hmacSHA256(saltedPassword, []byte("Server Key"))
	s.expectedServerSig = hmacSHA256(serverKey, []byte(authMessage))

	return clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

func (s *scramState) verifyServerFinal(serverFinal string) error {
	if !strings.HasPrefix(serverFinal, "v=") {
		return errors.New("pgwire: SCRAM server final missing verifier")
	}
	got, err := base64.StdEncoding.DecodeString(serverFinal[2:])
	if err != nil {
		return fmt.Errorf("pgwire: invalid SCRAM server signature: %w", err)
	}
	if subtle.ConstantTimeCompare(got, s.expectedServerSig) != 1 {
		return errors.New("pgwire: SCRAM server signature verification failed")
	}
	return nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func pbkdf2HMACSHA256(password, salt []byte, iter, keyLen int) []byte {
	const hashLen = 32
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockIdx [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		_, _ = mac.Write(blockIdx[:])
		u := mac.Sum(nil)
		t := make([]byte, hashLen)
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			_, _ = mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

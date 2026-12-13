// Package auth authenticates API callers and decides what they may do.
//
// Two kinds of credentials exist:
//
//   - API tokens ("bst_" + 256 random bits, base64url). Only their SHA-256
//     hashes are stored. A fast hash is appropriate because the tokens carry
//     full entropy: unlike passwords they cannot be guessed offline.
//   - Demo sessions ("bsd_..."), issued to anonymous visitors of the public
//     demo. They are stateless, HMAC-SHA256 signed and short-lived, and grant
//     access only to the visitor's own playground tenant, the read-only demo
//     data, the cluster view and rate-limited fault injection.
//
// Authorization is deny-by-default role-based access control, scoped to
// tenants.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vish-2101/bastion/internal/kv"
)

// Role is a named set of permissions.
type Role string

// Roles.
const (
	RoleAdmin  Role = "admin"  // everything, on every tenant
	RoleWriter Role = "writer" // read and write granted tenants
	RoleReader Role = "reader" // read granted tenants
	RoleDemo   Role = "demo"   // anonymous visitor of the public demo
)

// Permission is one capability.
type Permission uint8

// Permissions.
const (
	PermRead    Permission = 1 << iota // read keys of a tenant
	PermWrite                          // write keys of a tenant
	PermCluster                        // view cluster status
	PermChaos                          // inject faults
	PermMetrics                        // read metrics
)

func (p Permission) String() string {
	switch p {
	case PermRead:
		return "read"
	case PermWrite:
		return "write"
	case PermCluster:
		return "cluster"
	case PermChaos:
		return "chaos"
	case PermMetrics:
		return "metrics"
	}
	return "unknown"
}

// DemoTenant holds the public demo data (read-only for visitors).
const DemoTenant = "demo"

// PlaygroundPrefix starts the name of every visitor's playground tenant.
const PlaygroundPrefix = "play-"

// Principal is an authenticated caller.
type Principal struct {
	Name    string   // stable identity, used for audit logs and sessions
	Role    Role     //
	Tenants []string // tenants granted to writers and readers; "*" = all
	// Playground is a demo visitor's private tenant.
	Playground string
	ExpiresAt  time.Time
}

// Can reports whether the principal holds perm, on tenant for tenant-scoped
// permissions.
func (p *Principal) Can(perm Permission, tenant string) bool {
	if p == nil {
		return false
	}
	switch p.Role {
	case RoleAdmin:
		return true
	case RoleWriter, RoleReader:
		switch perm {
		case PermCluster:
			return true
		case PermRead:
			return p.grants(tenant)
		case PermWrite:
			return p.Role == RoleWriter && p.grants(tenant)
		}
	case RoleDemo:
		switch perm {
		case PermCluster, PermChaos:
			return true
		case PermRead:
			return tenant == p.Playground || tenant == DemoTenant
		case PermWrite:
			return tenant == p.Playground
		}
	}
	return false
}

func (p *Principal) grants(tenant string) bool {
	return slices.Contains(p.Tenants, "*") || slices.Contains(p.Tenants, tenant)
}

// Authentication errors. They are deliberately not specific in responses.
var (
	ErrNoCredentials = errors.New("auth: no credentials")
	ErrInvalid       = errors.New("auth: invalid credentials")
	ErrExpired       = errors.New("auth: credentials expired")
)

// Token prefixes. They make leaked credentials easy to spot by secret
// scanners.
const (
	TokenPrefix   = "bst_"
	SessionPrefix = "bsd_"
)

// NewToken returns a fresh API token and its stored hash.
func NewToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token), nil
}

// HashToken returns the stored form of a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TokenRecord is one entry of the tokens file.
type TokenRecord struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Role      Role       `json:"role"`
	Tenants   []string   `json:"tenants,omitempty"`
	SHA256    string     `json:"sha256"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// TokenFile is the on-disk token store.
type TokenFile struct {
	Version int           `json:"version"`
	Tokens  []TokenRecord `json:"tokens"`
}

// Validate checks a token record.
func (r *TokenRecord) Validate() error {
	switch r.Role {
	case RoleAdmin, RoleWriter, RoleReader:
	default:
		return fmt.Errorf("token %q: invalid role %q", r.ID, r.Role)
	}
	if r.Name == "" || len(r.Name) > 64 || strings.ContainsAny(r.Name, "\x00\n\r\t ") {
		return fmt.Errorf("token %q: invalid name", r.ID)
	}
	if h, err := hex.DecodeString(r.SHA256); err != nil || len(h) != sha256.Size {
		return fmt.Errorf("token %q: invalid hash", r.ID)
	}
	for _, t := range r.Tenants {
		if t == "*" {
			continue
		}
		if err := kv.ValidateTenant(t); err != nil {
			return fmt.Errorf("token %q: invalid tenant %q", r.ID, t)
		}
	}
	if r.Role != RoleAdmin && len(r.Tenants) == 0 {
		return fmt.Errorf("token %q: a %s token needs at least one tenant", r.ID, r.Role)
	}
	return nil
}

// LoadTokenFile reads and validates a tokens file.
func LoadTokenFile(path string) (*TokenFile, error) {
	// #nosec G304 -- the token file path comes from operator configuration
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var tf TokenFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tf); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if tf.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported version %d", path, tf.Version)
	}
	seen := map[string]bool{}
	for i := range tf.Tokens {
		if err := tf.Tokens[i].Validate(); err != nil {
			return nil, err
		}
		if seen[tf.Tokens[i].SHA256] {
			return nil, fmt.Errorf("token %q: duplicate hash", tf.Tokens[i].ID)
		}
		seen[tf.Tokens[i].SHA256] = true
	}
	return &tf, nil
}

// SaveTokenFile writes a tokens file atomically with mode 0600.
func SaveTokenFile(path string, tf *TokenFile) error {
	data, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Config configures an Authenticator.
type Config struct {
	TokensFile string
	// DemoSecret signs demo sessions. Empty disables demo sessions. All
	// nodes behind one load balancer must share it.
	DemoSecret []byte
	DemoTTL    time.Duration
	Logger     *slog.Logger
	Now        func() time.Time // for tests
}

// Authenticator checks credentials.
type Authenticator struct {
	cfg Config

	mu        sync.RWMutex
	byHash    map[string]*TokenRecord
	modTime   time.Time
	lastCheck time.Time
}

// New creates an authenticator. The tokens file is optional; when set it
// must exist and is reloaded when it changes, so tokens can be added or
// revoked without a restart.
func New(cfg Config) (*Authenticator, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.DemoTTL == 0 {
		cfg.DemoTTL = 2 * time.Hour
	}
	if cfg.DemoSecret != nil && len(cfg.DemoSecret) < 32 {
		return nil, errors.New("auth: demo secret must be at least 32 bytes")
	}
	a := &Authenticator{cfg: cfg, byHash: map[string]*TokenRecord{}}
	if cfg.TokensFile != "" {
		if err := a.reload(); err != nil {
			return nil, err
		}
		warnIfExposed(cfg.TokensFile, cfg.Logger)
	}
	return a, nil
}

func warnIfExposed(path string, logger *slog.Logger) {
	if runtime.GOOS == "windows" {
		return
	}
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		logger.Warn("security: tokens file is readable by other users; chmod 600 it", "path", path)
	}
}

func (a *Authenticator) reload() error {
	st, err := os.Stat(a.cfg.TokensFile)
	if err != nil {
		return err
	}
	tf, err := LoadTokenFile(a.cfg.TokensFile)
	if err != nil {
		return err
	}
	m := make(map[string]*TokenRecord, len(tf.Tokens))
	for i := range tf.Tokens {
		m[tf.Tokens[i].SHA256] = &tf.Tokens[i]
	}
	a.mu.Lock()
	a.byHash = m
	a.modTime = st.ModTime()
	a.lastCheck = a.cfg.Now()
	a.mu.Unlock()
	return nil
}

func (a *Authenticator) maybeReload() {
	if a.cfg.TokensFile == "" {
		return
	}
	a.mu.RLock()
	due := a.cfg.Now().Sub(a.lastCheck) >= 5*time.Second
	mt := a.modTime
	a.mu.RUnlock()
	if !due {
		return
	}
	st, err := os.Stat(a.cfg.TokensFile)
	a.mu.Lock()
	a.lastCheck = a.cfg.Now()
	a.mu.Unlock()
	if err != nil || !st.ModTime().After(mt) {
		return
	}
	if err := a.reload(); err != nil {
		// Keep serving with the previous tokens rather than locking
		// everyone out because of a bad edit.
		a.cfg.Logger.Error("reloading tokens file failed; keeping previous tokens", "err", err)
		return
	}
	a.cfg.Logger.Info("tokens file reloaded")
}

// DemoEnabled reports whether demo sessions can be issued.
func (a *Authenticator) DemoEnabled() bool { return a.cfg.DemoSecret != nil }

// Authenticate resolves an Authorization header value.
func (a *Authenticator) Authenticate(header string) (*Principal, error) {
	scheme, cred, ok := strings.Cut(header, " ")
	if header == "" {
		return nil, ErrNoCredentials
	}
	if !ok || !strings.EqualFold(scheme, "Bearer") || cred == "" || len(cred) > 512 {
		return nil, ErrInvalid
	}
	switch {
	case strings.HasPrefix(cred, TokenPrefix):
		return a.authToken(cred)
	case strings.HasPrefix(cred, SessionPrefix):
		return a.authSession(cred)
	}
	return nil, ErrInvalid
}

func (a *Authenticator) authToken(token string) (*Principal, error) {
	a.maybeReload()
	h := HashToken(token)
	a.mu.RLock()
	rec := a.byHash[h]
	a.mu.RUnlock()
	// The map lookup is keyed by a hash of a full-entropy secret, so its
	// timing reveals nothing useful; the comparison below is constant-time
	// anyway for defense in depth.
	if rec == nil || subtle.ConstantTimeCompare([]byte(rec.SHA256), []byte(h)) != 1 {
		return nil, ErrInvalid
	}
	p := &Principal{Name: "token:" + rec.Name, Role: rec.Role, Tenants: rec.Tenants}
	if rec.ExpiresAt != nil {
		if a.cfg.Now().After(*rec.ExpiresAt) {
			return nil, ErrExpired
		}
		p.ExpiresAt = *rec.ExpiresAt
	}
	return p, nil
}

// Demo session layout: version(1) | session id(12) | expiry ms(8) | mac(32).
const (
	sessionVersion = 1
	sessionIDLen   = 12
	sessionBodyLen = 1 + sessionIDLen + 8
	sessionLen     = sessionBodyLen + sha256.Size
)

func (a *Authenticator) sessionMAC(body []byte) []byte {
	m := hmac.New(sha256.New, a.cfg.DemoSecret)
	m.Write([]byte("bastion/demo-session/v1\x00"))
	m.Write(body)
	return m.Sum(nil)
}

// IssueSession creates a demo session for an anonymous visitor.
func (a *Authenticator) IssueSession() (token string, p *Principal, err error) {
	if !a.DemoEnabled() {
		return "", nil, errors.New("auth: demo sessions are disabled")
	}
	b := make([]byte, sessionBodyLen, sessionLen)
	b[0] = sessionVersion
	if _, err := rand.Read(b[1 : 1+sessionIDLen]); err != nil {
		return "", nil, err
	}
	exp := a.cfg.Now().Add(a.cfg.DemoTTL)
	binary.BigEndian.PutUint64(b[1+sessionIDLen:], uint64(exp.UnixMilli()))
	b = append(b, a.sessionMAC(b)...)
	token = SessionPrefix + base64.RawURLEncoding.EncodeToString(b)
	p, err = a.authSession(token)
	return token, p, err
}

func (a *Authenticator) authSession(token string) (*Principal, error) {
	if !a.DemoEnabled() {
		return nil, ErrInvalid
	}
	// Strict decoding: a lenient decoder ignores the unused low bits of the
	// final character, so two different strings would decode to the same
	// signed bytes.
	b, err := base64.RawURLEncoding.Strict().DecodeString(token[len(SessionPrefix):])
	if err != nil || len(b) != sessionLen || b[0] != sessionVersion {
		return nil, ErrInvalid
	}
	if !hmac.Equal(b[sessionBodyLen:], a.sessionMAC(b[:sessionBodyLen])) {
		return nil, ErrInvalid
	}
	// #nosec G115 -- MAC-authenticated field written by IssueSession; a wrapped value is in the past and fails the expiry check
	exp := time.UnixMilli(int64(binary.BigEndian.Uint64(b[1+sessionIDLen:])))
	if a.cfg.Now().After(exp) {
		return nil, ErrExpired
	}
	sid := hex.EncodeToString(b[1 : 1+sessionIDLen])
	return &Principal{
		Name:       "demo:" + sid,
		Role:       RoleDemo,
		Playground: PlaygroundPrefix + sid,
		ExpiresAt:  exp,
	}, nil
}

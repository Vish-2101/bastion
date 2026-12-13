// Package api serves Bastion's HTTPS API and the demo dashboard.
//
// Every request passes through the same pipeline: a request ID and security
// headers are set first, panics are contained, the Host header is checked,
// per-client rate limits apply, cross-origin browser writes are refused,
// and the handler authenticates and authorizes the caller (deny by
// default). One structured log line records each request without values,
// tokens or raw keys. Errors use RFC 9457 problem documents.
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vish-2101/bastion/internal/auth"
	"github.com/Vish-2101/bastion/internal/demo"
	"github.com/Vish-2101/bastion/internal/kv"
	"github.com/Vish-2101/bastion/internal/ratelimit"
)

// Default quotas.
var (
	// DefaultLimits apply to tenants of API tokens.
	DefaultLimits = kv.Limits{MaxKeys: 1_000_000, MaxBytes: 1 << 30, MaxValue: kv.MaxValueLen, MaxSessions: 100_000}
	// PlaygroundLimits apply to demo visitors' playground tenants. With at
	// most 2,000 playgrounds of 16 KiB, visitors can hold at most 32 MiB.
	PlaygroundLimits = kv.Limits{MaxKeys: 32, MaxBytes: 16 << 10, MaxValue: 1 << 10, MaxSessions: 100_000, MaxEphemeralTenant: 2_000}
)

// Content-Security-Policy values.
const (
	// API responses never render: no content, no framing, sandboxed.
	apiCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox"
	// The dashboard loads only its own script and stylesheet and talks only
	// to its own origin. Trusted Types make DOM XSS sinks throw.
	dashboardCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; " +
		"require-trusted-types-for 'script'; trusted-types 'none'"
	upgradeInsecure = "; upgrade-insecure-requests"
)

// Config configures the API.
type Config struct {
	KV   *kv.Server
	Auth *auth.Authenticator
	// Bank is the demo workload; nil when the demo is disabled.
	Bank *demo.Bank
	// Demo enables demo sessions, fault injection and the bank view.
	Demo bool
	// TrustedProxies may set X-Forwarded-For (CIDRs or addresses).
	TrustedProxies []string
	// AllowedHosts, if set, restricts the Host header (DNS rebinding
	// defense). Health endpoints are exempt.
	AllowedHosts []string
	// Limits for regular tenants (zero value: DefaultLimits).
	Limits kv.Limits
	// Plaintext is set when the API is served over plain HTTP on loopback
	// (development): HSTS and the upgrade-insecure-requests directive are
	// then omitted, since they would break the page.
	Plaintext bool
	// ChaosCrash and ChaosIsolate are fault durations; ChaosCooldown is
	// the pause between faults.
	ChaosCrash, ChaosIsolate, ChaosCooldown time.Duration
	// IPRate and IPBurst limit requests per client IP (per /64 for IPv6).
	// Zero selects the defaults (50 per second, bursts of 100).
	IPRate  float64
	IPBurst int
	Logger  *slog.Logger
}

// API is the HTTP handler.
type API struct {
	cfg      Config
	kv       *kv.Server
	auth     *auth.Authenticator
	logger   *slog.Logger
	clientIP *ratelimit.ClientIP
	hosts    map[string]bool

	ipLimit        *ratelimit.Limiter
	principalLimit *ratelimit.Limiter
	sessionLimit   *ratelimit.Limiter
	chaosLimit     *ratelimit.Limiter
	// demoWrites caps writes by all demo visitors together, so that many
	// clients (each within its own limits) cannot saturate the log.
	demoWrites *ratelimit.Limiter

	mux     *http.ServeMux
	inner   http.Handler
	metrics *metrics
	cluster clusterCache
}

// New builds the API.
func New(cfg Config) (*API, error) {
	if cfg.KV == nil || cfg.Auth == nil {
		return nil, errors.New("api: KV and Auth are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Limits == (kv.Limits{}) {
		cfg.Limits = DefaultLimits
	}
	if cfg.ChaosCrash == 0 {
		cfg.ChaosCrash = 15 * time.Second
	}
	if cfg.ChaosIsolate == 0 {
		cfg.ChaosIsolate = 12 * time.Second
	}
	if cfg.ChaosCooldown == 0 {
		cfg.ChaosCooldown = 5 * time.Second
	}
	if cfg.IPRate <= 0 {
		cfg.IPRate = 50
	}
	if cfg.IPBurst <= 0 {
		cfg.IPBurst = 100
	}
	cip, err := ratelimit.NewClientIP(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("api: trusted proxies: %w", err)
	}
	a := &API{
		cfg:            cfg,
		kv:             cfg.KV,
		auth:           cfg.Auth,
		logger:         cfg.Logger.With("component", "api"),
		clientIP:       cip,
		ipLimit:        ratelimit.New(cfg.IPRate, cfg.IPBurst, 100_000),
		principalLimit: ratelimit.New(25, 50, 100_000),
		sessionLimit:   ratelimit.New(0.2, 5, 100_000),
		chaosLimit:     ratelimit.New(1.0/15, 2, 100_000),
		demoWrites:     ratelimit.New(100, 200, 1),
		metrics:        newMetrics(),
	}
	if len(cfg.AllowedHosts) > 0 {
		a.hosts = map[string]bool{}
		for _, h := range cfg.AllowedHosts {
			a.hosts[strings.ToLower(strings.TrimSpace(h))] = true
		}
	}
	a.mux = a.routes()
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.problem(w, r, http.StatusForbidden, "cross-origin", "cross-origin browser requests may not modify state")
	}))
	a.inner = cop.Handler(a.mux)
	return a, nil
}

// reqInfo collects per-request facts for the access log.
type reqInfo struct {
	id        string
	ip        netip.Addr
	principal string
	role      string
	tenant    string
	keyHash   string
	outcome   string
	host      string // set only when the Host header was refused
	authErr   string
}

type ctxKey struct{}

func info(r *http.Request) *reqInfo {
	if v, ok := r.Context().Value(ctxKey{}).(*reqInfo); ok {
		return v
	}
	return &reqInfo{}
}

func newRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (a *API) setSecurityHeaders(h http.Header) {
	if !a.cfg.Plaintext {
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Embedder-Policy", "require-corp")
	h.Set("Content-Security-Policy", apiCSP)
	h.Set("Cache-Control", "no-store")
}

// ServeHTTP runs the request pipeline.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	inf := &reqInfo{id: newRequestID(), ip: a.clientIP.Of(r)}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, inf))
	rw := &respWriter{ResponseWriter: w}
	a.setSecurityHeaders(rw.Header())
	rw.Header().Set("X-Request-Id", inf.id)

	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			a.logger.Error("panic serving request", "request_id", inf.id, "panic", fmt.Sprint(v))
			if !rw.wrote {
				a.problem(rw, r, http.StatusInternalServerError, "internal", "internal error")
			}
		}
		a.logRequest(r, rw, inf, time.Since(start))
	}()

	health := r.URL.Path == "/healthz" || r.URL.Path == "/readyz"
	if !health && !a.hostAllowed(r.Host) {
		inf.host = r.Host // logged, to diagnose a misconfigured allow-list
		a.problem(rw, r, http.StatusMisdirectedRequest, "unknown-host", "this server does not serve that host name")
		return
	}
	if !health {
		if ok, wait := a.ipLimit.Allow(ratelimit.Key(inf.ip)); !ok {
			a.tooMany(rw, r, wait)
			return
		}
	}
	if _, pattern := a.mux.Handler(r); pattern == "" {
		// No route matched: the mux will answer 404 or 405 in plain text;
		// turn that into a problem document.
		rw.rewrite = func(code int) []byte { return a.problemBody(r, code, "no-route", "") }
	}
	a.inner.ServeHTTP(rw, r)
}

func (a *API) hostAllowed(host string) bool {
	if a.hosts == nil {
		return true
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return a.hosts[strings.ToLower(host)]
}

func (a *API) logRequest(r *http.Request, rw *respWriter, inf *reqInfo, d time.Duration) {
	route := r.Pattern
	if route == "" {
		route = "unmatched"
	}
	status := rw.status
	if status == 0 {
		status = http.StatusOK
	}
	a.metrics.observe(route, status, d)
	attrs := []any{
		"request_id", inf.id,
		"client_ip", inf.ip.String(),
		"method", r.Method,
		"route", route,
		"status", status,
		"bytes", rw.bytes,
		"duration_ms", float64(d.Microseconds()) / 1000,
	}
	if inf.principal != "" {
		attrs = append(attrs, "principal", inf.principal, "role", inf.role)
	}
	if inf.tenant != "" {
		attrs = append(attrs, "tenant", inf.tenant)
	}
	if inf.keyHash != "" {
		attrs = append(attrs, "key_hash", inf.keyHash)
	}
	if inf.outcome != "" {
		attrs = append(attrs, "outcome", inf.outcome)
	}
	if inf.host != "" {
		attrs = append(attrs, "host", inf.host)
	}
	if inf.authErr != "" {
		attrs = append(attrs, "auth_error", inf.authErr)
	}
	level := slog.LevelInfo
	switch {
	case status >= 500:
		level = slog.LevelError
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests:
		level = slog.LevelWarn
	case route == "GET /healthz" || route == "GET /readyz" || route == "GET /v1/cluster" || route == "GET /v1/demo/bank":
		level = slog.LevelDebug // high-frequency polling
	}
	a.logger.Log(r.Context(), level, "request", attrs...)
}

// respWriter records the status and size, and can replace error bodies
// written by the standard library with problem documents.
type respWriter struct {
	http.ResponseWriter
	status  int
	bytes   int64
	wrote   bool
	swallow bool
	rewrite func(code int) []byte
}

func (w *respWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = code
	if w.rewrite != nil && code >= 400 {
		body := w.rewrite(code)
		h := w.Header()
		h.Del("Content-Length")
		h.Set("Content-Type", "application/problem+json")
		w.ResponseWriter.WriteHeader(code)
		n, _ := w.ResponseWriter.Write(body)
		w.bytes += int64(n)
		w.swallow = true
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *respWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if w.swallow {
		return len(b), nil
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *respWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// problemDoc is an RFC 9457 problem document.
type problemDoc struct {
	Type           string  `json:"type"`
	Title          string  `json:"title"`
	Status         int     `json:"status"`
	Detail         string  `json:"detail,omitempty"`
	RequestID      string  `json:"request_id,omitempty"`
	CurrentVersion *uint64 `json:"current_version,omitempty"`
}

func (a *API) problemBody(r *http.Request, status int, slug, detail string) []byte {
	b, _ := json.Marshal(problemDoc{
		Type:      "urn:bastion:problem:" + slug,
		Title:     http.StatusText(status),
		Status:    status,
		Detail:    detail,
		RequestID: info(r).id,
	})
	return append(b, '\n')
}

func (a *API) problem(w http.ResponseWriter, r *http.Request, status int, slug, detail string) {
	info(r).outcome = slug
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	// #nosec G705 -- a JSON problem document served with nosniff and a sandboxing CSP
	_, _ = w.Write(a.problemBody(r, status, slug, detail))
}

func (a *API) tooMany(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	a.metrics.rateLimited.Add(1)
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(max(wait.Seconds(), 1)))))
	a.problem(w, r, http.StatusTooManyRequests, "rate-limited", "too many requests; slow down")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

// decodeJSON reads a JSON body strictly: bounded size, no unknown fields,
// no trailing data.
func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return errors.New("Content-Type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return fmt.Errorf("request body exceeds %d bytes", limit)
		}
		return fmt.Errorf("malformed JSON: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON document")
	}
	return nil
}

// authed wraps a handler with authentication, per-principal rate limiting
// and, if perm is not zero, a cluster-wide permission check. Tenant-scoped
// permissions are checked by the handler.
func (a *API) authed(perm auth.Permission, h func(http.ResponseWriter, *http.Request, *auth.Principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inf := info(r)
		p, err := a.auth.Authenticate(r.Header.Get("Authorization"))
		if err != nil {
			a.metrics.authFailures.Add(1)
			inf.authErr = err.Error()
			challenge := `Bearer realm="bastion"`
			if !errors.Is(err, auth.ErrNoCredentials) {
				challenge += `, error="invalid_token"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			a.problem(w, r, http.StatusUnauthorized, "unauthenticated", "missing, invalid or expired credentials")
			return
		}
		inf.principal, inf.role = p.Name, string(p.Role)
		if p.Role != auth.RoleAdmin {
			if ok, wait := a.principalLimit.Allow(p.Name); !ok {
				a.tooMany(w, r, wait)
				return
			}
		}
		if perm != 0 && !p.Can(perm, "") {
			a.problem(w, r, http.StatusForbidden, "forbidden", "this credential does not grant "+perm.String()+" access")
			return
		}
		h(w, r, p)
	})
}

// tenant validates the {tenant} path value and checks perm on it.
func (a *API) tenant(w http.ResponseWriter, r *http.Request, p *auth.Principal, perm auth.Permission) (string, bool) {
	t := r.PathValue("tenant")
	if err := kv.ValidateTenant(t); err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-tenant", "tenant names use letters, digits and - _ . :")
		return "", false
	}
	info(r).tenant = t
	if !p.Can(perm, t) {
		a.problem(w, r, http.StatusForbidden, "forbidden", "this credential does not grant "+perm.String()+" access to the tenant")
		return "", false
	}
	return t, true
}

func keyHash(tenant, key string) string {
	sum := sha256.Sum256([]byte(tenant + "\x00" + key))
	return hex.EncodeToString(sum[:6])
}

func isPlayground(tenant string) bool { return strings.HasPrefix(tenant, auth.PlaygroundPrefix) }

// allowWrite applies the global budget for demo visitors' writes.
func (a *API) allowWrite(w http.ResponseWriter, r *http.Request, p *auth.Principal) bool {
	if p.Role != auth.RoleDemo {
		return true
	}
	if ok, wait := a.demoWrites.Allow("demo"); !ok {
		a.tooMany(w, r, wait)
		return false
	}
	return true
}

func (a *API) limitsFor(tenant string) kv.Limits {
	switch {
	case isPlayground(tenant):
		return PlaygroundLimits
	case tenant == demo.Tenant:
		return demo.Limits
	}
	return a.cfg.Limits
}

// kvError maps server errors to responses.
func (a *API) kvError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, kv.ErrUnavailable):
		w.Header().Set("Retry-After", "1")
		a.problem(w, r, http.StatusServiceUnavailable, "node-unavailable", "this node is not serving right now; retry")
	case errors.Is(err, kv.ErrNoLeader):
		w.Header().Set("Retry-After", "1")
		a.problem(w, r, http.StatusServiceUnavailable, "no-leader", "no leader is reachable (election in progress or no quorum); retry")
	case errors.Is(err, kv.ErrProposalLost):
		w.Header().Set("Retry-After", "1")
		a.problem(w, r, http.StatusServiceUnavailable, "proposal-lost", "a leader change discarded the write before it committed; it was not applied and is safe to retry")
	case errors.Is(err, kv.ErrUnknownOutcome):
		a.problem(w, r, http.StatusGatewayTimeout, "outcome-unknown", "the write may or may not have been applied; retry with the same Bastion-Client-Id and Bastion-Seq to apply it exactly once")
	case errors.Is(err, kv.ErrTimeout):
		a.problem(w, r, http.StatusGatewayTimeout, "timeout", "the read could not be linearized in time; retry")
	case errors.Is(err, kv.ErrInvalidKey), errors.Is(err, kv.ErrInvalidTenant), errors.Is(err, kv.ErrInvalidOp):
		a.problem(w, r, http.StatusBadRequest, "invalid-request", err.Error())
	default:
		a.logger.Error("unexpected error", "request_id", info(r).id, "err", err)
		a.problem(w, r, http.StatusInternalServerError, "internal", "internal error")
	}
}

// clusterCache coalesces cluster-view requests: at most one fan-out to the
// peers runs at a time, and its result is reused briefly.
type clusterCache struct {
	mu   sync.Mutex
	at   time.Time
	body []byte
}

type unreachable struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

type clusterView struct {
	Self            string            `json:"self"`
	Leader          string            `json:"leader"`
	Term            uint64            `json:"term"`
	Nodes           []json.RawMessage `json:"nodes"`
	Demo            bool              `json:"demo"`
	ChaosCooldownMS int64             `json:"chaos_cooldown_ms"`
	TimeMS          int64             `json:"time_ms"`
}

func (a *API) clusterView() []byte {
	c := &a.cluster
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) < 400*time.Millisecond && c.body != nil {
		return c.body
	}
	ids := a.kv.Peers()
	slices.Sort(ids)
	nodes := make([]json.RawMessage, len(ids))
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	for i, id := range ids {
		if id == a.kv.ID() {
			b, _ := json.Marshal(a.kv.NodeStatus())
			nodes[i] = b
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := a.kv.PeerStatus(ctx, id)
			if err != nil {
				b, _ = json.Marshal(unreachable{ID: id, State: "unreachable"})
			}
			nodes[i] = b
		}()
	}
	wg.Wait()
	// Report the leader of the highest term any running node knows, so the
	// view stays right while the node serving it is down or partitioned.
	lead, term := a.kv.Leader()
	for _, raw := range nodes {
		var st struct {
			Running bool   `json:"running"`
			Term    uint64 `json:"term"`
			Lead    string `json:"lead"`
		}
		if json.Unmarshal(raw, &st) == nil && st.Running && st.Lead != "" && st.Term >= term {
			lead, term = st.Lead, st.Term
		}
	}
	body, _ := json.Marshal(clusterView{
		Self:            a.kv.ID(),
		Leader:          lead,
		Term:            term,
		Nodes:           nodes,
		Demo:            a.cfg.Demo,
		ChaosCooldownMS: a.cfg.ChaosCooldown.Milliseconds(),
		TimeMS:          time.Now().UnixMilli(),
	})
	c.body, c.at = body, time.Now()
	return body
}

// metrics is a minimal Prometheus registry (no third-party dependency).
type metrics struct {
	mu           sync.Mutex
	requests     map[reqKey]uint64
	latency      map[string]*histogram
	authFailures atomic.Uint64
	rateLimited  atomic.Uint64
}

type reqKey struct {
	route string
	code  int
}

var latencyBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

type histogram struct {
	counts []uint64
	sum    float64
	count  uint64
}

func newMetrics() *metrics {
	return &metrics{requests: map[reqKey]uint64{}, latency: map[string]*histogram{}}
}

func (m *metrics) observe(route string, code int, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[reqKey{route, code}]++
	h := m.latency[route]
	if h == nil {
		h = &histogram{counts: make([]uint64, len(latencyBuckets))}
		m.latency[route] = h
	}
	s := d.Seconds()
	for i, b := range latencyBuckets {
		if s <= b {
			h.counts[i]++
		}
	}
	h.sum += s
	h.count++
}

func promLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func jsonMarshal(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	return append(b, '\n'), err
}

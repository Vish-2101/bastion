// Package node assembles a complete Bastion node: storage, Raft, the
// mutual-TLS peer listener, the HTTPS API and, in demo mode, the workload.
//
// Startup fails closed: a node refuses to start without peer TLS, with a
// certificate issued for a different node ID, or, unless explicitly allowed,
// without encryption at rest or with a plaintext API off the loopback
// interface.
package node

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Vish-2101/bastion/internal/api"
	"github.com/Vish-2101/bastion/internal/auth"
	"github.com/Vish-2101/bastion/internal/demo"
	"github.com/Vish-2101/bastion/internal/kv"
	"github.com/Vish-2101/bastion/internal/tlsutil"
	"github.com/Vish-2101/bastion/internal/transport"
)

// Config configures a node.
type Config struct {
	ID    string
	Peers map[string]string // node ID -> peer URL (https://host:port), self included

	PeerListen string
	APIListen  string
	DataDir    string
	// DataKey enables encryption at rest. Nil requires AllowUnencrypted.
	DataKey          []byte
	AllowUnencrypted bool

	CAFile            string
	PeerCert, PeerKey string
	APICert, APIKey   string
	APIPlaintext      bool // only on loopback addresses, for local development
	TokensFile        string
	Demo              bool
	DemoSecret        []byte
	TrustedProxies    []string
	AllowedHosts      []string
	NoSync            bool
	TickInterval      time.Duration
	BankInterval      time.Duration
	EphemeralTTL      time.Duration
	ChaosCrash        time.Duration
	ChaosIsolate      time.Duration
	ChaosCooldown     time.Duration
	SnapshotEntries   uint64
	IPRate            float64
	IPBurst           int
	// PeerListener and APIListener, if set, are used instead of listening
	// on PeerListen and APIListen (tests use them to bind port 0 first).
	PeerListener net.Listener
	APIListener  net.Listener
	Logger       *slog.Logger
}

// Node is a running node.
type Node struct {
	cfg      Config
	logger   *slog.Logger
	KV       *kv.Server
	tr       *transport.Transport
	bank     *demo.Bank
	peerSrv  *http.Server
	apiSrv   *http.Server
	PeerAddr string // bound addresses
	APIAddr  string
	done     chan struct{}
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

func (c *Config) validate() error {
	if c.ID == "" {
		return errors.New("node ID is required")
	}
	if _, ok := c.Peers[c.ID]; !ok {
		return fmt.Errorf("the peer list must include this node (%s)", c.ID)
	}
	for id, u := range c.Peers {
		pu, err := url.Parse(u)
		if err != nil || pu.Scheme != "https" || pu.Host == "" || (pu.Path != "" && pu.Path != "/") {
			return fmt.Errorf("peer %s: URL must look like https://host:port, got %q", id, u)
		}
	}
	if c.DataDir == "" {
		return errors.New("data directory is required")
	}
	if c.DataKey == nil && !c.AllowUnencrypted {
		return errors.New("encryption at rest is required: provide a data key, or explicitly allow unencrypted storage")
	}
	if c.CAFile == "" || c.PeerCert == "" || c.PeerKey == "" {
		return errors.New("peer TLS is mandatory: CA, peer certificate and peer key are required")
	}
	if c.APIPlaintext {
		addr := c.APIListen
		if c.APIListener != nil {
			addr = c.APIListener.Addr().String()
		}
		if !isLoopback(addr) {
			return errors.New("a plaintext API may only listen on a loopback address")
		}
	} else if c.APICert == "" || c.APIKey == "" {
		return errors.New("API TLS certificate and key are required")
	}
	if c.Demo && len(c.DemoSecret) < 32 {
		return errors.New("demo mode requires a demo secret of at least 32 bytes")
	}
	return nil
}

// Start starts a node.
func Start(cfg Config) (*Node, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	logger := cfg.Logger.With("node", cfg.ID)

	ca, err := tlsutil.LoadCAPool(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	peerCert, err := tlsutil.NewReloader(cfg.PeerCert, cfg.PeerKey)
	if err != nil {
		return nil, fmt.Errorf("peer certificate: %w", err)
	}
	if err := checkIdentity(peerCert, ca, cfg.ID, logger); err != nil {
		return nil, err
	}

	ids := make([]string, 0, len(cfg.Peers))
	for id := range cfg.Peers {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	tr, err := transport.New(transport.Config{ID: cfg.ID, Peers: cfg.Peers, Cert: peerCert, CA: ca, Logger: logger})
	if err != nil {
		return nil, err
	}
	n := &Node{cfg: cfg, logger: logger, tr: tr, done: make(chan struct{})}

	peerLn := cfg.PeerListener
	if peerLn == nil {
		if peerLn, err = net.Listen("tcp", cfg.PeerListen); err != nil {
			tr.Close()
			return nil, err
		}
	}
	n.PeerAddr = peerLn.Addr().String()
	n.peerSrv = &http.Server{
		Handler:           tr,
		TLSConfig:         tlsutil.PeerServerConfig(peerCert, ca),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Minute, // snapshots can be large
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		// Failed handshakes on the peer port are security-relevant.
		ErrorLog: slog.NewLogLogger(logger.With("listener", "peer").Handler(), slog.LevelWarn),
	}

	kvs, err := kv.NewServer(kv.ServerConfig{
		ID:              cfg.ID,
		Peers:           ids,
		DataDir:         cfg.DataDir,
		DataKey:         cfg.DataKey,
		NoSync:          cfg.NoSync,
		TickInterval:    cfg.TickInterval,
		SnapshotEntries: cfg.SnapshotEntries,
		EphemeralTTL:    cfg.EphemeralTTL,
		Transport:       tr,
		Logger:          logger,
	})
	if err != nil {
		_ = peerLn.Close() // the error being returned matters more
		tr.Close()
		return nil, err
	}
	n.KV = kvs
	go func() {
		if err := n.peerSrv.ServeTLS(peerLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("peer listener stopped", "err", err)
		}
	}()

	authn, err := auth.New(auth.Config{TokensFile: cfg.TokensFile, DemoSecret: demoSecret(cfg), Logger: logger})
	if err != nil {
		n.closeCore()
		return nil, fmt.Errorf("auth: %w", err)
	}
	if cfg.Demo {
		interval := cfg.BankInterval
		if interval == 0 {
			interval = 200 * time.Millisecond
		}
		n.bank = demo.Start(kvs, interval, logger)
	}
	handler, err := api.New(api.Config{
		KV:             kvs,
		Auth:           authn,
		Bank:           n.bank,
		Demo:           cfg.Demo,
		TrustedProxies: cfg.TrustedProxies,
		AllowedHosts:   cfg.AllowedHosts,
		Plaintext:      cfg.APIPlaintext,
		ChaosCrash:     cfg.ChaosCrash,
		ChaosIsolate:   cfg.ChaosIsolate,
		ChaosCooldown:  cfg.ChaosCooldown,
		IPRate:         cfg.IPRate,
		IPBurst:        cfg.IPBurst,
		Logger:         logger,
	})
	if err != nil {
		n.closeCore()
		return nil, err
	}
	apiLn := cfg.APIListener
	if apiLn == nil {
		if apiLn, err = net.Listen("tcp", cfg.APIListen); err != nil {
			n.closeCore()
			return nil, err
		}
	}
	n.APIAddr = apiLn.Addr().String()
	n.apiSrv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(logger.With("listener", "api").Handler(), slog.LevelDebug),
	}
	go func() {
		defer close(n.done)
		var err error
		if cfg.APIPlaintext {
			logger.Warn("API is serving plaintext HTTP on loopback (development only)", "addr", n.APIAddr)
			err = n.apiSrv.Serve(apiLn)
		} else {
			apiCert, cerr := tlsutil.NewReloader(cfg.APICert, cfg.APIKey)
			if cerr != nil {
				logger.Error("API certificate", "err", cerr)
				_ = apiLn.Close() // the error being returned matters more
				return
			}
			n.apiSrv.TLSConfig = tlsutil.APIServerConfig(apiCert)
			err = n.apiSrv.ServeTLS(apiLn, "", "")
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("API listener stopped", "err", err)
		}
	}()
	logger.Info("node started", "peer_addr", n.PeerAddr, "api_addr", n.APIAddr,
		"peers", ids, "demo", cfg.Demo, "encrypted_at_rest", cfg.DataKey != nil)
	return n, nil
}

func demoSecret(cfg Config) []byte {
	if !cfg.Demo {
		return nil
	}
	return cfg.DemoSecret
}

// checkIdentity refuses to start with a certificate that the cluster CA did
// not issue or that names another node.
func checkIdentity(r *tlsutil.Reloader, ca *x509.CertPool, id string, logger *slog.Logger) error {
	leaf, err := r.Leaf()
	if err != nil {
		return err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("peer certificate is not valid under the cluster CA: %w", err)
	}
	certID, err := tlsutil.NodeIDFromCert(leaf)
	if err != nil {
		return fmt.Errorf("peer certificate: %w", err)
	}
	if certID != id {
		return fmt.Errorf("peer certificate belongs to node %q, but this node is %q", certID, id)
	}
	if time.Until(leaf.NotAfter) < 14*24*time.Hour {
		logger.Warn("peer certificate expires soon", "not_after", leaf.NotAfter)
	}
	return nil
}

func (n *Node) closeCore() {
	if n.bank != nil {
		n.bank.Stop()
	}
	if n.KV != nil {
		n.KV.Close()
	}
	_ = n.peerSrv.Close()
	n.tr.Close()
}

// Close shuts the node down gracefully: the API drains in-flight requests
// first, then Raft and storage stop.
func (n *Node) Close(ctx context.Context) error {
	err := n.apiSrv.Shutdown(ctx)
	n.closeCore()
	n.logger.Info("node stopped")
	return err
}

// String describes the node.
func (n *Node) String() string {
	return fmt.Sprintf("%s (api %s, peer %s)", n.cfg.ID, n.APIAddr, n.PeerAddr)
}

// ParsePeers parses "id=https://host:port,id2=...".
func ParsePeers(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, u, ok := strings.Cut(part, "=")
		if !ok || id == "" || u == "" {
			return nil, fmt.Errorf("peer %q: expected id=https://host:port", part)
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("peer %q listed twice", id)
		}
		out[id] = u
	}
	if len(out) == 0 {
		return nil, errors.New("no peers given")
	}
	return out, nil
}

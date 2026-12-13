// Package tlsutil builds Bastion's TLS configurations.
//
// All listeners and clients use TLS 1.3 only, which fixes the cipher suites
// to AEADs with forward secrecy (Go also negotiates a hybrid post-quantum key
// exchange by default). Node identities are SPIFFE-style URI SANs
// (spiffe://bastion.internal/node/<id>), checked on both sides of every peer
// connection. Certificates are reloaded from disk when they change, so they
// can be rotated without a restart.
package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// TrustDomain is the SPIFFE trust domain of node identities.
const TrustDomain = "bastion.internal"

// NodeURI returns the identity URI for a node.
func NodeURI(id string) *url.URL {
	return &url.URL{Scheme: "spiffe", Host: TrustDomain, Path: "/node/" + id}
}

// Identity errors.
var (
	ErrNoPeerCert    = errors.New("tlsutil: no verified peer certificate")
	ErrNoNodeID      = errors.New("tlsutil: certificate carries no node identity")
	ErrWrongIdentity = errors.New("tlsutil: peer identity does not match")
)

// NodeIDFromCert extracts the node ID from a certificate's URI SAN.
func NodeIDFromCert(cert *x509.Certificate) (string, error) {
	for _, u := range cert.URIs {
		if u.Scheme != "spiffe" || u.Host != TrustDomain {
			continue
		}
		if id, ok := strings.CutPrefix(u.Path, "/node/"); ok && id != "" && !strings.Contains(id, "/") {
			return id, nil
		}
	}
	return "", ErrNoNodeID
}

// PeerNodeID returns the node ID of the verified client certificate.
func PeerNodeID(cs *tls.ConnectionState) (string, error) {
	if cs == nil || len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return "", ErrNoPeerCert
	}
	return NodeIDFromCert(cs.VerifiedChains[0][0])
}

// LoadCAPool reads PEM CA certificates.
func LoadCAPool(caFile string) (*x509.CertPool, error) {
	// #nosec G304 -- the CA path comes from operator configuration
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("reading CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates found in %s", caFile)
	}
	return pool, nil
}

// Reloader serves a key pair from disk and reloads it when either file
// changes (checked at most every interval).
type Reloader struct {
	certFile, keyFile string
	interval          time.Duration

	mu        sync.Mutex
	cert      *tls.Certificate
	modTime   time.Time
	lastCheck time.Time
}

// NewReloader loads the key pair once and returns a reloader.
func NewReloader(certFile, keyFile string) (*Reloader, error) {
	r := &Reloader{certFile: certFile, keyFile: keyFile, interval: 10 * time.Second}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Reloader) newest() (time.Time, error) {
	var newest time.Time
	for _, f := range []string{r.certFile, r.keyFile} {
		st, err := os.Stat(f)
		if err != nil {
			return time.Time{}, err
		}
		if st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	return newest, nil
}

func (r *Reloader) load() error {
	mt, err := r.newest()
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("loading key pair: %w", err)
	}
	r.cert = &cert
	r.modTime = mt
	r.lastCheck = time.Now()
	return nil
}

// Certificate returns the current certificate, reloading it if the files
// changed. If a reload fails, the previous certificate stays in use.
func (r *Reloader) Certificate() *tls.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.lastCheck) >= r.interval {
		r.lastCheck = time.Now()
		if mt, err := r.newest(); err == nil && mt.After(r.modTime) {
			_ = r.load()
		}
	}
	return r.cert
}

// Leaf returns the parsed leaf certificate.
func (r *Reloader) Leaf() (*x509.Certificate, error) {
	c := r.Certificate()
	if c.Leaf != nil {
		return c.Leaf, nil
	}
	return x509.ParseCertificate(c.Certificate[0])
}

func base() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
}

// PeerServerConfig is the TLS configuration of the peer (Raft) listener:
// mutual TLS, client certificate required and verified against the CA.
func PeerServerConfig(r *Reloader, ca *x509.CertPool) *tls.Config {
	c := base()
	c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return r.Certificate(), nil }
	c.ClientAuth = tls.RequireAndVerifyClientCert
	c.ClientCAs = ca
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := PeerNodeID(&cs)
		return err
	}
	return c
}

// PeerClientConfig is the TLS configuration for dialing peer expectedID. It
// presents this node's certificate and accepts only a server certificate
// for expectedID, signed by the cluster CA.
func PeerClientConfig(r *Reloader, ca *x509.CertPool, expectedID string) *tls.Config {
	c := base()
	c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return r.Certificate(), nil }
	c.RootCAs = ca
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 {
			return ErrNoPeerCert
		}
		id, err := NodeIDFromCert(cs.VerifiedChains[0][0])
		if err != nil {
			return err
		}
		if id != expectedID {
			return fmt.Errorf("%w: expected %q, got %q", ErrWrongIdentity, expectedID, id)
		}
		return nil
	}
	return c
}

// APIServerConfig is the TLS configuration of the client API listener.
// Clients authenticate with bearer tokens, so no client certificate is
// requested.
func APIServerConfig(r *Reloader) *tls.Config {
	c := base()
	c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return r.Certificate(), nil }
	return c
}

// ClientConfig is the TLS configuration of an API client trusting ca.
func ClientConfig(ca *x509.CertPool) *tls.Config {
	c := base()
	c.RootCAs = ca
	return c
}

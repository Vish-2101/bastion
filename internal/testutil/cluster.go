// Package testutil starts real in-process Bastion clusters for tests: real
// certificates, mutual TLS between nodes, encrypted storage on disk and the
// full HTTP API on loopback.
package testutil

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vish-2101/bastion/internal/auth"
	"github.com/Vish-2101/bastion/internal/node"
	"github.com/Vish-2101/bastion/internal/pki"
)

// Cluster is a running test cluster.
type Cluster struct {
	T      testing.TB
	Dir    string
	IDs    []string
	Nodes  []*node.Node
	URLs   []string          // API base URLs
	Peers  map[string]string // peer URLs
	CA     *pki.CA
	CAFile string
	// Tokens by name: "admin", "writer" (tenant acme), "reader" (tenant acme).
	Tokens map[string]string
	Client *http.Client
}

// Options adjusts the node configuration.
type Options func(*node.Config)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// IssueNodeCert writes a peer certificate for id into dir and returns the
// certificate and key paths.
func IssueNodeCert(t testing.TB, ca *pki.CA, dir, id string) (string, string) {
	t.Helper()
	cert, key, err := ca.Issue(pki.LeafOptions{
		CommonName: id, NodeID: id, DNSNames: []string{"localhost"}, IPs: []net.IP{net.ParseIP("127.0.0.1")},
		Client: true, Server: true, Validity: time.Hour,
	})
	must(t, err)
	certPath, keyPath := filepath.Join(dir, id+"-peer.pem"), filepath.Join(dir, id+"-peer-key.pem")
	must(t, pki.WriteCert(certPath, cert))
	must(t, pki.WriteKey(keyPath, key))
	return certPath, keyPath
}

// StartCluster starts n nodes and waits until every node knows the leader.
func StartCluster(t testing.TB, n int, opts ...Options) *Cluster {
	t.Helper()
	dir := t.TempDir()
	ca, err := pki.NewCA("test CA", 24*time.Hour)
	must(t, err)
	c := &Cluster{T: t, Dir: dir, CA: ca, CAFile: filepath.Join(dir, "ca.pem"), Peers: map[string]string{},
		Tokens: map[string]string{}, Client: &http.Client{Timeout: 15 * time.Second}}
	must(t, pki.WriteCert(c.CAFile, ca.Cert))

	tf := &auth.TokenFile{Version: 1}
	for _, spec := range []struct {
		name    string
		role    auth.Role
		tenants []string
	}{{"admin", auth.RoleAdmin, nil}, {"writer", auth.RoleWriter, []string{"acme"}}, {"reader", auth.RoleReader, []string{"acme"}}} {
		token, hash, err := auth.NewToken()
		must(t, err)
		c.Tokens[spec.name] = token
		tf.Tokens = append(tf.Tokens, auth.TokenRecord{ID: "tok_" + spec.name, Name: spec.name, Role: spec.role,
			Tenants: spec.tenants, SHA256: hash, CreatedAt: time.Now().UTC()})
	}
	tokens := filepath.Join(dir, "tokens.json")
	must(t, auth.SaveTokenFile(tokens, tf))

	demoSecret := make([]byte, 32)
	_, _ = rand.Read(demoSecret)

	peerLns := make([]net.Listener, n)
	apiLns := make([]net.Listener, n)
	for i := range n {
		id := fmt.Sprintf("node%d", i+1)
		c.IDs = append(c.IDs, id)
		peerLns[i], err = net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		apiLns[i], err = net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		c.Peers[id] = "https://" + peerLns[i].Addr().String()
		c.URLs = append(c.URLs, "http://"+apiLns[i].Addr().String())
	}
	t.Cleanup(c.Close)
	for i, id := range c.IDs {
		peerCert, peerKey := IssueNodeCert(t, ca, dir, id)
		// Every node encrypts its disk under its own key, as in production:
		// snapshots travel between nodes as plaintext over mutual TLS and are
		// re-encrypted by the receiver.
		dataKey := make([]byte, 32)
		_, _ = rand.Read(dataKey)
		cfg := node.Config{
			ID:              id,
			Peers:           c.Peers,
			PeerListener:    peerLns[i],
			APIListener:     apiLns[i],
			DataDir:         filepath.Join(dir, "data", id),
			DataKey:         dataKey,
			CAFile:          c.CAFile,
			PeerCert:        peerCert,
			PeerKey:         peerKey,
			APIPlaintext:    true,
			TokensFile:      tokens,
			Demo:            true,
			DemoSecret:      demoSecret,
			TickInterval:    10 * time.Millisecond,
			BankInterval:    time.Hour, // keep the workload quiet unless a test wants it
			ChaosCrash:      2 * time.Second,
			ChaosIsolate:    2 * time.Second,
			ChaosCooldown:   500 * time.Millisecond,
			SnapshotEntries: 100,
			IPRate:          1e6,
			IPBurst:         1e6,
		}
		for _, o := range opts {
			o(&cfg)
		}
		nd, err := node.Start(cfg)
		must(t, err)
		c.Nodes = append(c.Nodes, nd)
	}
	c.WaitLeader(10 * time.Second)
	return c
}

// Close stops every node.
func (c *Cluster) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, n := range c.Nodes {
		_ = n.Close(ctx)
	}
	c.Nodes = nil
}

// WaitLeader waits until every running node agrees on one leader and
// returns its index.
func (c *Cluster) WaitLeader(timeout time.Duration) int {
	c.T.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		lead, agree := "", true
		for _, n := range c.Nodes {
			if !n.KV.Running() {
				continue
			}
			l, _ := n.KV.Leader()
			if l == "" || (lead != "" && l != lead) {
				agree = false
				break
			}
			lead = l
		}
		if agree && lead != "" {
			for i, id := range c.IDs {
				if id == lead {
					return i
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	c.T.Fatalf("no agreed leader within %s", timeout)
	return -1
}

// Do sends a request and returns the response and its body.
func (c *Cluster) Do(method, url, token string, body []byte, headers map[string]string) (*http.Response, []byte) {
	c.T.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	must(c.T, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Client.Do(req)
	must(c.T, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	must(c.T, err)
	return resp, b
}

// CAPool returns the cluster CA as a pool.
func (c *Cluster) CAPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.CA.Cert)
	return p
}

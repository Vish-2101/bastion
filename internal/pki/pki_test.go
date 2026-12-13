package pki

import (
	"crypto/x509"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Vish-2101/bastion/internal/tlsutil"
)

func TestIssueAndVerify(t *testing.T) {
	ca, err := NewCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Cert.IsCA || !ca.Cert.MaxPathLenZero {
		t.Fatal("the CA must be constrained to path length 0")
	}
	peer, _, err := ca.Issue(LeafOptions{CommonName: "n1", NodeID: "n1", Client: true, Server: true, Validity: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if peer.NotAfter.After(ca.Cert.NotAfter) {
		t.Fatal("a leaf must not outlive its CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := peer.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if id, err := tlsutil.NodeIDFromCert(peer); err != nil || id != "n1" {
		t.Fatalf("node ID %q, %v", id, err)
	}

	api, _, err := ca.Issue(LeafOptions{CommonName: "api", DNSNames: []string{"localhost"}, Server: true, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tlsutil.NodeIDFromCert(api); !errors.Is(err, tlsutil.ErrNoNodeID) {
		t.Fatal("an API certificate must not carry a node identity")
	}
	if _, err := api.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("an API certificate must not be usable as a client certificate")
	}
	if _, _, err := ca.Issue(LeafOptions{CommonName: "x", Validity: time.Hour}); err == nil {
		t.Fatal("a certificate without any usage was issued")
	}
}

func TestNodeIDParsing(t *testing.T) {
	for _, raw := range []string{"spiffe://other.domain/node/n1", "spiffe://bastion.internal/node/", "spiffe://bastion.internal/node/a/b", "https://bastion.internal/node/n1", "spiffe://bastion.internal/admin/n1"} {
		u, _ := url.Parse(raw)
		if id, err := tlsutil.NodeIDFromCert(&x509.Certificate{URIs: []*url.URL{u}}); err == nil {
			t.Errorf("%s yielded node ID %q", raw, id)
		}
	}
}

func TestKeyFilesAreProtected(t *testing.T) {
	ca, _ := NewCA("test", time.Hour)
	dir := t.TempDir()
	key := filepath.Join(dir, "ca-key.pem")
	if err := WriteKey(key, ca.Key); err != nil {
		t.Fatal(err)
	}
	if err := WriteKey(key, ca.Key); err == nil {
		t.Fatal("an existing key was overwritten")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(key)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("key mode %v", st.Mode().Perm())
		}
	}
	if err := WriteCert(filepath.Join(dir, "ca.pem"), ca.Cert); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCA(filepath.Join(dir, "ca.pem"), key)
	if err != nil || !loaded.Cert.Equal(ca.Cert) {
		t.Fatalf("reloading the CA: %v", err)
	}
}

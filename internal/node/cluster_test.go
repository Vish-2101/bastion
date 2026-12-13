package node_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vish-2101/bastion/internal/node"
	"github.com/Vish-2101/bastion/internal/pki"
	"github.com/Vish-2101/bastion/internal/raft"
	"github.com/Vish-2101/bastion/internal/testutil"
	"github.com/Vish-2101/bastion/internal/transport"
)

func keyURL(base, tenant, key string) string {
	return fmt.Sprintf("%s/v1/tenants/%s/keys/%s", base, tenant, key)
}

// TestFailoverLosesNoAcknowledgedWrite crashes the leader while clients
// write through every node, then requires that every acknowledged write is
// readable, that a new leader took over, and that the recovered node
// converges to the same state.
func TestFailoverLosesNoAcknowledgedWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	c := testutil.StartCluster(t, 3)
	admin := c.Tokens["admin"]
	lead := c.WaitLeader(5 * time.Second)

	var (
		mu    sync.Mutex
		acked = map[string]string{}
		wg    sync.WaitGroup
		stop  = make(chan struct{})
	)
	for w := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				key, val := fmt.Sprintf("w%d/k%d", w, i), fmt.Sprintf("v%d", i)
				base := c.URLs[(w+i)%len(c.URLs)]
				// Exactly-once headers make retries after ambiguous
				// failures safe.
				hdr := map[string]string{"Bastion-Client-Id": fmt.Sprintf("writer-%d", w), "Bastion-Seq": fmt.Sprint(i + 1)}
				for attempt := 0; attempt < 50; attempt++ {
					resp, _ := c.Do(http.MethodPut, keyURL(base, "acme", key), admin, []byte(val), hdr)
					if resp.StatusCode == http.StatusOK {
						mu.Lock()
						acked[key] = val
						mu.Unlock()
						break
					}
					time.Sleep(50 * time.Millisecond)
					base = c.URLs[(w+i+attempt+1)%len(c.URLs)]
				}
			}
		}()
	}

	time.Sleep(300 * time.Millisecond)
	resp, body := c.Do(http.MethodPost, c.URLs[lead]+"/v1/chaos", admin,
		[]byte(`{"action":"crash","target":"leader"}`), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("chaos: %d %s", resp.StatusCode, body)
	}
	start := time.Now()
	var newLead int
	for {
		if time.Since(start) > 5*time.Second {
			t.Fatal("no new leader within 5s of the crash")
		}
		newLead = -1
		for i, n := range c.Nodes {
			if i != lead && n.KV.IsLeader() {
				newLead = i
			}
		}
		if newLead >= 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("%s crashed; %s took over after %s", c.IDs[lead], c.IDs[newLead], time.Since(start).Round(time.Millisecond))

	time.Sleep(3 * time.Second) // the crashed node restarts and catches up
	close(stop)
	wg.Wait()

	if len(acked) < 20 {
		t.Fatalf("only %d writes were acknowledged", len(acked))
	}
	for key, want := range acked {
		for i, base := range c.URLs {
			resp, body := c.Do(http.MethodGet, keyURL(base, "acme", key), admin, nil, nil)
			if resp.StatusCode != http.StatusOK || string(body) != want {
				t.Fatalf("acknowledged write %s=%s read from %s: %d %q", key, want, c.IDs[i], resp.StatusCode, body)
			}
		}
	}
	waitConverged(t, c)
	t.Logf("%d acknowledged writes, all present on all %d replicas", len(acked), len(c.Nodes))
}

// waitConverged waits until every replica applied the same index and holds
// the same state digest.
func waitConverged(t *testing.T, c *testutil.Cluster) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var applied []uint64
		var digests []string
		for _, n := range c.Nodes {
			st := n.KV.NodeStatus()
			applied, digests = append(applied, st.Applied), append(digests, st.Digest)
		}
		same := true
		for i := range applied {
			same = same && applied[i] == applied[0] && digests[i] == digests[0] && digests[i] != ""
		}
		if same {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("replicas did not converge: applied %v digests %v", applied, digests)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPartitionedLeaderRejoinsWithoutDisruption(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	c := testutil.StartCluster(t, 3)
	admin := c.Tokens["admin"]
	lead := c.WaitLeader(5 * time.Second)
	resp, body := c.Do(http.MethodPost, c.URLs[lead]+"/v1/chaos", admin,
		[]byte(`{"action":"isolate","target":"leader"}`), map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("chaos: %d %s", resp.StatusCode, body)
	}
	time.Sleep(1500 * time.Millisecond)
	isolatedTerm := c.Nodes[lead].KV.NodeStatus().Term
	var majorityTerm uint64
	for i, n := range c.Nodes {
		if i != lead && n.KV.IsLeader() {
			majorityTerm = n.KV.NodeStatus().Term
		}
	}
	if majorityTerm == 0 {
		t.Fatal("the majority did not elect a new leader during the partition")
	}
	if isolatedTerm >= majorityTerm {
		t.Fatalf("PreVote should keep the isolated node's term (%d) below the majority's (%d)", isolatedTerm, majorityTerm)
	}
	time.Sleep(2 * time.Second) // partition heals
	c.WaitLeader(5 * time.Second)
	for _, n := range c.Nodes {
		if st := n.KV.NodeStatus(); st.Term != majorityTerm {
			t.Fatalf("%s is at term %d after healing; the rejoining node disrupted the cluster (want %d)", st.ID, st.Term, majorityTerm)
		}
	}
}

// --- peer transport security ---------------------------------------------

func peerClient(t *testing.T, c *testutil.Cluster, cert *tls.Certificate, maxVersion uint16) *http.Client {
	t.Helper()
	cfg := &tls.Config{RootCAs: c.CAPool(), MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
}

func loadPair(t *testing.T, certFile, keyFile string) *tls.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return &pair
}

func TestPeerTransportSecurity(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	c := testutil.StartCluster(t, 3)
	target := c.Peers["node3"] + transport.PathMessages
	termBefore := c.Nodes[2].KV.NodeStatus().Term
	forged := raft.EncodeBatch([]raft.Message{{Type: raft.MsgHeartbeat, From: "node1", To: "node3", Term: termBefore + 50}})
	post := func(cl *http.Client) (int, error) {
		resp, err := cl.Post(target, "application/octet-stream", bytes.NewReader(forged))
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}

	t.Run("no client certificate", func(t *testing.T) {
		if code, err := post(peerClient(t, c, nil, 0)); err == nil {
			t.Fatalf("request without a client certificate got HTTP %d", code)
		}
	})
	t.Run("plaintext HTTP", func(t *testing.T) {
		cl := &http.Client{Timeout: 3 * time.Second}
		resp, err := cl.Post(strings.Replace(target, "https://", "http://", 1), "application/octet-stream", bytes.NewReader(forged))
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("plaintext request got HTTP %d", resp.StatusCode)
			}
		}
	})
	t.Run("certificate from another CA", func(t *testing.T) {
		rogue, err := pki.NewCA("rogue CA", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		certFile, keyFile := testutil.IssueNodeCert(t, rogue, t.TempDir(), "node1")
		if code, err := post(peerClient(t, c, loadPair(t, certFile, keyFile), 0)); err == nil {
			t.Fatalf("certificate from a foreign CA got HTTP %d", code)
		}
	})
	t.Run("TLS 1.2 is refused", func(t *testing.T) {
		certFile, keyFile := testutil.IssueNodeCert(t, c.CA, t.TempDir(), "node1")
		if code, err := post(peerClient(t, c, loadPair(t, certFile, keyFile), tls.VersionTLS12)); err == nil {
			t.Fatalf("TLS 1.2 connection got HTTP %d", code)
		}
	})
	t.Run("valid node impersonating another node", func(t *testing.T) {
		// node2's genuine certificate, but the messages claim to be from node1.
		certFile, keyFile := testutil.IssueNodeCert(t, c.CA, t.TempDir(), "node2")
		code, err := post(peerClient(t, c, loadPair(t, certFile, keyFile), 0))
		if err != nil || code != http.StatusForbidden {
			t.Fatalf("spoofed sender: HTTP %d, err %v; want 403", code, err)
		}
	})
	t.Run("certificate for a non-member", func(t *testing.T) {
		certFile, keyFile := testutil.IssueNodeCert(t, c.CA, t.TempDir(), "node9")
		code, err := post(peerClient(t, c, loadPair(t, certFile, keyFile), 0))
		if err != nil || code != http.StatusForbidden {
			t.Fatalf("non-member: HTTP %d, err %v; want 403", code, err)
		}
	})
	if got := c.Nodes[2].KV.NodeStatus().Term; got >= termBefore+50 {
		t.Fatalf("a rejected message changed node3's term to %d", got)
	}
}

func TestStartupFailsClosed(t *testing.T) {
	dir := t.TempDir()
	ca, err := pki.NewCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caFile := dir + "/ca.pem"
	if err := pki.WriteCert(caFile, ca.Cert); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := testutil.IssueNodeCert(t, ca, dir, "node2")
	base := node.Config{
		ID: "node1", Peers: map[string]string{"node1": "https://127.0.0.1:1"}, PeerListen: "127.0.0.1:0",
		APIListen: "127.0.0.1:0", DataDir: dir + "/data", DataKey: make([]byte, 32), CAFile: caFile,
		PeerCert: certFile, PeerKey: keyFile, APIPlaintext: true,
	}
	cases := map[string]func(*node.Config){
		"certificate for another node": func(*node.Config) {},
		"no encryption key": func(c *node.Config) {
			c.ID, c.Peers, c.DataKey = "node2", map[string]string{"node2": "https://127.0.0.1:1"}, nil
		},
		"plaintext API on a public interface": func(c *node.Config) {
			c.ID, c.Peers, c.APIListen = "node2", map[string]string{"node2": "https://127.0.0.1:1"}, "0.0.0.0:0"
		},
		"plaintext peer URL": func(c *node.Config) { c.ID, c.Peers = "node2", map[string]string{"node2": "http://127.0.0.1:1"} },
		"no peer TLS": func(c *node.Config) {
			c.ID, c.Peers, c.PeerCert = "node2", map[string]string{"node2": "https://127.0.0.1:1"}, ""
		},
		"demo without a secret": func(c *node.Config) {
			c.ID, c.Peers, c.Demo = "node2", map[string]string{"node2": "https://127.0.0.1:1"}, true
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			n, err := node.Start(cfg)
			if err == nil {
				_ = n.Close(t.Context())
				t.Fatal("node started with an insecure configuration")
			}
			t.Log(err)
		})
	}
}

func TestClusterViewAggregatesAllNodes(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	c := testutil.StartCluster(t, 3)
	resp, body := c.Do(http.MethodGet, c.URLs[0]+"/v1/cluster", c.Tokens["reader"], nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cluster view: %d %s", resp.StatusCode, body)
	}
	var view struct {
		Leader string            `json:"leader"`
		Nodes  []json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatal(err)
	}
	if view.Leader == "" || len(view.Nodes) != 3 {
		t.Fatalf("view: leader %q, %d nodes", view.Leader, len(view.Nodes))
	}
	for _, raw := range view.Nodes {
		if bytes.Contains(raw, []byte("unreachable")) {
			t.Fatalf("node unreachable: %s", raw)
		}
	}
}

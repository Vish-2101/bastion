package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// runVerify checks a running deployment end to end through its public URL
// (Caddy, in the reference deployment). It needs no credentials: it works
// as a demo visitor, so the cluster must run in demo mode. With --chaos it
// crashes the leader and requires a failover without data loss.
func runVerify(args []string) error {
	fs := newFlagSet("verify")
	var (
		base    = fs.String("url", "https://localhost", "public base URL of the deployment")
		caFile  = fs.String("ca-file", "", "CA certificate to trust (default: system roots)")
		chaos   = fs.Bool("chaos", true, "crash the leader and check the failover")
		timeout = fs.Duration("timeout", 2*time.Minute, "how long to wait for each stage")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	client, err := httpClient(*caFile, 10*time.Second)
	if err != nil {
		return err
	}
	v := &verifier{base: strings.TrimSuffix(*base, "/"), client: client, timeout: *timeout}
	start := time.Now()
	for _, step := range []func() error{v.ready, v.headers, v.authRequired, v.session, v.readYourWrites, v.clusterHealthy, v.bankConsistent} {
		if err := step(); err != nil {
			return err
		}
	}
	if *chaos {
		for _, step := range []func() error{v.failover, v.dataSurvived, v.bankConsistent, v.recovered} {
			if err := step(); err != nil {
				return err
			}
		}
	}
	fmt.Printf("\nall %d checks passed in %s\n", v.passed, time.Since(start).Round(time.Millisecond))
	return nil
}

type verifier struct {
	base    string
	client  *http.Client
	timeout time.Duration
	passed  int

	token, playground string
	key, value, etag  string
	leader            string
	term              uint64
	crashed           string
}

func (v *verifier) ok(format string, a ...any) {
	v.passed++
	fmt.Printf("ok  %s\n", fmt.Sprintf(format, a...))
}

func (v *verifier) do(method, path string, body []byte, hdr map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequest(method, v.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if v.token != "" {
		req.Header.Set("Authorization", "Bearer "+v.token)
	}
	for k, val := range hdr {
		req.Header.Set(k, val)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp, b, err
}

// poll calls f until it reports done or the stage times out.
func (v *verifier) poll(what string, f func() (bool, error)) error {
	deadline := time.Now().Add(v.timeout)
	var last error
	for time.Now().Before(deadline) {
		done, err := f()
		if done && err == nil {
			return nil
		}
		last = err
		time.Sleep(250 * time.Millisecond)
	}
	if last == nil {
		last = errors.New("timed out")
	}
	return fmt.Errorf("%s: %w", what, last)
}

func unexpected(resp *http.Response, body []byte) error {
	return fmt.Errorf("unexpected %s: %.300s", resp.Status, body)
}

func (v *verifier) ready() error {
	err := v.poll("waiting for /readyz", func() (bool, error) {
		resp, body, err := v.do(http.MethodGet, "/readyz", nil, nil)
		if err != nil {
			return false, err
		}
		if resp.StatusCode != http.StatusOK {
			return false, unexpected(resp, body)
		}
		return true, nil
	})
	if err == nil {
		v.ok("%s is ready", v.base)
	}
	return err
}

func (v *verifier) headers() error {
	resp, body, err := v.do(http.MethodGet, "/", nil, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		return fmt.Errorf("dashboard: %w", unexpected(resp, body))
	}
	want := map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin",
	}
	for k, val := range want {
		if got := resp.Header.Get(k); got != val {
			return fmt.Errorf("header %s is %q, want %q", k, got, val)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, d := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "require-trusted-types-for 'script'"} {
		if !strings.Contains(csp, d) {
			return fmt.Errorf("Content-Security-Policy %q lacks %q", csp, d)
		}
	}
	if s := resp.Header.Get("Server"); s != "" {
		return fmt.Errorf("the Server header discloses %q", s)
	}
	if resp.TLS != nil {
		hsts := resp.Header.Get("Strict-Transport-Security")
		if !strings.Contains(hsts, "max-age=") {
			return fmt.Errorf("HTTPS response without Strict-Transport-Security (got %q)", hsts)
		}
		v.ok("%s; security headers present (CSP with Trusted Types, HSTS, nosniff, frame denial)", tls.VersionName(resp.TLS.Version))
	} else {
		v.ok("security headers present (plaintext URL: TLS and HSTS not checked)")
	}
	return nil
}

func (v *verifier) authRequired() error {
	resp, body, err := v.do(http.MethodGet, "/v1/whoami", nil, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Content-Type") != "application/problem+json" ||
		!strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer") {
		return fmt.Errorf("unauthenticated request: %w", unexpected(resp, body))
	}
	v.ok("unauthenticated requests are refused with 401 problem+json")
	return nil
}

func (v *verifier) session() error {
	resp, body, err := v.do(http.MethodPost, "/v1/demo/session", nil, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("demo session (is demo mode on?): %w", unexpected(resp, body))
	}
	var s struct{ Token, Playground string }
	if err := json.Unmarshal(body, &s); err != nil || s.Token == "" || s.Playground == "" {
		return fmt.Errorf("demo session response: %.200s", body)
	}
	v.token, v.playground = s.Token, s.Playground
	v.ok("visitor session issued for playground %s", s.Playground)
	return nil
}

func (v *verifier) keyPath() string {
	return fmt.Sprintf("/v1/tenants/%s/keys/%s", v.playground, v.key)
}

func (v *verifier) readYourWrites() error {
	v.key = fmt.Sprintf("verify-%d", time.Now().UnixNano())
	v.value = fmt.Sprintf("written at %s", time.Now().UTC().Format(time.RFC3339Nano))
	resp, body, err := v.do(http.MethodPut, v.keyPath(), []byte(v.value), map[string]string{"If-None-Match": "*"})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == "" {
		return fmt.Errorf("write: %w", unexpected(resp, body))
	}
	v.etag = resp.Header.Get("ETag")
	if err := v.readBack(); err != nil {
		return err
	}
	resp, body, err = v.do(http.MethodPut, v.keyPath(), []byte("lost update"), map[string]string{"If-Match": `"1"`})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusPreconditionFailed {
		return fmt.Errorf("a write with a stale version was not refused: %w", unexpected(resp, body))
	}
	v.ok("write committed (version %s), read back linearizably; stale compare-and-swap refused", v.etag)
	return nil
}

func (v *verifier) readBack() error {
	resp, body, err := v.do(http.MethodGet, v.keyPath(), nil, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != v.value || resp.Header.Get("ETag") != v.etag {
		return fmt.Errorf("read back %s: got %s %q (ETag %s), want %q (ETag %s)",
			v.key, resp.Status, body, resp.Header.Get("ETag"), v.value, v.etag)
	}
	return nil
}

type clusterNode struct {
	ID          string `json:"id"`
	Running     bool   `json:"running"`
	State       string `json:"state"`
	Term        uint64 `json:"term"`
	Checkpoints []struct {
		Index  uint64 `json:"index"`
		Digest string `json:"digest"`
	} `json:"checkpoints"`
}

type clusterState struct {
	Leader string        `json:"leader"`
	Term   uint64        `json:"term"`
	Nodes  []clusterNode `json:"nodes"`
}

func (v *verifier) cluster() (*clusterState, error) {
	resp, body, err := v.do(http.MethodGet, "/v1/cluster", nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, unexpected(resp, body)
	}
	var c clusterState
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// agreement finds the highest checkpoint every running replica passed and
// reports whether their state digests are equal there.
func agreement(nodes []clusterNode) (index uint64, found, agree bool) {
	var maps []map[uint64]string
	for _, n := range nodes {
		if n.Running && len(n.Checkpoints) > 0 {
			m := map[uint64]string{}
			for _, c := range n.Checkpoints {
				m[c.Index] = c.Digest
			}
			maps = append(maps, m)
		}
	}
	if len(maps) < 2 {
		return 0, false, false
	}
	for idx, d := range maps[0] {
		common := true
		for _, m := range maps[1:] {
			if _, ok := m[idx]; !ok {
				common = false
				break
			}
		}
		if !common || (found && idx < index) {
			continue
		}
		index, found, agree = idx, true, true
		for _, m := range maps[1:] {
			agree = agree && m[idx] == d
		}
	}
	return index, found, agree
}

func (v *verifier) clusterHealthy() error {
	var c *clusterState
	err := v.poll("waiting for every node to be up with an elected leader", func() (bool, error) {
		var err error
		if c, err = v.cluster(); err != nil {
			return false, err
		}
		if c.Leader == "" {
			return false, errors.New("no leader")
		}
		for _, n := range c.Nodes {
			if !n.Running || (n.State != "leader" && n.State != "follower") {
				return false, fmt.Errorf("%s is %s", n.ID, n.State)
			}
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	v.leader, v.term = c.Leader, c.Term
	v.ok("%d nodes up; %s leads in term %d", len(c.Nodes), c.Leader, c.Term)
	return nil
}

func (v *verifier) bankConsistent() error {
	var view struct {
		Initialized bool  `json:"initialized"`
		Consistent  bool  `json:"consistent"`
		Total       int64 `json:"total"`
		Expected    int64 `json:"expected"`
		Transfers   int64 `json:"transfers"`
	}
	err := v.poll("waiting for the demo bank", func() (bool, error) {
		resp, body, err := v.do(http.MethodGet, "/v1/demo/bank", nil, nil)
		if err != nil {
			return false, err
		}
		if resp.StatusCode != http.StatusOK {
			return false, unexpected(resp, body)
		}
		if err := json.Unmarshal(body, &view); err != nil {
			return false, err
		}
		return view.Initialized, nil
	})
	if err != nil {
		return err
	}
	if !view.Consistent || view.Total != view.Expected {
		return fmt.Errorf("bank invariant violated: total %d, expected %d", view.Total, view.Expected)
	}
	v.ok("bank invariant holds: %d transfers, total %d", view.Transfers, view.Total)
	return nil
}

func (v *verifier) failover() error {
	var accepted struct{ Target string }
	err := v.poll("injecting a leader crash", func() (bool, error) {
		resp, body, err := v.do(http.MethodPost, "/v1/chaos", []byte(`{"action":"crash","target":"leader"}`),
			map[string]string{"Content-Type": "application/json"})
		if err != nil {
			return false, err
		}
		if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusTooManyRequests {
			time.Sleep(time.Second) // another fault is active or cooling down
			return false, unexpected(resp, body)
		}
		if resp.StatusCode != http.StatusAccepted {
			return false, unexpected(resp, body)
		}
		return true, json.Unmarshal(body, &accepted)
	})
	if err != nil {
		return err
	}
	v.crashed = accepted.Target
	start := time.Now()
	var c *clusterState
	err = v.poll("waiting for a new leader", func() (bool, error) {
		var err error
		if c, err = v.cluster(); err != nil {
			return false, err
		}
		return c.Leader != "" && c.Leader != v.crashed && c.Term > v.term, nil
	})
	if err != nil {
		return err
	}
	v.ok("crashed leader %s; %s took over in term %d within %s", v.crashed, c.Leader, c.Term, time.Since(start).Round(10*time.Millisecond))
	return nil
}

// dataSurvived reads the pre-crash write back and updates it. Until the
// proxy's health checks notice the crashed node, requests that reach it are
// answered 503, so both steps retry. The write carries a client session
// (Bastion-Client-Id and Bastion-Seq): the cluster applies it exactly once
// however many attempts reach it.
func (v *verifier) dataSurvived() error {
	if err := v.poll("reading the pre-crash write", func() (bool, error) { return true, v.readBack() }); err != nil {
		return err
	}
	value := "rewritten after failover"
	hdr := map[string]string{
		"If-Match":          v.etag,
		"Bastion-Client-Id": fmt.Sprintf("verify-%d", time.Now().UnixNano()),
		"Bastion-Seq":       "1",
	}
	var attempts int
	err := v.poll("writing after failover", func() (bool, error) {
		attempts++
		resp, body, err := v.do(http.MethodPut, v.keyPath(), []byte(value), hdr)
		if err != nil {
			return false, err
		}
		if resp.StatusCode != http.StatusOK {
			return false, unexpected(resp, body)
		}
		v.etag = resp.Header.Get("ETag")
		return true, nil
	})
	if err != nil {
		return err
	}
	v.value = value
	if err := v.poll("reading the new value", func() (bool, error) { return true, v.readBack() }); err != nil {
		return err
	}
	v.ok("the pre-crash write survived; a compare-and-swap after failover committed exactly once (version %s, %d attempt(s))", v.etag, attempts)
	return nil
}

func (v *verifier) recovered() error {
	var (
		index    uint64
		diverged bool
	)
	err := v.poll("waiting for "+v.crashed+" to restart and catch up", func() (bool, error) {
		c, err := v.cluster()
		if err != nil {
			return false, err
		}
		for _, n := range c.Nodes {
			if !n.Running || (n.State != "leader" && n.State != "follower") {
				return false, fmt.Errorf("%s is %s", n.ID, n.State)
			}
		}
		found, agree := false, false
		if index, found, agree = agreement(c.Nodes); !found {
			return false, errors.New("replicas have not reached a common checkpoint yet")
		}
		if !agree {
			diverged = true
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	if diverged {
		return fmt.Errorf("replicas hold different state at log index %d", index)
	}
	v.ok("%s recovered from its encrypted log; all replicas hold identical state at log index %d", v.crashed, index)
	return nil
}

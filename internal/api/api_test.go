package api_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Vish-2101/bastion/internal/node"
	"github.com/Vish-2101/bastion/internal/testutil"
)

// syncBuffer collects logs from all goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func start(t *testing.T, opts ...testutil.Options) (*testutil.Cluster, string) {
	t.Helper()
	c := testutil.StartCluster(t, 1, opts...)
	return c, c.URLs[0]
}

func session(t *testing.T, c *testutil.Cluster, base string) (token, playground string) {
	t.Helper()
	resp, body := c.Do(http.MethodPost, base+"/v1/demo/session", "", nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("session: %d %s", resp.StatusCode, body)
	}
	var s struct{ Token, Playground string }
	if err := json.Unmarshal(body, &s); err != nil {
		t.Fatal(err)
	}
	return s.Token, s.Playground
}

func expect(t *testing.T, resp *http.Response, body []byte, status int) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("%s %s: got %d, want %d: %s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, status, body)
	}
	if status >= 400 {
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Fatalf("error response has Content-Type %q, want application/problem+json", ct)
		}
		var p struct {
			Type, Title string
			Status      int
		}
		if err := json.Unmarshal(body, &p); err != nil || p.Status != status || !strings.HasPrefix(p.Type, "urn:bastion:problem:") {
			t.Fatalf("malformed problem document: %s", body)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	c, base := start(t)
	want := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
	}
	for _, path := range []string{"/v1/cluster", "/healthz", "/nope"} {
		resp, _ := c.Do(http.MethodGet, base+path, c.Tokens["reader"], nil, nil)
		for k, v := range want {
			if got := resp.Header.Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", path, k, got, v)
			}
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "sandbox") {
			t.Errorf("%s: API CSP %q", path, csp)
		}
		if resp.Header.Get("X-Request-Id") == "" {
			t.Errorf("%s: no request ID", path)
		}
		if resp.Header.Get("Server") != "" {
			t.Errorf("%s: Server header leaks %q", path, resp.Header.Get("Server"))
		}
	}
	resp, body := c.Do(http.MethodGet, base+"/", "", nil, nil)
	csp := resp.Header.Get("Content-Security-Policy")
	for _, d := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "require-trusted-types-for 'script'", "base-uri 'none'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("dashboard CSP %q lacks %q", csp, d)
		}
	}
	if strings.Contains(csp, "unsafe-") {
		t.Errorf("dashboard CSP allows unsafe sources: %q", csp)
	}
	if bytes.Contains(body, []byte("<script>")) || bytes.Contains(body, []byte(" style=")) || bytes.Contains(body, []byte(" onclick=")) {
		t.Error("dashboard HTML contains inline script or style, which the CSP would block")
	}
}

func TestAuthentication(t *testing.T) {
	c, base := start(t)
	resp, body := c.Do(http.MethodGet, base+"/v1/whoami", "", nil, nil)
	expect(t, resp, body, http.StatusUnauthorized)
	if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatal("401 without a Bearer challenge")
	}
	for _, bad := range []string{"bst_not-a-real-token", "Basic dXNlcjpwYXNz", "bsd_" + strings.Repeat("A", 70)} {
		req, _ := http.NewRequest(http.MethodGet, base+"/v1/whoami", nil)
		if strings.HasPrefix(bad, "Basic") {
			req.Header.Set("Authorization", bad)
		} else {
			req.Header.Set("Authorization", "Bearer "+bad)
		}
		resp, err := c.Client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("credential %.12q… accepted: %d", bad, resp.StatusCode)
		}
	}
	token, _ := session(t, c, base)
	tampered := token[:len(token)-2] + map[bool]string{true: "AA", false: "BB"}[!strings.HasSuffix(token, "AA")]
	resp, body = c.Do(http.MethodGet, base+"/v1/whoami", tampered, nil, nil)
	expect(t, resp, body, http.StatusUnauthorized)
}

func TestAuthorization(t *testing.T) {
	c, base := start(t)
	reader, writer, admin := c.Tokens["reader"], c.Tokens["writer"], c.Tokens["admin"]
	k := func(tenant string) string { return base + "/v1/tenants/" + tenant + "/keys/item" }

	resp, body := c.Do(http.MethodPut, k("acme"), writer, []byte("v"), nil)
	expect(t, resp, body, http.StatusOK)
	resp, body = c.Do(http.MethodGet, k("acme"), reader, nil, nil)
	expect(t, resp, body, http.StatusOK)
	resp, body = c.Do(http.MethodPut, k("acme"), reader, []byte("v"), nil)
	expect(t, resp, body, http.StatusForbidden) // readers cannot write
	resp, body = c.Do(http.MethodPut, k("globex"), writer, []byte("v"), nil)
	expect(t, resp, body, http.StatusForbidden) // tenant not granted
	resp, body = c.Do(http.MethodGet, k("globex"), reader, nil, nil)
	expect(t, resp, body, http.StatusForbidden)
	resp, body = c.Do(http.MethodGet, base+"/metrics", writer, nil, nil)
	expect(t, resp, body, http.StatusForbidden)
	resp, body = c.Do(http.MethodGet, base+"/metrics", admin, nil, nil)
	expect(t, resp, body, http.StatusOK)
	if !bytes.Contains(body, []byte("bastion_raft_term")) {
		t.Fatal("metrics lack Raft gauges")
	}

	demo, play := session(t, c, base)
	otherDemo, otherPlay := session(t, c, base)
	resp, body = c.Do(http.MethodPut, k(play), demo, []byte("mine"), nil)
	expect(t, resp, body, http.StatusOK)
	resp, body = c.Do(http.MethodGet, k(play), otherDemo, nil, nil)
	expect(t, resp, body, http.StatusForbidden) // another visitor's playground
	resp, body = c.Do(http.MethodPut, k(otherPlay), demo, []byte("x"), nil)
	expect(t, resp, body, http.StatusForbidden)
	resp, body = c.Do(http.MethodPut, k("demo"), demo, []byte("x"), nil)
	expect(t, resp, body, http.StatusForbidden) // demo data is read-only
	resp, body = c.Do(http.MethodGet, k("acme"), demo, nil, nil)
	expect(t, resp, body, http.StatusForbidden)
	resp, body = c.Do(http.MethodGet, base+"/metrics", demo, nil, nil)
	expect(t, resp, body, http.StatusForbidden)
}

func TestInputValidation(t *testing.T) {
	c, base := start(t)
	w := c.Tokens["writer"]
	demo, play := session(t, c, base)
	cases := []struct {
		name, method, path, token string
		body                      []byte
		headers                   map[string]string
		status                    int
	}{
		{"invalid tenant", "GET", "/v1/tenants/ac$me/keys/k", w, nil, nil, 400},
		{"control character in key", "PUT", "/v1/tenants/acme/keys/a%0Ab", w, []byte("v"), nil, 400},
		{"dot segment", "GET", "/v1/tenants/acme/keys/a/%2E%2E/b", w, nil, nil, 400},
		{"bad consistency", "GET", "/v1/tenants/acme/keys/k?consistency=eventual", w, nil, nil, 400},
		{"bad list limit", "GET", "/v1/tenants/acme/keys?limit=100000", w, nil, nil, 400},
		{"weak ETag", "PUT", "/v1/tenants/acme/keys/k", w, []byte("v"), map[string]string{"If-Match": `W/"3"`}, 400},
		{"both preconditions", "PUT", "/v1/tenants/acme/keys/k", w, []byte("v"), map[string]string{"If-Match": `"3"`, "If-None-Match": "*"}, 400},
		{"half a session", "PUT", "/v1/tenants/acme/keys/k", w, []byte("v"), map[string]string{"Bastion-Client-Id": "c1"}, 400},
		{"zero sequence", "PUT", "/v1/tenants/acme/keys/k", w, []byte("v"), map[string]string{"Bastion-Client-Id": "c1", "Bastion-Seq": "0"}, 400},
		{"oversized playground value", "PUT", "/v1/tenants/" + play + "/keys/k", demo, bytes.Repeat([]byte("x"), 5000), nil, 413},
		{"txn unknown field", "POST", "/v1/tenants/acme/txn", w, []byte(`{"then":[{"op":"put","key":"k"}],"evil":1}`), map[string]string{"Content-Type": "application/json"}, 400},
		{"txn trailing data", "POST", "/v1/tenants/acme/txn", w, []byte(`{"then":[{"op":"put","key":"k"}]} {}`), nil, 400},
		{"txn wrong content type", "POST", "/v1/tenants/acme/txn", w, []byte(`{}`), map[string]string{"Content-Type": "text/plain"}, 400},
		{"txn without ops", "POST", "/v1/tenants/acme/txn", w, []byte(`{"then":[]}`), nil, 400},
		{"txn ambiguous condition", "POST", "/v1/tenants/acme/txn", w, []byte(`{"if":[{"key":"k","version":1,"exists":true}],"then":[{"op":"delete","key":"k"}]}`), nil, 400},
		{"txn oversized body", "POST", "/v1/tenants/acme/txn", w, append([]byte(`{"then":[{"op":"put","key":"k","value":"`), bytes.Repeat([]byte("A"), 3<<20)...), nil, 400},
		{"chaos bad target", "POST", "/v1/chaos", c.Tokens["admin"], []byte(`{"action":"crash","target":"nobody"}`), nil, 400},
		{"chaos bad action", "POST", "/v1/chaos", c.Tokens["admin"], []byte(`{"action":"meteor","target":"leader"}`), nil, 400},
		{"unknown route", "GET", "/v1/secret-admin", w, nil, nil, 404},
		{"wrong method", "PATCH", "/v1/tenants/acme/keys/k", w, nil, nil, 405},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := c.Do(tc.method, base+tc.path, tc.token, tc.body, tc.headers)
			expect(t, resp, body, tc.status)
		})
	}
}

func TestConditionalWritesAndExactlyOnce(t *testing.T) {
	c, base := start(t)
	w := c.Tokens["writer"]
	url := base + "/v1/tenants/acme/keys/doc"
	resp, body := c.Do(http.MethodPut, url, w, []byte("v1"), map[string]string{"If-None-Match": "*"})
	expect(t, resp, body, http.StatusOK)
	etag := resp.Header.Get("ETag")
	resp, body = c.Do(http.MethodPut, url, w, []byte("v2"), map[string]string{"If-Match": etag})
	expect(t, resp, body, http.StatusOK)
	resp, body = c.Do(http.MethodPut, url, w, []byte("v3"), map[string]string{"If-Match": etag}) // stale
	expect(t, resp, body, http.StatusPreconditionFailed)
	if !bytes.Contains(body, []byte("current_version")) {
		t.Fatal("412 should report the current version")
	}

	// A retried create with the same session headers returns the original
	// success instead of failing its own precondition.
	hdr := map[string]string{"If-None-Match": "*", "Bastion-Client-Id": "app-1", "Bastion-Seq": "1"}
	first, b1 := c.Do(http.MethodPut, base+"/v1/tenants/acme/keys/once", w, []byte("x"), hdr)
	expect(t, first, b1, http.StatusOK)
	retry, b2 := c.Do(http.MethodPut, base+"/v1/tenants/acme/keys/once", w, []byte("x"), hdr)
	expect(t, retry, b2, http.StatusOK)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("retry result %s differs from original %s", b2, b1)
	}
	resp, body = c.Do(http.MethodPut, base+"/v1/tenants/acme/keys/once", w, []byte("x"), map[string]string{"If-None-Match": "*"})
	expect(t, resp, body, http.StatusPreconditionFailed) // without a session it is a new request

	resp, body = c.Do(http.MethodPost, base+"/v1/tenants/acme/txn", w,
		[]byte(`{"if":[{"key":"doc","exists":true}],"then":[{"op":"put","key":"a","value":"MQ=="},{"op":"delete","key":"doc"}]}`), nil)
	expect(t, resp, body, http.StatusOK)
	if !bytes.Contains(body, []byte(`"succeeded":true`)) {
		t.Fatalf("txn: %s", body)
	}
}

func TestCrossOriginWritesAreRefused(t *testing.T) {
	c, base := start(t)
	demo, play := session(t, c, base)
	url := base + "/v1/tenants/" + play + "/keys/k"
	resp, body := c.Do(http.MethodPut, url, demo, []byte("x"), map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"})
	expect(t, resp, body, http.StatusForbidden)
	resp, body = c.Do(http.MethodPut, url, demo, []byte("x"), map[string]string{"Sec-Fetch-Site": "same-origin"})
	expect(t, resp, body, http.StatusOK)
}

func TestHostAllowList(t *testing.T) {
	c, base := start(t, func(cfg *node.Config) { cfg.AllowedHosts = []string{"bastion.example"} })
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/cluster", nil)
	req.Host = "evil.example"
	resp, err := c.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("unknown Host: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, base+"/healthz", nil)
	req.Host = "127.0.0.1"
	resp, err = c.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health checks must work under any Host: %d", resp.StatusCode)
	}
}

func TestRateLimits(t *testing.T) {
	c, base := start(t, func(cfg *node.Config) { cfg.IPRate, cfg.IPBurst = 1, 5 })
	var limited *http.Response
	for range 20 {
		resp, _ := c.Do(http.MethodGet, base+"/v1/whoami", "", nil, nil)
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = resp
			break
		}
	}
	if limited == nil {
		t.Fatal("no request was rate limited")
	}
	if limited.Header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	if resp, _ := c.Do(http.MethodGet, base+"/healthz", "", nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatal("health checks must not be rate limited")
	}
}

func TestChaosIsSerialized(t *testing.T) {
	c, base := start(t)
	demo, _ := session(t, c, base)
	h := map[string]string{"Content-Type": "application/json"}
	resp, body := c.Do(http.MethodPost, base+"/v1/chaos", demo, []byte(`{"action":"isolate","target":"node1"}`), h)
	expect(t, resp, body, http.StatusAccepted)
	resp, body = c.Do(http.MethodPost, base+"/v1/chaos", c.Tokens["admin"], []byte(`{"action":"crash","target":"node1"}`), h)
	expect(t, resp, body, http.StatusConflict)
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("409 without Retry-After")
	}
}

func TestLogsNeverContainSecrets(t *testing.T) {
	logs := &syncBuffer{}
	c, base := start(t, func(cfg *node.Config) {
		cfg.Logger = slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	secretValue := "card-4111111111111111"
	secretKey := "customers/alice-ssn-123-45-6789"
	w := c.Tokens["writer"]
	c.Do(http.MethodPut, base+"/v1/tenants/acme/keys/"+secretKey, w, []byte(secretValue), nil)
	c.Do(http.MethodGet, base+"/v1/tenants/acme/keys/"+secretKey, w, nil, nil)
	c.Do(http.MethodGet, base+"/v1/whoami", "bst_wrong-token-for-logging-test", nil, nil)
	out := logs.String()
	for _, secret := range []string{secretValue, secretKey, "alice-ssn", w, "bst_wrong-token"} {
		if strings.Contains(out, secret) {
			t.Fatalf("logs contain %q", secret)
		}
	}
	if !strings.Contains(out, `"key_hash"`) || !strings.Contains(out, `"principal":"token:writer"`) {
		t.Fatal("audit fields missing from the logs")
	}
}

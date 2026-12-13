package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTokenFile(t *testing.T, recs ...TokenRecord) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.json")
	if err := SaveTokenFile(path, &TokenFile{Version: 1, Tokens: recs}); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTokens(t *testing.T) {
	token, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, TokenPrefix) || len(token) != len(TokenPrefix)+43 {
		t.Fatalf("unexpected token format %q", token)
	}
	exp := time.Now().Add(-time.Minute)
	expiredToken, expiredHash, _ := NewToken()
	path := newTokenFile(t,
		TokenRecord{ID: "t1", Name: "alice", Role: RoleWriter, Tenants: []string{"acme"}, SHA256: hash},
		TokenRecord{ID: "t2", Name: "old", Role: RoleReader, Tenants: []string{"acme"}, SHA256: expiredHash, ExpiresAt: &exp},
	)
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), token) {
		t.Fatal("the token file stores a raw token")
	}
	a, err := New(Config{TokensFile: path})
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Authenticate("Bearer " + token)
	if err != nil || p.Name != "token:alice" || p.Role != RoleWriter {
		t.Fatalf("got %+v, %v", p, err)
	}
	if _, err := a.Authenticate("bearer " + token); err != nil {
		t.Fatal("the auth scheme is case-insensitive")
	}
	if _, err := a.Authenticate("Bearer " + expiredToken); err != ErrExpired {
		t.Fatalf("expired token: %v", err)
	}
	for _, h := range []string{"", "Bearer", "Bearer ", "Token " + token, "Bearer " + token + "x", "Bearer " + strings.Repeat("a", 600)} {
		if _, err := a.Authenticate(h); err == nil {
			t.Errorf("accepted %.20q", h)
		}
	}
}

func TestTokenRevocationIsPickedUp(t *testing.T) {
	token, hash, _ := NewToken()
	path := newTokenFile(t, TokenRecord{ID: "t1", Name: "alice", Role: RoleAdmin, SHA256: hash})
	now := time.Now()
	a, err := New(Config{TokensFile: path, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate("Bearer " + token); err != nil {
		t.Fatal(err)
	}
	if err := SaveTokenFile(path, &TokenFile{Version: 1}); err != nil {
		t.Fatal(err)
	}
	future := now.Add(time.Minute)
	_ = os.Chtimes(path, future, future)
	now = now.Add(10 * time.Second)
	if _, err := a.Authenticate("Bearer " + token); err == nil {
		t.Fatal("revoked token still accepted")
	}
}

func TestInvalidTokenFilesAreRejected(t *testing.T) {
	_, hash, _ := NewToken()
	bad := []TokenRecord{
		{ID: "a", Name: "x", Role: "superuser", SHA256: hash},
		{ID: "b", Name: "x", Role: RoleWriter, SHA256: hash},                           // no tenants
		{ID: "c", Name: "x y", Role: RoleAdmin, SHA256: hash},                          // bad name
		{ID: "d", Name: "x", Role: RoleAdmin, SHA256: "abc"},                           // bad hash
		{ID: "e", Name: "x", Role: RoleReader, Tenants: []string{"a/b"}, SHA256: hash}, // bad tenant
	}
	for _, rec := range bad {
		path := newTokenFile(t, rec)
		if _, err := New(Config{TokensFile: path}); err == nil {
			t.Errorf("record %s accepted", rec.ID)
		}
	}
	path := filepath.Join(t.TempDir(), "tokens.json")
	_ = os.WriteFile(path, []byte(`{"version":1,"tokens":[],"admin_backdoor":true}`), 0o600)
	if _, err := New(Config{TokensFile: path}); err == nil {
		t.Error("unknown fields accepted")
	}
}

func TestDemoSessions(t *testing.T) {
	now := time.Now()
	secret := []byte(strings.Repeat("k", 32))
	a, err := New(Config{DemoSecret: secret, DemoTTL: time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	token, p, err := a.IssueSession()
	if err != nil {
		t.Fatal(err)
	}
	if p.Role != RoleDemo || !strings.HasPrefix(p.Playground, PlaygroundPrefix) {
		t.Fatalf("session principal %+v", p)
	}
	if _, err := a.Authenticate("Bearer " + token); err != nil {
		t.Fatal(err)
	}
	other, _ := New(Config{DemoSecret: []byte(strings.Repeat("z", 32))})
	if _, err := other.Authenticate("Bearer " + token); err == nil {
		t.Fatal("session verified under another secret")
	}
	raw := []byte(token)
	for i := len(SessionPrefix); i < len(raw); i++ {
		mutated := append([]byte(nil), raw...)
		mutated[i] ^= 0x01
		if _, err := a.Authenticate("Bearer " + string(mutated)); err == nil {
			t.Fatalf("session with byte %d flipped was accepted", i)
		}
	}
	now = now.Add(2 * time.Hour)
	if _, err := a.Authenticate("Bearer " + token); err != ErrExpired {
		t.Fatalf("expired session: %v", err)
	}
	if _, err := New(Config{DemoSecret: []byte("short")}); err == nil {
		t.Fatal("short demo secret accepted")
	}
	disabled, _ := New(Config{})
	if _, _, err := disabled.IssueSession(); err == nil {
		t.Fatal("sessions issued with the demo disabled")
	}
	if _, err := disabled.Authenticate("Bearer " + token); err == nil {
		t.Fatal("session accepted with the demo disabled")
	}
}

func TestRBAC(t *testing.T) {
	admin := &Principal{Role: RoleAdmin}
	writer := &Principal{Role: RoleWriter, Tenants: []string{"acme"}}
	reader := &Principal{Role: RoleReader, Tenants: []string{"acme"}}
	star := &Principal{Role: RoleReader, Tenants: []string{"*"}}
	demo := &Principal{Role: RoleDemo, Playground: "play-1"}
	cases := []struct {
		p      *Principal
		perm   Permission
		tenant string
		want   bool
	}{
		{admin, PermWrite, "anything", true},
		{admin, PermMetrics, "", true},
		{writer, PermWrite, "acme", true},
		{writer, PermWrite, "globex", false},
		{writer, PermChaos, "", false},
		{writer, PermMetrics, "", false},
		{reader, PermRead, "acme", true},
		{reader, PermWrite, "acme", false},
		{star, PermRead, "globex", true},
		{star, PermWrite, "globex", false},
		{demo, PermWrite, "play-1", true},
		{demo, PermWrite, "play-2", false},
		{demo, PermRead, "play-2", false},
		{demo, PermRead, DemoTenant, true},
		{demo, PermWrite, DemoTenant, false},
		{demo, PermChaos, "", true},
		{demo, PermMetrics, "", false},
		{nil, PermRead, "acme", false},
		{&Principal{Role: "unknown"}, PermRead, "acme", false},
	}
	for _, tc := range cases {
		if got := tc.p.Can(tc.perm, tc.tenant); got != tc.want {
			role := Role("nil")
			if tc.p != nil {
				role = tc.p.Role
			}
			t.Errorf("%s.Can(%s, %q) = %v, want %v", role, tc.perm, tc.tenant, got, tc.want)
		}
	}
}

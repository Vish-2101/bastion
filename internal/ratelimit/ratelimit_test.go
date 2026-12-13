package ratelimit

import (
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestTokenBucket(t *testing.T) {
	now := time.Unix(0, 0)
	l := New(2, 4, 100)
	l.now = func() time.Time { return now }
	for i := range 4 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("burst request %d refused", i)
		}
	}
	ok, wait := l.Allow("a")
	if ok || wait <= 0 || wait > time.Second {
		t.Fatalf("over the burst: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("keys must have separate buckets")
	}
	now = now.Add(500 * time.Millisecond) // refills one token at 2/s
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("bucket did not refill")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("bucket over-refilled")
	}
}

func TestMemoryIsBounded(t *testing.T) {
	l := New(1, 1, 1000)
	for i := range 50_000 {
		l.Allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String())
	}
	if n := l.Len(); n > 1000 {
		t.Fatalf("%d keys tracked, limit 1000", n)
	}
}

func req(remote string, xff ...string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	for _, h := range xff {
		r.Header.Add("X-Forwarded-For", h)
	}
	return r
}

func TestClientIP(t *testing.T) {
	c, err := NewClientIP([]string{"10.0.0.0/8", "192.168.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		r    *http.Request
		want string
	}{
		// Direct clients cannot spoof their address with the header.
		{req("203.0.113.9:5000", "1.2.3.4"), "203.0.113.9"},
		// A trusted proxy's header is used: the rightmost untrusted hop.
		{req("10.1.2.3:443", "1.2.3.4, 198.51.100.7"), "198.51.100.7"},
		// A client-supplied prefix before the proxy's entry is ignored.
		{req("10.1.2.3:443", "6.6.6.6", "198.51.100.7, 10.9.9.9"), "198.51.100.7"},
		{req("192.168.1.1:443", "198.51.100.7"), "198.51.100.7"},
		// Malformed chains fall back to the proxy itself.
		{req("10.1.2.3:443", "not-an-ip"), "10.1.2.3"},
		{req("[::ffff:10.1.2.3]:443", "198.51.100.7"), "198.51.100.7"},
	}
	for i, tc := range cases {
		if got := c.Of(tc.r).String(); got != tc.want {
			t.Errorf("case %d: got %s, want %s", i, got, tc.want)
		}
	}
	if _, err := NewClientIP([]string{"not a cidr"}); err == nil {
		t.Error("invalid proxy accepted")
	}
}

func TestIPv6ClientsShareTheirSlash64(t *testing.T) {
	a := Key(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	b := Key(netip.MustParseAddr("2001:db8:1:2:bbbb::2"))
	c := Key(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b || a == c {
		t.Fatalf("keys %s %s %s", a, b, c)
	}
	if Key(netip.MustParseAddr("192.0.2.1")) != "192.0.2.1" {
		t.Fatal("IPv4 keys are addresses")
	}
}

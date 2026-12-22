package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRealIP(t *testing.T) {
	tp := NewTrustedProxies("10.0.0.0/8,::1")
	cases := []struct {
		name, remote, xff, want string
	}{
		{"untrusted peer, its X-Forwarded-For is ignored", "198.51.100.7:4000", "203.0.113.9", "198.51.100.7"},
		{"trusted proxy, the client it saw", "10.0.0.2:4000", "203.0.113.9", "203.0.113.9"},
		// a proxy like Cloudflare appends to whatever the client sent: the
		// client-chosen leftmost entry must not win
		{"trusted proxy, client prepended a fake entry", "10.0.0.2:4000", "1.2.3.4, 203.0.113.9", "203.0.113.9"},
		{"trusted proxy, several hops", "10.0.0.2:4000", "203.0.113.9, 10.0.0.5", "203.0.113.9"},
		{"ipv6 peer keeps no brackets", "[2001:db8::1]:4000", "", "2001:db8::1"},
		{"ipv6 trusted proxy", "[::1]:4000", "2001:db8::7", "2001:db8::7"},
		{"ipv6 with a zone", "[fe80::1%eth0]:4000", "", "fe80::1"},
		{"ipv4-mapped ipv6", "[::ffff:198.51.100.7]:4000", "", "198.51.100.7"},
		{"trusted proxy added the client's port", "10.0.0.2:4000", "1.2.3.4, 203.0.113.9:5555", "203.0.113.9"},
		{"trusted proxy added an ipv6 client's port", "10.0.0.2:4000", "1.2.3.4, [2001:db8::7]:5555", "2001:db8::7"},
		// what is left of an unreadable entry can't be verified: keep the
		// last known hop instead of believing it
		{"trusted proxy sent garbage", "10.0.0.2:4000", "not-an-ip", "10.0.0.2"},
		{"garbage after a client-chosen entry", "10.0.0.2:4000", "1.2.3.4, unknown", "10.0.0.2"},
		{"garbage behind a trusted hop", "10.0.0.2:4000", "1.2.3.4, unknown, 10.0.0.5", "10.0.0.5"},
		{"peer without a port", "198.51.100.7", "", "198.51.100.7"},
		{"peer that isn't an ip", "@", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = c.remote
			if c.xff != "" {
				r.Header.Set("X-Forwarded-For", c.xff)
			}
			var got string
			RealIP(tp)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = ClientIP(r)
			})).ServeHTTP(httptest.NewRecorder(), r)
			if got != c.want {
				t.Errorf("ClientIP = %q, want %q", got, c.want)
			}
		})
	}
}

// a proxy may add its own X-Forwarded-For header after the client's instead of
// extending it: the client's header must not win
func TestRealIP_SeparateForwardedForHeaders(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.2:4000"
	r.Header.Add("X-Forwarded-For", "1.2.3.4")
	r.Header.Add("X-Forwarded-For", "203.0.113.9")
	var got string
	RealIP(NewTrustedProxies("10.0.0.0/8"))(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = ClientIP(r)
	})).ServeHTTP(httptest.NewRecorder(), r)
	if got != "203.0.113.9" {
		t.Errorf("ClientIP = %q, want 203.0.113.9 (the proxy's entry)", got)
	}
}

// without RealIP in the chain (a handler test), ClientIP uses the peer and
// never trusts X-Forwarded-For
func TestClientIP_WithoutRealIPIgnoresForwardedFor(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "[2001:db8::1]:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := ClientIP(r); got != "2001:db8::1" {
		t.Errorf("ClientIP = %q, want 2001:db8::1", got)
	}
}

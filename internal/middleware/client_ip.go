package middleware

import (
	"context"
	"net/http"
	"net/netip"
)

type clientIPKey struct{}

// RealIP resolves the client IP once per request and stores it in the
// request context for ClientIP
//
// X-Forwarded-For is only honoured when the peer is in TRUSTED_PROXIES (see
// TrustedProxies.ClientIP), so a client can't choose the IP that lands in
// sessions and the audit log by sending the header itself
func RealIP(tp *TrustedProxies) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := normalizeIP(tp.ClientIP(r))
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey{}, ip)))
		})
	}
}

// ClientIP returns the client IP that RealIP resolved, or "" when it isn't an
// IP address. Without RealIP in the chain (handler tests) it falls back to the
// peer address and never reads X-Forwarded-For
//
// the result is always a bare, canonical IP (no port, brackets or zone), safe
// to store in an inet column
func ClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	return normalizeIP(stripPort(r.RemoteAddr))
}

// normalizeIP returns s as a canonical IP string, or "" when s isn't one:
// "[::1]" and "fe80::1%eth0" become "::1" and "fe80::1", an IPv4-mapped
// "::ffff:192.0.2.1" becomes "192.0.2.1"
func normalizeIP(s string) string {
	if len(s) > 1 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.WithZone("").Unmap().String()
}

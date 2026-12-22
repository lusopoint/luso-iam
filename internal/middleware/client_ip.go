package middleware

import (
	"context"
	"net/http"
	"net/netip"
)

type clientIPKey struct{}

// RealIP finds the client IP of each request and stores it for ClientIP
// X-Forwarded-For is only read from trusted proxies, so clients can't fake their IP
func RealIP(tp *TrustedProxies) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := normalizeIP(tp.ClientIP(r))
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey{}, ip)))
		})
	}
}

// ClientIP returns the client IP without a port, or "" when it isn't valid
// without RealIP (in handler tests) it uses the address of the connection
func ClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	return normalizeIP(stripPort(r.RemoteAddr))
}

// normalizeIP cleans up an IP, or returns "" when s isn't one
// examples: "[::1]" -> "::1", "::ffff:192.0.2.1" -> "192.0.2.1"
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

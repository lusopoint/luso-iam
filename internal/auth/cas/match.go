package cas

import (
	"net/url"
	"regexp"
	"strings"
)

// placeholders for the LIKE wildcards, so they don't get mixed up with an
// escaped % or _
const (
	anyRun = "\x00" // %
	anyOne = "\x01" // _
)

// hostAllowed checks that serviceURL is on the host named in the pattern
//
// LIKE only compares text, so "https://app.example.com%" also matches
// https://app.example.com.evil.net, which would then receive the login ticket
//
// inside the host:
//   - % matches any part of the host, but never goes past it
//   - % at the end only allows a port, or one more part after a dot or colon
//     ("10.0.0.%", "localhost:%")
//   - _ matches one character, but not a dot
//
// a pattern without a host ("https://%" or "%") allows every site
func hostAllowed(likePattern, serviceURL string) bool {
	p := likeTokens(likePattern)
	if prefix, ok := strings.CutSuffix(p, anyRun); ok &&
		(strings.HasPrefix("https://", prefix) || strings.HasPrefix("http://", prefix)) {
		return true
	}

	scheme, rest, ok := strings.Cut(p, "://")
	if !ok {
		scheme, rest = anyRun, p
	}
	host := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host = rest[:i]
	}
	// no wildcard in the host, so LIKE already compared it exactly
	if !strings.ContainsAny(scheme+host, anyRun+anyOne) {
		return true
	}
	if host == anyRun {
		return true
	}

	u, err := url.Parse(serviceURL)
	if err != nil {
		return false
	}
	return hostRegexp(host).MatchString(strings.ToLower(u.Host))
}

// hostRegexp turns the host part of a pattern into a regexp
func hostRegexp(host string) *regexp.Regexp {
	host = strings.ToLower(host)
	var b strings.Builder
	b.WriteString(`^`)
	for i, r := range host {
		switch string(r) {
		case anyRun:
			switch {
			case i < len(host)-1:
				b.WriteString(`.*`)
			case strings.HasSuffix(host[:i], ".") || strings.HasSuffix(host[:i], ":"):
				b.WriteString(`[^.]*`)
			default:
				b.WriteString(`(:[0-9]+)?`)
			}
		case anyOne:
			b.WriteString(`[^.]`)
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString(`$`)
	return regexp.MustCompile(b.String())
}

// likeTokens replaces % and _ with anyRun and anyOne, except when escaped with \
func likeTokens(pattern string) string {
	var b strings.Builder
	escaped := false
	for _, r := range pattern {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == '%':
			b.WriteString(anyRun)
		case r == '_':
			b.WriteString(anyOne)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

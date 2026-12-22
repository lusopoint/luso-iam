package cas

import (
	"net/url"
	"regexp"
	"strings"
)

// stand-ins for the LIKE wildcards once escapes are resolved, so an escaped
// (literal) % or _ can't be mistaken for one
const (
	anyRun = "\x00" // %
	anyOne = "\x01" // _
)

// hostAllowed reports whether serviceURL really is on the host its LIKE
// pattern names. LIKE compares plain text, so a wildcard also runs across
// the end of the host: "https://app.example.com%" (what registering
// https://app.example.com stores) matches https://app.example.com.evil.net
// and https://app.example.com@evil.net, and "https://%.example.com/%" matches
// https://evil.net/x.example.com/. Any of those would receive the redirect
// and the service ticket
//
// it only narrows a LIKE match, it doesn't replace it. Within the host:
//   - % matches any part of the host, never past it
//   - a % that ends the host adds a port, or one more label (or port) when it
//     follows a dot or colon ("10.0.0.%", "localhost:%")
//   - _ matches one character other than a dot
//
// a pattern with no host at all ("https://%", "%") still allows every site,
// someone wrote that on purpose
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
	// no wildcard up to the end of the host: LIKE already compared it exactly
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

// hostRegexp turns the host part of a tokenized LIKE pattern into a regexp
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

// likeTokens resolves the backslash escapes of a LIKE pattern and replaces
// its wildcards with anyRun / anyOne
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

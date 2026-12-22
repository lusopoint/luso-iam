package cas

import "testing"

func TestHostAllowed(t *testing.T) {
	cases := []struct {
		pattern, url string
		want         bool
	}{
		// registering https://app.example.com stores this
		{"https://app.example.com%", "https://app.example.com", true},
		{"https://app.example.com%", "https://app.example.com/cas?x=1", true},
		{"https://app.example.com%", "https://app.example.com:8443/cas", true},
		{"https://app.example.com%", "https://app.example.com.evil.net/", false},
		{"https://app.example.com%", "https://app.example.community/", false},
		{"https://app.example.com%", "https://app.example.com@evil.net/", false},
		{"https://app.example.com%", "https://app.example.com:x@evil.net/", false},
		{"https://app.example.com%", `https://app.example.com\@evil.net/`, false},

		// the slash (or an exact pattern) already ends the host
		{"https://app.example.com/%", "https://app.example.com/a/b", true},
		{"https://app.example.com/%", "https://app.example.com/100%", true},
		{"https://app.example.com/cb", "https://app.example.com/cb", true},
		{`https://app.example.com/my\_page`, "https://app.example.com/my_page", true},

		// a wildcard in the host stays in the host
		{"https://%.example.com/%", "https://a.example.com/x", true},
		{"https://%.example.com/%", "https://a.b.example.com/x", true},
		{"https://%.example.com/%", "https://evil.net/a.example.com/x", false},
		{"https://%.example.com/%", "https://evil.net?a.example.com/x", false},
		{"https://%.example.com%", "https://a.example.com.evil.net/", false},
		{"http%://app.example.com/%", "https://app.example.com/x", true},
		{"http%://app.example.com/%", "https://evil.net/?u=://app.example.com/x", false},
		{"https://app_.corp/%", "https://app1.corp/x", true},
		{"https://my_app.com/%", "https://my/app.com/x", false},

		// partial addresses and ports
		{"http://10.0.0.%", "http://10.0.0.5:8080/x", true},
		{"http://10.0.0.%", "http://10.0.0.5.evil.net/x", false},
		{"http://localhost:%", "http://localhost:3000/x", true},
		{"http://localhost:%", "http://localhost:x@evil.net/", false},
		{"http://[::1]%", "http://[::1]:8080/x", true},

		// deliberately open to every site, as before
		{"%", "https://anything.example.net/x", true},
		{"http%", "https://anything.example.net/x", true},
		{"https://%", "https://anything.example.net/x", true},
		{"https://%/cas", "https://anything.example.net/cas", true},
	}
	for _, c := range cases {
		if got := hostAllowed(c.pattern, c.url); got != c.want {
			t.Errorf("hostAllowed(%q, %q) = %v, want %v", c.pattern, c.url, got, c.want)
		}
	}
}

package cas

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	authcas "github.com/lusopoint/lusoiam/internal/auth/cas"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
)

// sign-out only follows a destination the server knows: a registered CAS
// service or an allowed proxy origin, never an arbitrary site
func TestLogout_RedirectsOnlyToKnownDestinations(t *testing.T) {
	e := newEnv(t, true)
	app := fmt.Sprintf("https://cas-app-%d.example.com/home", atomic.AddInt64(&seq, 1))
	if _, err := sharedStore.CreateCASService(context.Background(), postgres.CreateCASServiceParams{
		Name: "app", ServiceURLPattern: app, MatchPattern: authcas.PatternToLike(app), ReleasedAttributes: []string{},
	}); err != nil {
		t.Fatalf("create cas service: %v", err)
	}

	cases := []struct{ name, query, want string }{
		{"no destination", "", "/cas/login"},
		{"registered cas service", "service=" + url.QueryEscape(app), app},
		{"registered cas service via url=", "url=" + url.QueryEscape(app), app},
		{"allowed proxy origin", "service=" + url.QueryEscape(proxyOrigin+"/bye"), proxyOrigin + "/bye"},
		{"unknown site", "service=" + url.QueryEscape("https://evil.example.net/login"), "/cas/login"},
		{"unknown site via url=", "url=" + url.QueryEscape("https://evil.example.net/login"), "/cas/login"},
		{"protocol-relative", "service=" + url.QueryEscape("//evil.example.net"), "/cas/login"},
		{"javascript url", "service=" + url.QueryEscape("javascript:alert(1)"), "/cas/login"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := e.do(httptest.NewRequest(http.MethodGet, "/cas/logout?"+c.query, nil))
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != c.want {
				t.Errorf("status %d Location %q, want 302 to %q", rec.Code, rec.Header().Get("Location"), c.want)
			}
		})
	}
}

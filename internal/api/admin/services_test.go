package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	authcas "github.com/lusopoint/lusoiam/internal/auth/cas"
)

// a service registered through the admin API accepts its own host and no
// other: the match is a prefix, which used to let app.example.com.evil.net
// (and evil.net/x.example.com with a wildcard host) receive service tickets
func TestCreateCASService_MatchesOnlyItsOwnHost(t *testing.T) {
	mux := newMux(t)
	adminSess := newSession(t, newUser(t, true).ID)
	svc := authcas.New(sharedStore)
	d := fmt.Sprintf("app%d.example.com", atomic.AddInt64(&seq, 1))

	for _, c := range []struct {
		pattern         string
		allowed, denied []string
	}{
		{"https://" + d,
			[]string{"https://" + d, "https://" + d + "/cas?x=1", "https://" + d + ":8443/"},
			[]string{"https://" + d + ".evil.net/", "https://" + d + "@evil.net/"}},
		{"https://%.wild-" + d + "/%",
			[]string{"https://a.wild-" + d + "/x"},
			[]string{"https://evil.net/a.wild-" + d + "/x"}},
	} {
		rec := adminRequest(t, mux, adminSess, http.MethodPost, "/admin/v1/cas-services",
			fmt.Sprintf(`{"name":"app","service_url_pattern":%q}`, c.pattern))
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status = %d, want 201 (body: %s)", c.pattern, rec.Code, rec.Body.String())
		}
		for _, u := range c.allowed {
			if _, err := svc.ResolveService(context.Background(), u); err != nil {
				t.Errorf("%s must allow %s: %v", c.pattern, u, err)
			}
		}
		for _, u := range c.denied {
			if _, err := svc.ResolveService(context.Background(), u); !errors.Is(err, authcas.ErrUnauthorizedService) {
				t.Errorf("%s must refuse %s, got err = %v", c.pattern, u, err)
			}
		}
	}
}

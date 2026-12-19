package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/auth/session"
	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

// sharedStore is nil when Postgres is unavailable; the DB-free unit tests in
// proxy_test.go still run, the integration tests below skip themselves.
var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	store, cleanup, err := postgrestest.Start(context.Background(), "iam_test_proxy")
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy: DB integration tests will skip, could not reach postgres (try `make compose-dev-up`): %v\n", err)
		os.Exit(m.Run())
	}
	sharedStore = store
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func requireDB(t *testing.T) {
	t.Helper()
	if sharedStore == nil {
		t.Skip("no postgres")
	}
}

var seq int64

func activeUser(t *testing.T) *postgres.User {
	t.Helper()
	n := atomic.AddInt64(&seq, 1)
	email := fmt.Sprintf("proxy-%d-%d@example.com", time.Now().UnixNano(), n)
	u, err := sharedStore.CreateUser(context.Background(), postgres.CreateUserParams{Email: &email})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func disable(t *testing.T, id pgtype.UUID) {
	t.Helper()
	s := "disabled"
	if _, err := sharedStore.UpdateUser(context.Background(), postgres.UpdateUserParams{ID: id, Status: &s}); err != nil {
		t.Fatalf("disable user: %v", err)
	}
}

func dbHandler() (*Handler, *session.Service) {
	signer := crypto.NewCookieSigner("proxy-test-secret-0123456789abcdef")
	sessions := session.New(session.Config{Store: sharedStore, Signer: signer})
	h := New(Config{Sessions: sessions, Store: sharedStore, BaseURL: "https://auth.example.com"})
	return h, sessions
}

// sessionCookie mints a session for an active user and returns the signed
// cookie, exactly as sign-in would set it on the browser.
func sessionCookie(t *testing.T, sessions *session.Service, userID pgtype.UUID) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := sessions.Create(context.Background(), rec, r, session.CreateParams{UserID: userID, ACR: "0", AMR: []string{"pwd"}}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == session.CookieName {
			return c
		}
	}
	t.Fatal("no session cookie was set")
	return nil
}

func TestVerify_SessionPath_StatusChecked(t *testing.T) {
	requireDB(t)
	h, sessions := dbHandler()
	user := activeUser(t)
	cookie := sessionCookie(t, sessions, user.ID) // minted while active

	do := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/proxy/verify", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.verify(w, r)
		return w
	}

	if w := do(); w.Code != http.StatusOK {
		t.Fatalf("active user: got %d, want 200", w.Code)
	} else if w.Header().Get("X-Auth-Sub") == "" {
		t.Error("active user: missing identity headers on 200")
	}

	// the session is still valid and unrevoked, but the account is now
	// disabled: forward auth must fail closed (the TOCTOU defence)
	disable(t, user.ID)
	if w := do(); w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user: got %d, want 401", w.Code)
	} else if w.Header().Get("X-Auth-Sub") != "" {
		t.Error("disabled user: identity headers must not be forwarded")
	}
}

func TestVerify_BearerPath_StatusChecked(t *testing.T) {
	requireDB(t)
	h, _ := dbHandler()
	user := activeUser(t)

	secret := "x"
	hash, err := crypto.HashPassword(secret)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	client, err := sharedStore.CreateOIDCClient(context.Background(), postgres.CreateOIDCClientParams{
		ID:                fmt.Sprintf("proxy-client-%d", atomic.AddInt64(&seq, 1)),
		SecretHash:        &hash,
		Name:              "Proxy Test",
		RedirectURIs:      []string{"https://app.example.com/cb"},
		AllowedScopes:     []string{"openid"},
		AllowedGrantTypes: []string{"authorization_code"},
		AccessTokenTTL:    time.Hour,
		RefreshTokenTTL:   30 * 24 * time.Hour,
		IDTokenTTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	tokenID := fmt.Sprintf("at_proxytest_%d", atomic.AddInt64(&seq, 1))
	if err := sharedStore.CreateOIDCAccessToken(context.Background(), postgres.CreateOIDCAccessTokenParams{
		ID:        tokenID,
		ClientID:  client.ID,
		UserID:    &user.ID,
		Scopes:    []string{"openid"},
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("create access token: %v", err)
	}

	do := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/proxy/verify", nil)
		r.Header.Set("Authorization", "Bearer "+tokenID)
		w := httptest.NewRecorder()
		h.verify(w, r)
		return w
	}

	if w := do(); w.Code != http.StatusOK {
		t.Fatalf("active user bearer: got %d, want 200", w.Code)
	}

	disable(t, user.ID)
	if w := do(); w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user bearer: got %d, want 401", w.Code)
	}
}

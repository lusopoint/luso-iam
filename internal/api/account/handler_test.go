package account

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/audit"
	authmfa "github.com/lusopoint/lusoiam/internal/auth/mfa"
	"github.com/lusopoint/lusoiam/internal/auth/password"
	"github.com/lusopoint/lusoiam/internal/auth/session"
	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	store, cleanup, err := postgrestest.Start(context.Background(), "iam_test_account")
	if err != nil {
		fmt.Fprintf(os.Stderr, "account: skipping integration tests, could not reach postgres (try `make compose-dev-up`): %v\n", err)
		os.Exit(m.Run())
	}
	sharedStore = store
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const (
	testPassword = "correct horse battery"
	testBaseURL  = "https://iam.example.com"
)

var (
	seq    int64
	signer = crypto.NewCookieSigner("account-test-secret-0123456789abcdef")
)

type muxOpts struct {
	forceMFA bool
}

func newMux(t *testing.T, o muxOpts) *http.ServeMux {
	t.Helper()
	if sharedStore == nil {
		t.Skip("postgres not reachable (try `make compose-dev-up`)")
	}
	mfa, err := authmfa.New(authmfa.Config{Store: sharedStore, Signer: signer, ForceMFA: o.forceMFA})
	if err != nil {
		t.Fatalf("mfa service: %v", err)
	}
	h := New(Config{
		Store:    sharedStore,
		Sessions: session.New(session.Config{Store: sharedStore, Signer: signer, MFA: mfa}),
		Password: password.New(sharedStore),
		Audit:    audit.New(sharedStore),
		BaseURL:  testBaseURL,
	})
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

type userOpts struct {
	admin       bool
	noPassword  bool
	displayName string
}

func newUser(t *testing.T, o userOpts) *postgres.User {
	t.Helper()
	ctx := context.Background()
	n := atomic.AddInt64(&seq, 1)
	email := fmt.Sprintf("user-%d-%d@example.com", time.Now().UnixNano(), n)
	p := postgres.CreateUserParams{Email: &email}
	if o.displayName != "" {
		p.DisplayName = &o.displayName
	}
	u, err := sharedStore.CreateUser(ctx, p)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if o.admin {
		admin := true
		if u, err = sharedStore.UpdateUser(ctx, postgres.UpdateUserParams{ID: u.ID, IsAdmin: &admin}); err != nil {
			t.Fatalf("make admin: %v", err)
		}
	}
	if !o.noPassword {
		hash, err := crypto.HashPassword(testPassword)
		if err != nil {
			t.Fatalf("hash password: %v", err)
		}
		if err := sharedStore.UpsertCredential(ctx, u.ID, hash); err != nil {
			t.Fatalf("set password: %v", err)
		}
	}
	return u
}

func newSession(t *testing.T, userID pgtype.UUID) *postgres.Session {
	t.Helper()
	ua := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	s, err := sharedStore.CreateSession(context.Background(), postgres.CreateSessionParams{
		UserID:    userID,
		ExpiresAt: time.Now().Add(time.Hour),
		UserAgent: &ua,
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return s
}

func cookieFor(s *postgres.Session) *http.Cookie {
	return &http.Cookie{Name: session.CookieName, Value: signer.Sign(uuidToString(s.ID))}
}

type reqOpts struct {
	cookie *http.Cookie
	body   string
	// origin overrides the Origin header, which defaults to testBaseURL
	// on state-changing requests; "-" sends none
	origin string
}

func do(t *testing.T, mux *http.ServeMux, method, path string, o reqOpts) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if o.body != "" {
		body = strings.NewReader(o.body)
	}
	req := httptest.NewRequest(method, path, body)
	if o.body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		switch o.origin {
		case "":
			req.Header.Set("Origin", testBaseURL)
		case "-":
		default:
			req.Header.Set("Origin", o.origin)
		}
	}
	if o.cookie != nil {
		req.AddCookie(o.cookie)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// wantProblem asserts an RFC 7807 response with the given status and code
func wantProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, status, rec.Body.String())
	}
	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode problem: %v (body: %s)", err, rec.Body.String())
	}
	if p.Code != code {
		t.Fatalf("problem code = %q, want %q", p.Code, code)
	}
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode body: %v (body: %s)", err, rec.Body.String())
	}
	return v
}

func isActive(t *testing.T, s *postgres.Session) bool {
	t.Helper()
	_, err := sharedStore.GetActiveSession(context.Background(), s.ID)
	if err != nil && !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("get session: %v", err)
	}
	return err == nil
}

func passwordIs(t *testing.T, u *postgres.User, pw string) bool {
	t.Helper()
	cred, err := sharedStore.GetCredential(context.Background(), u.ID)
	if err != nil {
		t.Fatalf("get credential: %v", err)
	}
	ok, err := crypto.VerifyPassword(pw, cred.PasswordHash)
	if err != nil {
		t.Fatalf("verify password: %v", err)
	}
	return ok
}

func TestRoot(t *testing.T) {
	mux := newMux(t, muxOpts{})

	cases := []struct {
		name   string
		cookie func() *http.Cookie
		want   string
	}{
		{"signed out goes to sign-in", func() *http.Cookie { return nil }, "/cas/login"},
		{"admin goes to the admin console", func() *http.Cookie {
			return cookieFor(newSession(t, newUser(t, userOpts{admin: true}).ID))
		}, "/account/admin/"},
		{"user goes to their account", func() *http.Cookie {
			return cookieFor(newSession(t, newUser(t, userOpts{}).ID))
		}, "/account/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, mux, http.MethodGet, "/", reqOpts{cookie: tc.cookie()})
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != tc.want {
				t.Fatalf("got %d %q, want 302 %q", rec.Code, rec.Header().Get("Location"), tc.want)
			}
		})
	}
}

func TestMe_RequiresSession(t *testing.T) {
	mux := newMux(t, muxOpts{})
	wantProblem(t, do(t, mux, http.MethodGet, "/account/v1/me", reqOpts{}), http.StatusUnauthorized, "unauthorized")

	// a cookie that doesn't verify is the same as no cookie
	forged := &http.Cookie{Name: session.CookieName, Value: "not-a-signed-value"}
	wantProblem(t, do(t, mux, http.MethodGet, "/account/v1/me", reqOpts{cookie: forged}), http.StatusUnauthorized, "unauthorized")
}

func TestMe(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{displayName: "Ana Silva"})

	rec := do(t, mux, http.MethodGet, "/account/v1/me", reqOpts{cookie: cookieFor(newSession(t, u.ID))})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	got := decode[meResponse](t, rec)
	if got.User.ID != uuidToString(u.ID) || got.User.Email != *u.Email || got.User.DisplayName != "Ana Silva" {
		t.Errorf("user = %+v, want id %s, email %s, display name Ana Silva", got.User, uuidToString(u.ID), *u.Email)
	}
	if got.User.IsAdmin {
		t.Error("is_admin = true for a regular user")
	}
	s := got.Security
	if !s.HasPassword || s.PasswordChangedAt == nil {
		t.Errorf("has_password = %v, password_changed_at = %v; want true and set", s.HasPassword, s.PasswordChangedAt)
	}
	if s.TwoFactorEnabled || s.TOTPCount != 0 || s.WebAuthnCount != 0 || s.BackupCodesRemaining != 0 {
		t.Errorf("security = %+v, want no second factor", s)
	}
	if s.MinPasswordLength != defaultMinPasswordLength {
		t.Errorf("min_password_length = %d, want %d", s.MinPasswordLength, defaultMinPasswordLength)
	}
}

func TestMe_NoPassword(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{noPassword: true})
	got := decode[meResponse](t, do(t, mux, http.MethodGet, "/account/v1/me", reqOpts{cookie: cookieFor(newSession(t, u.ID))}))
	if got.Security.HasPassword || got.Security.PasswordChangedAt != nil {
		t.Errorf("security = %+v, want no password", got.Security)
	}
}

func TestMe_DisabledUserIsSignedOut(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{})
	s := newSession(t, u.ID)
	disabled := "disabled"
	if _, err := sharedStore.UpdateUser(context.Background(), postgres.UpdateUserParams{ID: u.ID, Status: &disabled}); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	wantProblem(t, do(t, mux, http.MethodGet, "/account/v1/me", reqOpts{cookie: cookieFor(s)}), http.StatusUnauthorized, "unauthorized")
	if isActive(t, s) {
		t.Error("the disabled user's session is still active")
	}
}

func TestMe_EnrollmentRequired(t *testing.T) {
	mux := newMux(t, muxOpts{forceMFA: true})
	u := newUser(t, userOpts{})
	rec := do(t, mux, http.MethodGet, "/account/v1/me", reqOpts{cookie: cookieFor(newSession(t, u.ID))})
	wantProblem(t, rec, http.StatusForbidden, "mfa_enrollment_required")
}

type sessionsResponse struct {
	Sessions []accountSession `json:"sessions"`
}

func TestListSessions(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{})
	other := newSession(t, u.ID)
	current := newSession(t, u.ID)
	stranger := newSession(t, newUser(t, userOpts{}).ID)

	got := decode[sessionsResponse](t, do(t, mux, http.MethodGet, "/account/v1/sessions", reqOpts{cookie: cookieFor(current)}))
	if len(got.Sessions) != 2 {
		t.Fatalf("got %d sessions, want 2: %+v", len(got.Sessions), got.Sessions)
	}
	first := got.Sessions[0]
	if first.ID != uuidToString(current.ID) || !first.Current {
		t.Errorf("first session = %+v, want the current one", first)
	}
	if first.Device != "Firefox on Linux" {
		t.Errorf("device = %q, want %q", first.Device, "Firefox on Linux")
	}
	if got.Sessions[1].ID != uuidToString(other.ID) || got.Sessions[1].Current {
		t.Errorf("second session = %+v, want the other, non-current one", got.Sessions[1])
	}
	for _, s := range got.Sessions {
		if s.ID == uuidToString(stranger.ID) {
			t.Fatal("another user's session is listed")
		}
	}
}

func TestRevokeSession(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{})
	current := newSession(t, u.ID)
	other := newSession(t, u.ID)

	rec := do(t, mux, http.MethodDelete, "/account/v1/sessions/"+uuidToString(other.ID), reqOpts{cookie: cookieFor(current)})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", rec.Code, rec.Body.String())
	}
	if isActive(t, other) {
		t.Error("the revoked session is still active")
	}
	if !isActive(t, current) {
		t.Error("the current session was revoked")
	}
}

// the ownership check: a user must never be able to end another user's session
func TestRevokeSession_OtherUsersSessionIsNotFound(t *testing.T) {
	mux := newMux(t, muxOpts{})
	victimSession := newSession(t, newUser(t, userOpts{}).ID)
	attacker := cookieFor(newSession(t, newUser(t, userOpts{}).ID))

	rec := do(t, mux, http.MethodDelete, "/account/v1/sessions/"+uuidToString(victimSession.ID), reqOpts{cookie: attacker})
	wantProblem(t, rec, http.StatusNotFound, "not_found")
	if !isActive(t, victimSession) {
		t.Fatal("another user's session was revoked")
	}
}

func TestRevokeSession_CurrentIsRejected(t *testing.T) {
	mux := newMux(t, muxOpts{})
	current := newSession(t, newUser(t, userOpts{}).ID)

	rec := do(t, mux, http.MethodDelete, "/account/v1/sessions/"+uuidToString(current.ID), reqOpts{cookie: cookieFor(current)})
	wantProblem(t, rec, http.StatusBadRequest, "current_session")
	if !isActive(t, current) {
		t.Error("the current session was revoked")
	}
}

func TestRevokeSession_InvalidID(t *testing.T) {
	mux := newMux(t, muxOpts{})
	current := newSession(t, newUser(t, userOpts{}).ID)
	rec := do(t, mux, http.MethodDelete, "/account/v1/sessions/not-a-uuid", reqOpts{cookie: cookieFor(current)})
	wantProblem(t, rec, http.StatusNotFound, "not_found")
}

func TestRevokeSession_RequiresSession(t *testing.T) {
	mux := newMux(t, muxOpts{})
	s := newSession(t, newUser(t, userOpts{}).ID)

	rec := do(t, mux, http.MethodDelete, "/account/v1/sessions/"+uuidToString(s.ID), reqOpts{})
	wantProblem(t, rec, http.StatusUnauthorized, "unauthorized")
	if !isActive(t, s) {
		t.Error("a session was revoked without authentication")
	}
}

func TestRevokeOtherSessions(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{})
	bystander := newSession(t, newUser(t, userOpts{}).ID)
	current := newSession(t, u.ID)
	others := []*postgres.Session{newSession(t, u.ID), newSession(t, u.ID)}

	rec := do(t, mux, http.MethodPost, "/account/v1/sessions/revoke-others", reqOpts{cookie: cookieFor(current)})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if got := decode[map[string]int64](t, rec)["revoked"]; got != 2 {
		t.Errorf("revoked = %d, want 2", got)
	}
	for _, s := range others {
		if isActive(t, s) {
			t.Error("another session of the user is still active")
		}
	}
	if !isActive(t, current) {
		t.Error("the current session was revoked")
	}
	if !isActive(t, bystander) {
		t.Error("a different user's session was revoked")
	}
}

// state-changing requests must come from BASE_URL's origin (defence in
// depth next to the CSRF middleware, which these handler tests don't run)
func TestMutations_RejectCrossOrigin(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{})
	current := newSession(t, u.ID)
	other := newSession(t, u.ID)

	for _, origin := range []string{"https://evil.example.com", "-"} {
		rec := do(t, mux, http.MethodPost, "/account/v1/sessions/revoke-others", reqOpts{cookie: cookieFor(current), origin: origin})
		wantProblem(t, rec, http.StatusForbidden, "forbidden")

		body := `{"current_password":"` + testPassword + `","new_password":"a brand new long password"}`
		rec = do(t, mux, http.MethodPost, "/account/v1/password", reqOpts{cookie: cookieFor(current), body: body, origin: origin})
		wantProblem(t, rec, http.StatusForbidden, "forbidden")
	}
	if !isActive(t, other) {
		t.Error("a cross-origin request revoked a session")
	}
	if !passwordIs(t, u, testPassword) {
		t.Error("a cross-origin request changed the password")
	}
}

func TestChangePassword(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{})
	current := newSession(t, u.ID)
	other := newSession(t, u.ID)
	const next = "a brand new long password"

	body := `{"current_password":"` + testPassword + `","new_password":"` + next + `"}`
	rec := do(t, mux, http.MethodPost, "/account/v1/password", reqOpts{cookie: cookieFor(current), body: body})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", rec.Code, rec.Body.String())
	}
	if !passwordIs(t, u, next) {
		t.Error("the new password does not verify")
	}
	if isActive(t, other) {
		t.Error("another session survived the password change")
	}
	if !isActive(t, current) {
		t.Error("the session that changed the password was revoked")
	}
}

func TestChangePassword_Rejected(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantCode   string
	}{
		{
			name:       "wrong current password",
			body:       `{"current_password":"not the password","new_password":"a brand new long password"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "invalid_current_password",
		},
		{
			name:       "too short",
			body:       `{"current_password":"` + testPassword + `","new_password":"short"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "password_too_short",
		},
		{
			name:       "unknown field",
			body:       `{"current_password":"` + testPassword + `","new_password":"a brand new long password","user_id":"x"}`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "invalid_request",
		},
		{
			name:       "not json",
			body:       `current_password=x`,
			wantStatus: http.StatusBadRequest,
			wantCode:   "invalid_request",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := newMux(t, muxOpts{})
			u := newUser(t, userOpts{})
			current := newSession(t, u.ID)
			other := newSession(t, u.ID)

			rec := do(t, mux, http.MethodPost, "/account/v1/password", reqOpts{cookie: cookieFor(current), body: tc.body})
			wantProblem(t, rec, tc.wantStatus, tc.wantCode)
			if !passwordIs(t, u, testPassword) {
				t.Error("the password changed")
			}
			if !isActive(t, other) {
				t.Error("a failed password change revoked other sessions")
			}
		})
	}
}

func TestChangePassword_NoPassword(t *testing.T) {
	mux := newMux(t, muxOpts{})
	u := newUser(t, userOpts{noPassword: true})
	body := `{"current_password":"anything","new_password":"a brand new long password"}`
	rec := do(t, mux, http.MethodPost, "/account/v1/password", reqOpts{cookie: cookieFor(newSession(t, u.ID)), body: body})
	wantProblem(t, rec, http.StatusConflict, "no_password")
}

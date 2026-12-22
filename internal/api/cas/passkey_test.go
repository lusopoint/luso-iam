package cas

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/audit"
	authcas "github.com/lusopoint/lusoiam/internal/auth/cas"
	authmfa "github.com/lusopoint/lusoiam/internal/auth/mfa"
	"github.com/lusopoint/lusoiam/internal/auth/mfa/passkeytest"
	"github.com/lusopoint/lusoiam/internal/auth/password"
	"github.com/lusopoint/lusoiam/internal/auth/session"
	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/federation"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	postgrestest.Main(m, "iam_test_cas_api", func(s *postgres.Store) { sharedStore = s })
}

const (
	testRPID     = "iam.example.com"
	testOrigin   = "https://iam.example.com"
	testPassword = "correct horse battery"
	proxyOrigin  = "https://app.example.com"
)

var (
	seq    int64
	signer = crypto.NewCookieSigner("cas-test-secret-0123456789abcdef")
)

type env struct {
	mux *http.ServeMux
	mfa *authmfa.Service
}

// newEnv wires the CAS handler like main.go does, webauthn=false leaves
// WebAuthn unconfigured
func newEnv(t *testing.T, webauthn bool) env {
	t.Helper()
	if sharedStore == nil {
		t.Skip("postgres not reachable (try `make compose-dev-up`)")
	}
	cfg := authmfa.Config{Store: sharedStore, Signer: signer}
	if webauthn {
		cfg.WebAuthnRPID = testRPID
		cfg.WebAuthnOrigins = []string{testOrigin}
	}
	mfa, err := authmfa.New(cfg)
	if err != nil {
		t.Fatalf("mfa service: %v", err)
	}
	h := New(Config{
		Password:             password.New(sharedStore),
		Sessions:             session.New(session.Config{Store: sharedStore, Signer: signer, MFA: mfa}),
		CAS:                  authcas.New(sharedStore),
		Registry:             federation.NewRegistry(),
		MFA:                  mfa,
		Signer:               signer,
		CookieSecure:         true,
		Audit:                audit.New(sharedStore),
		ProxyCallbackOrigins: []string{proxyOrigin},
	})
	mux := http.NewServeMux()
	h.Register(mux)
	return env{mux: mux, mfa: mfa}
}

func newUser(t *testing.T) *postgres.User {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("cas-%d-%d@example.com", time.Now().UnixNano(), atomic.AddInt64(&seq, 1))
	u, err := sharedStore.CreateUser(ctx, postgres.CreateUserParams{Email: &email})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	hash, err := crypto.HashPassword(testPassword)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if err := sharedStore.UpsertCredential(ctx, u.ID, hash); err != nil {
		t.Fatalf("set password: %v", err)
	}
	return u
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// addPasskey registers key for user through the enrollment ceremony
func (e env) addPasskey(t *testing.T, user *postgres.User) *passkeytest.Authenticator {
	t.Helper()
	key := passkeytest.New(t, testRPID, testOrigin)
	rec := httptest.NewRecorder()
	opts, err := e.mfa.BeginWebAuthnRegistration(context.Background(), rec, user, true)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(key.Register(t, b64(opts.Response.Challenge), passkeytest.RegisterOpts{})))
	for _, c := range rec.Result().Cookies() {
		r.AddCookie(c)
	}
	if _, err := e.mfa.FinishWebAuthnRegistration(context.Background(), r, httptest.NewRecorder(), user, ""); err != nil {
		t.Fatalf("finish registration: %v", err)
	}
	return key
}

func (e env) do(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, r)
	return rec
}

// beginPasskey calls the begin endpoint like the login page does on load
func (e env) beginPasskey(t *testing.T) (challenge string, cookies []*http.Cookie) {
	t.Helper()
	rec := e.do(httptest.NewRequest(http.MethodPost, "/cas/login/passkey/begin", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("begin: status %d, body %s", rec.Code, rec.Body)
	}
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &opts); err != nil {
		t.Fatalf("decode begin: %v", err)
	}
	return opts.PublicKey.Challenge, rec.Result().Cookies()
}

// finishPasskey posts a passkey response, query carries service / next / rd
func (e env) finishPasskey(query string, body []byte, cookies []*http.Cookie) *httptest.ResponseRecorder {
	target := "/cas/login/passkey/finish"
	if query != "" {
		target += "?" + query
	}
	r := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return e.do(r)
}

// signInWithPasskey runs begin + finish for key
func (e env) signInWithPasskey(t *testing.T, user *postgres.User, key *passkeytest.Authenticator, query string) *httptest.ResponseRecorder {
	t.Helper()
	challenge, cookies := e.beginPasskey(t)
	return e.finishPasskey(query, key.Sign(t, challenge, user.ID.Bytes[:], passkeytest.SignOpts{}), cookies)
}

// sessionFrom loads the session whose cookie rec set
func sessionFrom(t *testing.T, rec *httptest.ResponseRecorder) *postgres.Session {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name != session.CookieName || c.Value == "" {
			continue
		}
		raw, err := signer.Verify(c.Value)
		if err != nil {
			t.Fatalf("verify session cookie: %v", err)
		}
		var id pgtype.UUID
		if err := id.Scan(raw); err != nil {
			t.Fatalf("session id: %v", err)
		}
		s, err := sharedStore.GetActiveSession(context.Background(), id)
		if err != nil {
			t.Fatalf("load session: %v", err)
		}
		return s
	}
	t.Fatalf("no session cookie set, status %d, body %s", rec.Code, rec.Body)
	return nil
}

func hasSessionCookie(rec *httptest.ResponseRecorder) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == session.CookieName && c.Value != "" {
			return true
		}
	}
	return false
}

func redirectOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200, body %s", rec.Code, rec.Body)
	}
	var body struct {
		Redirect string `json:"redirect"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode finish: %v", err)
	}
	return body.Redirect
}

func wantProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d, body %s", rec.Code, status, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("Content-Type %q, want application/problem+json", ct)
	}
	var p problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if p.Code != code {
		t.Fatalf("problem code %q, want %q (detail %q)", p.Code, code, p.Detail)
	}
}

// lastLoginEvent returns the newest login_success / login_failure metadata
// recorded for user
func lastLoginEvent(t *testing.T, eventType string, user pgtype.UUID) map[string]any {
	t.Helper()
	res, err := sharedStore.ListAuditEvents(context.Background(), postgres.ListAuditEventsFilter{
		EventType: eventType, ActorID: &user, Limit: 1,
	})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	if len(res.Events) == 0 {
		t.Fatalf("no %s event recorded", eventType)
	}
	var meta map[string]any
	if err := json.Unmarshal(res.Events[0].Metadata, &meta); err != nil {
		t.Fatalf("decode audit metadata: %v", err)
	}
	return meta
}

// toStrings converts a JSON-decoded array (any of []any of strings) to
// []string, for comparing an audit event's amr metadata
func toStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, len(arr))
	for i, e := range arr {
		out[i], _ = e.(string)
	}
	return out
}

// a passkey sign-in is one step and counts as MFA
func TestPasskeyFinish_SignsIn(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	key := e.addPasskey(t, user)

	rec := e.signInWithPasskey(t, user, key, "next="+url.QueryEscape("/account/"))
	if got := redirectOf(t, rec); got != "/account/" {
		t.Fatalf("redirect %q, want /account/", got)
	}
	s := sessionFrom(t, rec)
	if s.UserID != user.ID {
		t.Fatal("the session belongs to another user")
	}
	if s.ACR != "1" || !slices.Equal(s.AMR, []string{"hwk", "mfa"}) {
		t.Fatalf("session ACR %q AMR %v, want ACR 1 AMR [hwk mfa]", s.ACR, s.AMR)
	}
	if meta := lastLoginEvent(t, audit.EventLoginSuccess, user.ID); meta["method"] != "passkey" || meta["mfa"] != true {
		t.Fatalf("login_success metadata %v, want method passkey and mfa true", meta)
	}
}

// a synced (backup-eligible) passkey is only software-secured, so its AMR
// must be swk, not hwk (RFC 8176). The device-bound case is covered by
// TestPasskeyFinish_SignsIn, whose authenticator sets no backup flags.
func TestPasskeyFinish_SyncedKeyReportsSWK(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)

	// register a backup-eligible key; the BE flag is immutable, so it must
	// sign backup-eligible too
	key := passkeytest.New(t, testRPID, testOrigin)
	rec := httptest.NewRecorder()
	opts, err := e.mfa.BeginWebAuthnRegistration(context.Background(), rec, user, true)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	reg := key.Register(t, b64(opts.Response.Challenge), passkeytest.RegisterOpts{BackupEligible: true})
	rr := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(reg))
	for _, c := range rec.Result().Cookies() {
		rr.AddCookie(c)
	}
	if _, err := e.mfa.FinishWebAuthnRegistration(context.Background(), rr, httptest.NewRecorder(), user, ""); err != nil {
		t.Fatalf("finish registration: %v", err)
	}

	challenge, cookies := e.beginPasskey(t)
	body := key.Sign(t, challenge, user.ID.Bytes[:], passkeytest.SignOpts{BackupEligible: true})
	srec := e.finishPasskey("next="+url.QueryEscape("/account/"), body, cookies)
	redirectOf(t, srec)
	s := sessionFrom(t, srec)
	if s.ACR != "1" || !slices.Equal(s.AMR, []string{"swk", "mfa"}) {
		t.Fatalf("session ACR %q AMR %v, want ACR 1 AMR [swk mfa]", s.ACR, s.AMR)
	}
	if meta := lastLoginEvent(t, audit.EventLoginSuccess, user.ID); !slices.Equal(toStrings(meta["amr"]), []string{"swk", "mfa"}) {
		t.Fatalf("login_success amr %v, want [swk mfa]", meta["amr"])
	}
}

// a passkey sign-in for a CAS app ends with a service ticket, like the form
func TestPasskeyFinish_IssuesServiceTicket(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	key := e.addPasskey(t, user)
	app := fmt.Sprintf("https://cas-app-%d.example.com/login", atomic.AddInt64(&seq, 1))
	if _, err := sharedStore.CreateCASService(context.Background(), postgres.CreateCASServiceParams{
		Name: "app", ServiceURLPattern: app, MatchPattern: authcas.PatternToLike(app), ReleasedAttributes: []string{},
	}); err != nil {
		t.Fatalf("create cas service: %v", err)
	}

	got := redirectOf(t, e.signInWithPasskey(t, user, key, "service="+url.QueryEscape(app)))
	if !strings.HasPrefix(got, app+"?ticket=ST-") {
		t.Fatalf("redirect %q, want %s?ticket=ST-...", got, app)
	}
}

// the reverse-proxy companion's rd= is followed when its origin is allowed
func TestPasskeyFinish_FollowsAllowedRedirect(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	key := e.addPasskey(t, user)

	if got := redirectOf(t, e.signInWithPasskey(t, user, key, "rd="+url.QueryEscape(proxyOrigin+"/dashboard"))); got != proxyOrigin+"/dashboard" {
		t.Fatalf("redirect %q, want %s/dashboard", got, proxyOrigin)
	}
	if got := redirectOf(t, e.signInWithPasskey(t, user, key, "rd="+url.QueryEscape("https://evil.example.com/"))); got != "/" {
		t.Fatalf("redirect %q for an origin that isn't allowed, want /", got)
	}
}

// an unknown service is refused before the passkey is used
func TestPasskeyFinish_UnauthorizedService(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	key := e.addPasskey(t, user)

	challenge, cookies := e.beginPasskey(t)
	body := key.Sign(t, challenge, user.ID.Bytes[:], passkeytest.SignOpts{})
	rec := e.finishPasskey("service="+url.QueryEscape("https://unknown.example.com/"), body, cookies)
	wantProblem(t, rec, http.StatusForbidden, "service_not_authorized")
	if hasSessionCookie(rec) {
		t.Fatal("a session was created for an unknown service")
	}
	// the challenge wasn't spent, the same response still signs in
	if got := redirectOf(t, e.finishPasskey("", body, cookies)); got != "/" {
		t.Fatalf("redirect %q, want /", got)
	}
}

func TestPasskeyFinish_Rejected(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	key := e.addPasskey(t, user)

	t.Run("no user verification", func(t *testing.T) {
		challenge, cookies := e.beginPasskey(t)
		rec := e.finishPasskey("", key.Sign(t, challenge, user.ID.Bytes[:], passkeytest.SignOpts{NoUserVerification: true}), cookies)
		wantProblem(t, rec, http.StatusUnauthorized, "passkey_rejected")
		if hasSessionCookie(rec) {
			t.Fatal("a session was created")
		}
	})

	t.Run("replayed", func(t *testing.T) {
		challenge, cookies := e.beginPasskey(t)
		body := key.Sign(t, challenge, user.ID.Bytes[:], passkeytest.SignOpts{})
		redirectOf(t, e.finishPasskey("", body, cookies))
		rec := e.finishPasskey("", body, cookies)
		wantProblem(t, rec, http.StatusUnauthorized, "passkey_rejected")
		if hasSessionCookie(rec) {
			t.Fatal("a replayed response created a session")
		}
	})

	t.Run("no challenge", func(t *testing.T) {
		challenge, _ := e.beginPasskey(t)
		rec := e.finishPasskey("", key.Sign(t, challenge, user.ID.Bytes[:], passkeytest.SignOpts{}), nil)
		wantProblem(t, rec, http.StatusBadRequest, "passkey_expired")
	})
}

func TestPasskeyFinish_DisabledUser(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	key := e.addPasskey(t, user)
	disabled := "disabled"
	if _, err := sharedStore.UpdateUser(context.Background(), postgres.UpdateUserParams{ID: user.ID, Status: &disabled}); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	rec := e.signInWithPasskey(t, user, key, "")
	wantProblem(t, rec, http.StatusUnauthorized, "account_disabled")
	if hasSessionCookie(rec) {
		t.Fatal("a disabled user got a session")
	}
	if meta := lastLoginEvent(t, audit.EventLoginFailure, user.ID); meta["method"] != "passkey" || meta["reason"] != "user_disabled" {
		t.Fatalf("login_failure metadata %v, want method passkey, reason user_disabled", meta)
	}
}

// without WebAuthn configured there is no passkey sign-in at all
func TestPasskey_UnavailableWithoutWebAuthn(t *testing.T) {
	e := newEnv(t, false)
	for _, path := range []string{"/cas/login/passkey/begin", "/cas/login/passkey/finish"} {
		wantProblem(t, e.do(httptest.NewRequest(http.MethodPost, path, nil)), http.StatusNotFound, "passkey_unavailable")
	}
	if body := e.do(httptest.NewRequest(http.MethodGet, "/cas/login", nil)).Body.String(); strings.Contains(body, "passkey-group") {
		t.Fatal("the login page offers passkey sign-in without WebAuthn")
	}
}

func TestLoginPage_OffersPasskey(t *testing.T) {
	e := newEnv(t, true)
	body := e.do(httptest.NewRequest(http.MethodGet, "/cas/login", nil)).Body.String()
	for _, want := range []string{`id="passkey-group"`, `autocomplete="username webauthn"`, `src="/static/passkey-login.js"`} {
		if !strings.Contains(body, want) {
			t.Errorf("login page is missing %s", want)
		}
	}
}

// an IPv6 client can sign in (its address used to keep the brackets and
// fail the inet column with a 500), and a forged X-Forwarded-For from a peer
// that isn't a trusted proxy lands in neither the session nor the audit log
func TestLoginPOST_RecordsTheRealClientIP(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	form := url.Values{"email": {*user.Email}, "password": {testPassword}}
	r := httptest.NewRequest(http.MethodPost, "/cas/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "[2001:db8::1]:54321"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	rec := e.do(r)
	if rec.Code != http.StatusFound {
		t.Fatalf("status %d, want 302: %s", rec.Code, rec.Body.String())
	}
	if s := sessionFrom(t, rec); s.IPAddress == nil || *s.IPAddress != "2001:db8::1" {
		t.Errorf("session IP = %q, want 2001:db8::1", deref(s.IPAddress))
	}
	var auditIP *string
	if err := sharedStore.Pool().QueryRow(context.Background(),
		`SELECT ip_address FROM audit_log WHERE event_type = $1 AND actor_id = $2 ORDER BY created_at DESC LIMIT 1`,
		audit.EventLoginSuccess, user.ID).Scan(&auditIP); err != nil {
		t.Fatalf("read audit event: %v", err)
	}
	if auditIP == nil || *auditIP != "2001:db8::1" {
		t.Errorf("audit IP = %q, want 2001:db8::1", deref(auditIP))
	}
}

// the password form follows an allowed rd= too, like the MFA step does
func TestLoginPOST_FollowsAllowedRedirect(t *testing.T) {
	e := newEnv(t, true)
	user := newUser(t)
	form := url.Values{"email": {*user.Email}, "password": {testPassword}, "rd": {proxyOrigin + "/dashboard"}}
	r := httptest.NewRequest(http.MethodPost, "/cas/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := e.do(r)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != proxyOrigin+"/dashboard" {
		t.Fatalf("status %d Location %q, want 302 to %s/dashboard", rec.Code, rec.Header().Get("Location"), proxyOrigin)
	}
	if s := sessionFrom(t, rec); s.ACR != "0" || !slices.Equal(s.AMR, []string{"pwd"}) {
		t.Fatalf("session ACR %q AMR %v, want ACR 0 AMR [pwd]", s.ACR, s.AMR)
	}
}

func deref(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

package oidc

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	postgrestest.Main(m, "iam_test_oidc", func(s *postgres.Store) { sharedStore = s })
}

// seq guarantees unique fixture identifiers across tests, even ones that
// run in the same nanosecond.
var seq int64

func uniqueName(prefix string) string {
	n := atomic.AddInt64(&seq, 1)
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), n)
}

func newTestService(t *testing.T) *Service {
	t.Helper()
	postgrestest.Require(t, sharedStore)
	km, err := crypto.LoadOrGenerate("")
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	return New(sharedStore, km, "https://auth.test")
}

func newTestUser(t *testing.T) *postgres.User {
	t.Helper()
	postgrestest.Require(t, sharedStore)
	email := uniqueName("user") + "@example.com"
	name := "Test User"
	u, err := sharedStore.CreateUser(context.Background(), postgres.CreateUserParams{
		Email:       &email,
		DisplayName: &name,
	})
	if err != nil {
		t.Fatalf("create test user: %v", err)
	}
	return u
}

func newTestSession(t *testing.T, userID pgtype.UUID) *postgres.Session {
	t.Helper()
	postgrestest.Require(t, sharedStore)
	sess, err := sharedStore.CreateSession(context.Background(), postgres.CreateSessionParams{
		UserID:    userID,
		ExpiresAt: time.Now().Add(time.Hour),
		ACR:       "1",
		AMR:       []string{"pwd", "otp"},
	})
	if err != nil {
		t.Fatalf("create test session: %v", err)
	}
	return sess
}

// clientOpts configures newTestClient; zero value is a confidential,
// non-PKCE-required client allowing every grant type and the openid/
// profile/email/offline_access scopes the common case most tests want.
type clientOpts struct {
	public         bool
	requirePKCE    bool
	requireConsent bool
	scopes         []string
	grantTypes     []string
	redirectURIs   []string
	accessTokenTTL time.Duration
}

func newTestClient(t *testing.T, opts clientOpts) (*postgres.OIDCClient, string) {
	t.Helper()
	postgrestest.Require(t, sharedStore)

	scopes := opts.scopes
	if scopes == nil {
		scopes = []string{"openid", "profile", "email", "offline_access"}
	}
	grants := opts.grantTypes
	if grants == nil {
		grants = []string{"authorization_code", "refresh_token", "client_credentials"}
	}
	redirects := opts.redirectURIs
	if redirects == nil {
		redirects = []string{"https://app.example.com/callback"}
	}
	atTTL := opts.accessTokenTTL
	if atTTL == 0 {
		atTTL = time.Hour
	}

	const plainSecret = "s3cret-test-value"
	var secretHash *string
	if !opts.public {
		h, err := crypto.HashPassword(plainSecret)
		if err != nil {
			t.Fatalf("hash client secret: %v", err)
		}
		secretHash = &h
	}

	client, err := sharedStore.CreateOIDCClient(context.Background(), postgres.CreateOIDCClientParams{
		ID:                uniqueName("client"),
		SecretHash:        secretHash,
		Name:              "Test Client",
		RedirectURIs:      redirects,
		AllowedScopes:     scopes,
		AllowedGrantTypes: grants,
		IsPublic:          opts.public,
		RequirePKCE:       opts.requirePKCE,
		RequireConsent:    opts.requireConsent,
		AccessTokenTTL:    atTTL,
		RefreshTokenTTL:   30 * 24 * time.Hour,
		IDTokenTTL:        time.Hour,
	})
	if err != nil {
		t.Fatalf("create test client: %v", err)
	}
	return client, plainSecret
}

// --- ValidateAuthRequest -----------------------------------------------

func TestValidateAuthRequest_UnknownClient(t *testing.T) {
	svc := newTestService(t)
	_, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:     "does-not-exist",
		ResponseType: "code",
	})
	if !errors.Is(err, ErrInvalidClient) {
		t.Errorf("got %v, want ErrInvalidClient", err)
	}
}

func TestValidateAuthRequest_UnsupportedResponseType(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{})
	_, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:     client.ID,
		ResponseType: "token", // implicit flow, disabled per project policy
	})
	if !errors.Is(err, ErrUnsupportedResponseType) {
		t.Errorf("got %v, want ErrUnsupportedResponseType", err)
	}
}

func TestValidateAuthRequest_RedirectURINotRegistered(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{})
	_, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:     client.ID,
		ResponseType: "code",
		RedirectURI:  "https://evil.example.com/callback",
		Scopes:       []string{"openid"},
	})
	if !errors.Is(err, ErrInvalidRedirectURI) {
		t.Errorf("got %v, want ErrInvalidRedirectURI", err)
	}
}

func TestValidateAuthRequest_PublicClientRequiresPKCE(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{public: true})
	_, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:     client.ID,
		ResponseType: "code",
		RedirectURI:  client.RedirectURIs[0],
		Scopes:       []string{"openid"},
		// no PKCEChallenge
	})
	if !errors.Is(err, ErrPKCERequired) {
		t.Errorf("got %v, want ErrPKCERequired", err)
	}
}

func TestValidateAuthRequest_RejectsPlainPKCEMethod(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{public: true})
	_, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:      client.ID,
		ResponseType:  "code",
		RedirectURI:   client.RedirectURIs[0],
		Scopes:        []string{"openid"},
		PKCEChallenge: "somechallenge",
		PKCEMethod:    "plain", // disabled per project security policy, S256 only
	})
	if err == nil || !errors.Is(err, ErrPKCERequired) {
		t.Errorf("got %v, want an ErrPKCERequired-wrapped rejection of plain method", err)
	}
}

func TestValidateAuthRequest_ScopeNotAllowed(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{scopes: []string{"openid"}})
	_, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:     client.ID,
		ResponseType: "code",
		RedirectURI:  client.RedirectURIs[0],
		Scopes:       []string{"openid", "admin"}, // "admin" not granted to this client
	})
	if !errors.Is(err, ErrInvalidScope) {
		t.Errorf("got %v, want ErrInvalidScope", err)
	}
}

func TestValidateAuthRequest_GrantTypeNotAllowed(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{grantTypes: []string{"client_credentials"}})
	_, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:     client.ID,
		ResponseType: "code",
		RedirectURI:  client.RedirectURIs[0],
		Scopes:       []string{"openid"},
	})
	if !errors.Is(err, ErrUnauthorizedClient) {
		t.Errorf("got %v, want ErrUnauthorizedClient", err)
	}
}

func TestValidateAuthRequest_HappyPath(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{public: true})
	_, challenge, err := crypto.NewPKCE()
	if err != nil {
		t.Fatalf("generate pkce: %v", err)
	}
	got, err := svc.ValidateAuthRequest(context.Background(), AuthRequest{
		ClientID:      client.ID,
		ResponseType:  "code",
		RedirectURI:   client.RedirectURIs[0],
		Scopes:        []string{"openid", "profile"},
		PKCEChallenge: challenge,
		PKCEMethod:    "S256",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.ID != client.ID {
		t.Errorf("got client %q, want %q", got.ID, client.ID)
	}
}

// --- Authorize + ExchangeCode --------------------------------------------

// issueCode drives ValidateAuthRequest + Authorize the way the HTTP layer
// does, returning the resulting code alongside the request/PKCE verifier
// used, so callers can exercise ExchangeCode against it.
func issueCode(t *testing.T, svc *Service, client *postgres.OIDCClient, user *postgres.User, sess *postgres.Session, extra func(*AuthRequest)) (code, verifier string) {
	t.Helper()
	var challenge string
	var err error
	verifier, challenge, err = crypto.NewPKCE()
	if err != nil {
		t.Fatalf("generate pkce: %v", err)
	}
	req := AuthRequest{
		ClientID:      client.ID,
		ResponseType:  "code",
		RedirectURI:   client.RedirectURIs[0],
		Scopes:        client.AllowedScopes,
		PKCEChallenge: challenge,
		PKCEMethod:    "S256",
	}
	if extra != nil {
		extra(&req)
	}
	if _, err := svc.ValidateAuthRequest(context.Background(), req); err != nil {
		t.Fatalf("ValidateAuthRequest: %v", err)
	}
	code, err = svc.Authorize(context.Background(), AuthorizeParams{
		AuthRequest: req,
		UserID:      user.ID,
		SessionID:   sess.ID,
		AuthTime:    sess.CreatedAt,
		ACR:         sess.ACR,
		AMR:         sess.AMR,
	})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	return code, verifier
}

func TestExchangeCode_HappyPath_IssuesAccessRefreshAndIDToken(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, nil)

	resp, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if resp.AccessToken == "" {
		t.Error("expected a non-empty access token")
	}
	if resp.IDToken == "" {
		t.Error("expected a non-empty id_token (openid scope was granted)")
	}
	if resp.RefreshToken == "" {
		t.Error("expected a non-empty refresh token (offline_access scope was granted)")
	}
	if resp.TokenType != "Bearer" {
		t.Errorf("token_type = %q, want Bearer", resp.TokenType)
	}
}

func TestExchangeCode_CannotBeRedeemedTwice(t *testing.T) {
	// The single most important property of the authorization_code grant:
	// a code is one-time-use. Replaying it (e.g. an attacker who
	// intercepted it after legitimate use) must fail.
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, nil)

	if _, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier); err != nil {
		t.Fatalf("first exchange: unexpected error: %v", err)
	}
	if _, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("replayed exchange: got %v, want ErrInvalidGrant", err)
	}
}

func TestExchangeCode_WrongClientRejected(t *testing.T) {
	// A code minted for client A must not be redeemable by client B, even
	// with a correct client B secret and the same redirect_uri.
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{})
	other, otherSecret := newTestClient(t, clientOpts{redirectURIs: client.RedirectURIs})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, nil)

	_, err := svc.ExchangeCode(context.Background(), other.ID, otherSecret, code, client.RedirectURIs[0], verifier)
	if !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

func TestExchangeCode_MismatchedRedirectURIRejected(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{
		redirectURIs: []string{"https://app.example.com/callback", "https://app.example.com/other"},
	})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	var challenge string
	verifier, challenge, err := crypto.NewPKCE()
	if err != nil {
		t.Fatalf("pkce: %v", err)
	}
	req := AuthRequest{
		ClientID:      client.ID,
		ResponseType:  "code",
		RedirectURI:   "https://app.example.com/callback",
		Scopes:        client.AllowedScopes,
		PKCEChallenge: challenge,
		PKCEMethod:    "S256",
	}
	if _, err := svc.ValidateAuthRequest(context.Background(), req); err != nil {
		t.Fatalf("ValidateAuthRequest: %v", err)
	}
	code, err := svc.Authorize(context.Background(), AuthorizeParams{
		AuthRequest: req, UserID: user.ID, SessionID: sess.ID, AuthTime: sess.CreatedAt,
	})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	// exchange using the OTHER registered redirect_uri: must fail, the
	// code is bound to the exact redirect_uri used at the authorize step
	_, err = svc.ExchangeCode(context.Background(), client.ID, secret, code, "https://app.example.com/other", verifier)
	if !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

func TestExchangeCode_WrongPKCEVerifierRejected(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, _ := issueCode(t, svc, client, user, sess, nil)

	_, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], "wrong-verifier")
	if !errors.Is(err, ErrPKCEFailed) {
		t.Errorf("got %v, want ErrPKCEFailed", err)
	}
}

func TestExchangeCode_WrongClientSecretRejected(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, nil)

	_, err := svc.ExchangeCode(context.Background(), client.ID, "totally-wrong-secret", code, client.RedirectURIs[0], verifier)
	if !errors.Is(err, ErrInvalidClient) {
		t.Errorf("got %v, want ErrInvalidClient", err)
	}
}

func TestExchangeCode_UnknownCodeRejected(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})

	_, err := svc.ExchangeCode(context.Background(), client.ID, secret, "code_does-not-exist", client.RedirectURIs[0], "verifier")
	if !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

func TestExchangeCode_NoIDTokenWithoutOpenIDScope(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{scopes: []string{"profile", "email"}})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, func(r *AuthRequest) {
		r.Scopes = []string{"profile"} // no "openid"
	})

	resp, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if resp.IDToken != "" {
		t.Error("expected no id_token when openid scope was not granted")
	}
}

func TestExchangeCode_NoRefreshTokenWithoutOfflineAccessScope(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, func(r *AuthRequest) {
		r.Scopes = []string{"openid"} // no "offline_access"
	})

	resp, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if resp.RefreshToken != "" {
		t.Error("expected no refresh token when offline_access scope was not granted")
	}
}

// --- RefreshTokens --------------------------------------------------------

func TestRefreshTokens_RotationInvalidatesOldToken(t *testing.T) {
	// Refresh token theft detection depends entirely on this: once a
	// refresh token has been used, it must never work again.
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, nil)
	first, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	second, err := svc.RefreshTokens(context.Background(), client.ID, secret, first.RefreshToken, nil)
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
		t.Fatalf("expected a new, different refresh token, got %q", second.RefreshToken)
	}

	// replay the original (now-rotated) refresh token
	if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, first.RefreshToken, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("reused refresh token: got %v, want ErrInvalidGrant", err)
	}

	// the newly issued one must still work
	if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, second.RefreshToken, nil); err != nil {
		t.Errorf("second refresh token should still be valid: %v", err)
	}
}

// idTokenClaims reads an ID token's claims without checking the signature,
// enough for tests that only look at what the token claims
func idTokenClaims(t *testing.T, raw string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		t.Fatalf("parse id_token: %v", err)
	}
	return claims
}

// assertSignIn checks the acr, amr and auth_time an ID token claims
func assertSignIn(t *testing.T, label, raw, acr string, amr []string, authTime time.Time) {
	t.Helper()
	c := idTokenClaims(t, raw)
	if c["acr"] != acr {
		t.Errorf("%s: acr = %v, want %q", label, c["acr"], acr)
	}
	if got := fmt.Sprint(c["amr"]); got != fmt.Sprint(amr) {
		t.Errorf("%s: amr = %s, want %v", label, got, amr)
	}
	if got, ok := c["auth_time"].(float64); !ok || int64(got) != authTime.Unix() {
		t.Errorf("%s: auth_time = %v, want %d (the original sign-in)", label, c["auth_time"], authTime.Unix())
	}
}

func TestRefreshTokens_KeepTheOriginalSignIn(t *testing.T) {
	// a passkey sign-in has no password: a refreshed ID token must repeat
	// what the user actually did (OIDC Core 12.2), not claim acr 0 / pwd
	ctx := context.Background()
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess, err := sharedStore.CreateSession(ctx, postgres.CreateSessionParams{
		UserID:    user.ID,
		ExpiresAt: time.Now().Add(time.Hour),
		ACR:       "1",
		AMR:       []string{"hwk", "mfa"},
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	code, verifier := issueCode(t, svc, client, user, sess, nil)
	tokens, err := svc.ExchangeCode(ctx, client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	assertSignIn(t, "code exchange", tokens.IDToken, "1", []string{"hwk", "mfa"}, sess.CreatedAt)

	// twice, so the values must survive being carried from one rotated token to the next
	for i := 1; i <= 2; i++ {
		time.Sleep(1100 * time.Millisecond) // a refresh-time auth_time would differ by a second
		tokens, err = svc.RefreshTokens(ctx, client.ID, secret, tokens.RefreshToken, nil)
		if err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
		assertSignIn(t, fmt.Sprintf("refresh %d", i), tokens.IDToken, "1", []string{"hwk", "mfa"}, sess.CreatedAt)
	}
}

func TestRefreshTokens_TokenFromBeforeTheUpgradeKeepsOldClaims(t *testing.T) {
	// a refresh token issued before migration 0013 has no stored sign-in:
	// it keeps the old answer (acr 0, amr pwd, its own created_at), and that
	// answer is then carried forward rather than moving with each refresh
	ctx := context.Background()
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	rtID := "rt_" + mustRandom()
	if _, err := sharedStore.Pool().Exec(ctx,
		`INSERT INTO oidc_refresh_tokens (id, client_id, user_id, session_id, scopes, expires_at, created_at)
		 VALUES ($1, $2, $3, $4, '{openid,offline_access}', now() + interval '1 day', $5)`,
		rtID, client.ID, user.ID, sess.ID, created); err != nil {
		t.Fatalf("insert pre-upgrade refresh token: %v", err)
	}

	tokens, err := svc.RefreshTokens(ctx, client.ID, secret, rtID, nil)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	assertSignIn(t, "first refresh", tokens.IDToken, "0", []string{"pwd"}, created)

	tokens, err = svc.RefreshTokens(ctx, client.ID, secret, tokens.RefreshToken, nil)
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	assertSignIn(t, "second refresh", tokens.IDToken, "0", []string{"pwd"}, created)
}

func TestRefreshTokens_CannotExpandScope(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	code, verifier := issueCode(t, svc, client, user, sess, func(r *AuthRequest) {
		r.Scopes = []string{"openid", "offline_access"} // no "profile" granted
	})
	tok, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	_, err = svc.RefreshTokens(context.Background(), client.ID, secret, tok.RefreshToken, []string{"profile"})
	if !errors.Is(err, ErrInvalidScope) {
		t.Errorf("got %v, want ErrInvalidScope for a scope-expansion attempt", err)
	}
}

// issueRefreshToken runs the authorization_code grant for user through sess
// and returns the refresh token it issued
func issueRefreshToken(t *testing.T, svc *Service, client *postgres.OIDCClient, secret string, user *postgres.User, sess *postgres.Session) string {
	t.Helper()
	code, verifier := issueCode(t, svc, client, user, sess, nil)
	tok, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if tok.RefreshToken == "" {
		t.Fatal("expected a refresh token (offline_access scope was granted)")
	}
	return tok.RefreshToken
}

func TestRefreshTokens_RejectedForInactiveUser(t *testing.T) {
	// a refresh token issued while the account was active must stop working
	// once an admin locks or disables it
	for _, status := range []string{"disabled", "locked"} {
		t.Run(status, func(t *testing.T) {
			svc := newTestService(t)
			client, secret := newTestClient(t, clientOpts{})
			user := newTestUser(t)
			rt := issueRefreshToken(t, svc, client, secret, user, newTestSession(t, user.ID))

			if _, err := sharedStore.UpdateUser(context.Background(), postgres.UpdateUserParams{
				ID: user.ID, Status: &status,
			}); err != nil {
				t.Fatalf("set status %s: %v", status, err)
			}

			if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, rt, nil); !errors.Is(err, ErrInvalidGrant) {
				t.Errorf("got %v, want ErrInvalidGrant", err)
			}
		})
	}
}

func TestRefreshTokens_RejectedForDeletedUser(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	rt := issueRefreshToken(t, svc, client, secret, user, newTestSession(t, user.ID))

	if err := sharedStore.SoftDeleteUser(context.Background(), user.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, rt, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

func TestRefreshTokens_RevokedWhenSignedOutEverywhere(t *testing.T) {
	// password reset, admin lock/delete and "revoke all sessions" all go
	// through RevokeAllSessionsForUser: apps must lose access too
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	rtA := issueRefreshToken(t, svc, client, secret, user, newTestSession(t, user.ID))
	rtB := issueRefreshToken(t, svc, client, secret, user, newTestSession(t, user.ID))

	if _, err := sharedStore.RevokeAllSessionsForUser(context.Background(), user.ID); err != nil {
		t.Fatalf("RevokeAllSessionsForUser: %v", err)
	}

	for name, rt := range map[string]string{"session A": rtA, "session B": rtB} {
		if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, rt, nil); !errors.Is(err, ErrInvalidGrant) {
			t.Errorf("%s: got %v, want ErrInvalidGrant", name, err)
		}
	}
}

func TestRefreshTokens_RevokedWithTheirSession(t *testing.T) {
	// "sign out" on one device (account page) cuts off the apps signed in
	// through that session only
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sessA := newTestSession(t, user.ID)
	rtA := issueRefreshToken(t, svc, client, secret, user, sessA)
	rtB := issueRefreshToken(t, svc, client, secret, user, newTestSession(t, user.ID))

	if err := sharedStore.RevokeUserSession(context.Background(), user.ID, sessA.ID); err != nil {
		t.Fatalf("RevokeUserSession: %v", err)
	}

	if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, rtA, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("token from the revoked session: got %v, want ErrInvalidGrant", err)
	}
	if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, rtB, nil); err != nil {
		t.Errorf("token from the other session should still work: %v", err)
	}
}

func TestRefreshTokens_RevokedWithOtherSessions(t *testing.T) {
	// "sign out of all other devices" and a self-service password change
	// keep the current session and its apps, and cut off everything else
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	current := newTestSession(t, user.ID)
	rtCurrent := issueRefreshToken(t, svc, client, secret, user, current)
	rtOther := issueRefreshToken(t, svc, client, secret, user, newTestSession(t, user.ID))

	n, err := sharedStore.RevokeOtherSessionsForUser(context.Background(), user.ID, current.ID)
	if err != nil {
		t.Fatalf("RevokeOtherSessionsForUser: %v", err)
	}
	if n != 1 {
		t.Errorf("revoked %d sessions, want 1", n)
	}

	if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, rtOther, nil); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("token from the other session: got %v, want ErrInvalidGrant", err)
	}
	if _, err := svc.RefreshTokens(context.Background(), client.ID, secret, rtCurrent, nil); err != nil {
		t.Errorf("token from the current session should still work: %v", err)
	}
}

func TestExchangeCode_RejectedAfterSessionSignedOut(t *testing.T) {
	// a code issued before the device was signed out must not mint tokens
	// for that session afterwards
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	code, verifier := issueCode(t, svc, client, user, sess, nil)

	if err := sharedStore.RevokeUserSession(context.Background(), user.ID, sess.ID); err != nil {
		t.Fatalf("RevokeUserSession: %v", err)
	}

	if _, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

func TestExchangeCode_RejectedForInactiveUser(t *testing.T) {
	// the status is set straight in the database, so the session stays signed
	// in: the user check must refuse the code on its own (an account disabled
	// before disabling also signed it out still has its sessions)
	for _, status := range []string{"disabled", "locked"} {
		t.Run(status, func(t *testing.T) {
			svc := newTestService(t)
			client, secret := newTestClient(t, clientOpts{})
			user := newTestUser(t)
			code, verifier := issueCode(t, svc, client, user, newTestSession(t, user.ID), nil)

			if _, err := sharedStore.Pool().Exec(context.Background(),
				`UPDATE users SET status = $2 WHERE id = $1`, user.ID, status); err != nil {
				t.Fatalf("set status: %v", err)
			}

			if _, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier); !errors.Is(err, ErrInvalidGrant) {
				t.Errorf("got %v, want ErrInvalidGrant", err)
			}
		})
	}
}

func TestExchangeCode_RejectedForDeletedUser(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	code, verifier := issueCode(t, svc, client, user, newTestSession(t, user.ID), nil)

	// straight in the database, so only the user check can refuse the code
	if _, err := sharedStore.Pool().Exec(context.Background(),
		`UPDATE users SET deleted_at = now() WHERE id = $1`, user.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	if _, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

func TestExchangeCode_RejectedAfterSessionExpired(t *testing.T) {
	// a code outlives its session when it is issued shortly before the session
	// ends: it must not mint tokens once the session has expired
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	code, verifier := issueCode(t, svc, client, user, sess, nil)

	if _, err := sharedStore.Pool().Exec(context.Background(),
		`UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id = $1`, sess.ID); err != nil {
		t.Fatalf("expire session: %v", err)
	}

	if _, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

// waitForLockWait waits until another connection to the test database is
// blocked on a row lock, so a test knows a goroutine reached the lock
func waitForLockWait(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := sharedStore.Pool().QueryRow(context.Background(),
			`SELECT count(*) FROM pg_stat_activity
			 WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			t.Fatalf("pg_stat_activity: %v", err)
		}
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no connection waited for the lock: issuance and revocation are not serialized")
}

func TestRefreshTokens_WaitsForRevocationInFlight(t *testing.T) {
	// a refresh that overlaps a device sign-out must not come out with a
	// working token: it waits for the revocation, then sees its token revoked
	ctx := context.Background()
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	rt := issueRefreshToken(t, svc, client, secret, user, sess)

	// a revocation in progress: it holds the user lock, its writes not yet done
	tx, err := sharedStore.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, user.ID); err != nil {
		t.Fatalf("lock user: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := svc.RefreshTokens(ctx, client.ID, secret, rt, nil)
		done <- err
	}()
	waitForLockWait(t)

	for _, q := range []string{
		`UPDATE sessions SET revoked_at = now() WHERE id = $1`,
		`UPDATE oidc_refresh_tokens SET revoked_at = now() WHERE session_id = $1 AND revoked_at IS NULL`,
	} {
		if _, err := tx.Exec(ctx, q, sess.ID); err != nil {
			t.Fatalf("revoke: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if err := <-done; !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("refresh during the revocation: got %v, want ErrInvalidGrant", err)
	}
}

func TestExchangeCode_RejectedWhenSessionExpiresDuringLockWait(t *testing.T) {
	// the exchange's transaction starts, then waits for the user lock; the
	// session expires during that wait and nothing revokes it: the expiry
	// check must use the time it runs, not the time the transaction began
	ctx := context.Background()
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	code, verifier := issueCode(t, svc, client, user, sess, nil)

	tx, err := sharedStore.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, user.ID); err != nil {
		t.Fatalf("lock user: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := svc.ExchangeCode(ctx, client.ID, secret, code, client.RedirectURIs[0], verifier)
		done <- err
	}()
	waitForLockWait(t)

	// expire the session after the exchange's transaction began
	if _, err := tx.Exec(ctx, `UPDATE sessions SET expires_at = clock_timestamp() WHERE id = $1`, sess.ID); err != nil {
		t.Fatalf("expire session: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	if err := <-done; !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("got %v, want ErrInvalidGrant", err)
	}
}

func TestRevokeUserSession_WaitsForIssuanceInFlight(t *testing.T) {
	// a device sign-out that overlaps a refresh must also revoke the token
	// that refresh is about to commit
	ctx := context.Background()
	client, _ := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)

	// an issuance in progress: it holds the user lock and has written a
	// refresh token for the session that is not committed yet
	tx, err := sharedStore.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR KEY SHARE`, user.ID); err != nil {
		t.Fatalf("lock user: %v", err)
	}
	rtID := "rt_" + mustRandom()
	if _, err := tx.Exec(ctx,
		`INSERT INTO oidc_refresh_tokens (id, client_id, user_id, session_id, scopes, expires_at)
		 VALUES ($1, $2, $3, $4, '{openid,offline_access}', now() + interval '1 day')`,
		rtID, client.ID, user.ID, sess.ID); err != nil {
		t.Fatalf("insert refresh token: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- sharedStore.RevokeUserSession(ctx, user.ID, sess.ID) }()
	waitForLockWait(t)

	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("RevokeUserSession: %v", err)
	}

	if _, err := sharedStore.GetOIDCRefreshToken(ctx, rtID); !errors.Is(err, postgres.ErrNotFound) {
		t.Errorf("the token committed during the sign-out is still active (err = %v)", err)
	}
}

// --- ClientCredentials -----------------------------------------------------

func TestClientCredentials_PublicClientRejected(t *testing.T) {
	svc := newTestService(t)
	client, _ := newTestClient(t, clientOpts{public: true, grantTypes: []string{"client_credentials"}})

	_, err := svc.ClientCredentials(context.Background(), client.ID, "", client.AllowedScopes)
	if !errors.Is(err, ErrUnauthorizedClient) {
		t.Errorf("got %v, want ErrUnauthorizedClient", err)
	}
}

func TestClientCredentials_HappyPath(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{
		scopes:     []string{"api:read"},
		grantTypes: []string{"client_credentials"},
	})

	resp, err := svc.ClientCredentials(context.Background(), client.ID, secret, []string{"api:read"})
	if err != nil {
		t.Fatalf("ClientCredentials: %v", err)
	}
	if resp.AccessToken == "" {
		t.Error("expected a non-empty access token")
	}
	if resp.IDToken != "" {
		t.Error("client_credentials must never produce an id_token (no user)")
	}
}

// --- Introspect / Revoke / UserInfo ---------------------------------------

func TestIntrospect_UnknownTokenIsInactiveNotError(t *testing.T) {
	svc := newTestService(t)
	resp, err := svc.Introspect(context.Background(), "at_does-not-exist", "")
	if err != nil {
		t.Fatalf("Introspect must not error for unknown tokens (RFC 7662): %v", err)
	}
	if resp.Active {
		t.Error("expected Active=false for an unknown token")
	}
}

func TestIntrospect_ActiveAccessToken(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	code, verifier := issueCode(t, svc, client, user, sess, nil)
	tok, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	resp, err := svc.Introspect(context.Background(), tok.AccessToken, "access_token")
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if !resp.Active {
		t.Fatal("expected Active=true for a freshly issued token")
	}
	if resp.ClientID != client.ID {
		t.Errorf("client_id = %q, want %q", resp.ClientID, client.ID)
	}
}

func TestIntrospect_RevokedTokenIsInactive(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	code, verifier := issueCode(t, svc, client, user, sess, nil)
	tok, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	if err := svc.Revoke(context.Background(), tok.AccessToken, "access_token"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	resp, err := svc.Introspect(context.Background(), tok.AccessToken, "access_token")
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if resp.Active {
		t.Error("expected Active=false for a revoked token")
	}
}

func TestRevoke_UnknownTokenSilentlySucceeds(t *testing.T) {
	// RFC 7009: the authorization server responds with 200 even if the
	// token was already invalid, to avoid token-existence oracles.
	svc := newTestService(t)
	if err := svc.Revoke(context.Background(), "at_does-not-exist", ""); err != nil {
		t.Errorf("Revoke of an unknown token should not error, got %v", err)
	}
}

func TestUserInfo_ScopesGateClaims(t *testing.T) {
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	code, verifier := issueCode(t, svc, client, user, sess, func(r *AuthRequest) {
		r.Scopes = []string{"openid"} // no "email", no "profile"
	})
	tok, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}

	claims, err := svc.UserInfo(context.Background(), tok.AccessToken)
	if err != nil {
		t.Fatalf("UserInfo: %v", err)
	}
	if claims["sub"] == "" || claims["sub"] == nil {
		t.Error("expected a non-empty sub claim")
	}
	if _, present := claims["email"]; present {
		t.Error("email claim must not be present without the email scope")
	}
	if _, present := claims["name"]; present {
		t.Error("name claim must not be present without the profile scope")
	}
}

func TestUserInfo_DisabledUserRejected(t *testing.T) {
	// A disable doesn't revoke already-issued access tokens, so UserInfo
	// is the backstop: a token minted while the account was active must
	// stop returning claims once the account is no longer active.
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{})
	user := newTestUser(t)
	sess := newTestSession(t, user.ID)
	code, verifier := issueCode(t, svc, client, user, sess, func(r *AuthRequest) {
		r.Scopes = []string{"openid"}
	})
	tok, err := svc.ExchangeCode(context.Background(), client.ID, secret, code, client.RedirectURIs[0], verifier)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if _, err := svc.UserInfo(context.Background(), tok.AccessToken); err != nil {
		t.Fatalf("UserInfo while active: %v", err)
	}

	disabled := "disabled"
	if _, err := sharedStore.UpdateUser(context.Background(), postgres.UpdateUserParams{ID: user.ID, Status: &disabled}); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	if _, err := svc.UserInfo(context.Background(), tok.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("disabled user: got %v, want ErrInvalidToken", err)
	}
}

func TestUserInfo_ClientCredentialsTokenRejected(t *testing.T) {
	// A machine-to-machine token has no associated user; UserInfo must
	// reject it rather than return empty/zero-value user claims.
	svc := newTestService(t)
	client, secret := newTestClient(t, clientOpts{
		scopes:     []string{"api:read"},
		grantTypes: []string{"client_credentials"},
	})
	tok, err := svc.ClientCredentials(context.Background(), client.ID, secret, []string{"api:read"})
	if err != nil {
		t.Fatalf("ClientCredentials: %v", err)
	}

	_, err = svc.UserInfo(context.Background(), tok.AccessToken)
	if !errors.Is(err, ErrInvalidToken) {
		t.Errorf("got %v, want ErrInvalidToken", err)
	}
}

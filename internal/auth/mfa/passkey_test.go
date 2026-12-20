package mfa

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"

	"github.com/lusopoint/lusoiam/internal/auth/mfa/passkeytest"
	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	postgrestest.Main(m, "iam_test_mfa", func(s *postgres.Store) { sharedStore = s })
}

const (
	testRPID   = "iam.example.com"
	testOrigin = "https://iam.example.com"
)

var userSeq int64

func newPasskeyService(t *testing.T) *Service {
	t.Helper()
	if sharedStore == nil {
		t.Skip("postgres not reachable (try `make compose-dev-up`)")
	}
	s, err := New(Config{
		Store:           sharedStore,
		Signer:          crypto.NewCookieSigner("mfa-test-secret-0123456789abcdef"),
		WebAuthnRPID:    testRPID,
		WebAuthnOrigins: []string{testOrigin},
	})
	if err != nil {
		t.Fatalf("mfa service: %v", err)
	}
	return s
}

func newTestUser(t *testing.T) *postgres.User {
	t.Helper()
	email := fmt.Sprintf("passkey-%d-%d@example.com", time.Now().UnixNano(), atomic.AddInt64(&userSeq, 1))
	u, err := sharedStore.CreateUser(context.Background(), postgres.CreateUserParams{Email: &email})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// postWithCookies builds the browser's POST, carrying the ceremony cookies
func postWithCookies(body []byte, cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://iam.example.com/", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// register adds key as a passkey of user through the /mfa/enroll ceremony
func register(t *testing.T, s *Service, user *postgres.User, key *passkeytest.Authenticator, o passkeytest.RegisterOpts) *postgres.UserMFAMethod {
	t.Helper()
	rec := httptest.NewRecorder()
	opts, err := s.BeginWebAuthnRegistration(context.Background(), rec, user, true)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	body := key.Register(t, b64(opts.Response.Challenge), o)
	m, err := s.FinishWebAuthnRegistration(context.Background(),
		postWithCookies(body, rec.Result().Cookies()), httptest.NewRecorder(), user, "")
	if err != nil {
		t.Fatalf("finish registration: %v", err)
	}
	return m
}

// ceremony is one started passkey sign-in: its challenge and cookie
type ceremony struct {
	challenge string
	cookies   []*http.Cookie
}

func begin(t *testing.T, s *Service) ceremony {
	t.Helper()
	rec := httptest.NewRecorder()
	opts, err := s.BeginPasskeyLogin(rec, true)
	if err != nil {
		t.Fatalf("begin passkey login: %v", err)
	}
	return ceremony{challenge: b64(opts.Response.Challenge), cookies: rec.Result().Cookies()}
}

func finish(s *Service, c ceremony, body []byte) (*PasskeyLogin, error) {
	return s.FinishPasskeyLogin(context.Background(), postWithCookies(body, c.cookies), httptest.NewRecorder())
}

// a registered passkey signs in on its own and records its use
func TestPasskeyLogin_SignsIn(t *testing.T) {
	s := newPasskeyService(t)
	user := newTestUser(t)
	key := passkeytest.New(t, testRPID, testOrigin)
	method := register(t, s, user, key, passkeytest.RegisterOpts{})

	c := begin(t, s)
	login, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{}))
	if err != nil {
		t.Fatalf("FinishPasskeyLogin: %v", err)
	}
	if login.User.ID != user.ID || login.Method.ID != method.ID {
		t.Fatalf("signed in user %v with method %v, want user %v with method %v",
			login.User.ID, login.Method.ID, user.ID, method.ID)
	}
	got, err := sharedStore.GetMFAMethod(context.Background(), method.ID)
	if err != nil {
		t.Fatalf("reload method: %v", err)
	}
	if got.LastUsedAt == nil {
		t.Fatal("last_used_at was not set after the sign-in")
	}
}

// A passkey's signature counter must only move forward. An assertion whose
// counter does not advance past the stored one signals a cloned authenticator
// and is rejected. Regression test: verification compares against the live
// `counter` column, which each sign-in advances, not the registration-time
// value in the credential JSON (which never moves), so clone detection and
// rollback protection actually work.
func TestPasskeyLogin_CounterRollbackRejected(t *testing.T) {
	s := newPasskeyService(t)
	ctx := context.Background()
	user := newTestUser(t)
	key := passkeytest.New(t, testRPID, testOrigin)
	method := register(t, s, user, key, passkeytest.RegisterOpts{})

	// a normal sign-in advances the stored counter to 2
	c := begin(t, s)
	if _, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{Counter: 2})); err != nil {
		t.Fatalf("first sign-in (counter 2): %v", err)
	}
	if got, err := sharedStore.GetMFAMethod(ctx, method.ID); err != nil {
		t.Fatalf("reload method: %v", err)
	} else if got.Counter != 2 {
		t.Fatalf("stored counter = %d after a counter-2 sign-in, want 2", got.Counter)
	}

	// a clone presenting an older (1) or stale-equal (2) counter is rejected
	for _, counter := range []uint32{1, 2} {
		c := begin(t, s)
		_, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{Counter: counter}))
		if !errors.Is(err, ErrPasskeyInvalid) {
			t.Fatalf("sign-in with counter %d: error = %v, want ErrPasskeyInvalid", counter, err)
		}
	}

	// the rejected attempts must not have lowered the stored counter
	if got, err := sharedStore.GetMFAMethod(ctx, method.ID); err != nil {
		t.Fatalf("reload method: %v", err)
	} else if got.Counter != 2 {
		t.Fatalf("stored counter = %d after rejected rollbacks, want it to stay 2", got.Counter)
	}

	// a genuine advance still signs in and moves the counter on
	c = begin(t, s)
	if _, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{Counter: 3})); err != nil {
		t.Fatalf("later sign-in (counter 3): %v", err)
	}
	if got, err := sharedStore.GetMFAMethod(ctx, method.ID); err != nil {
		t.Fatalf("reload method: %v", err)
	} else if got.Counter != 3 {
		t.Fatalf("stored counter = %d after a counter-3 sign-in, want 3", got.Counter)
	}
}

// Two sign-ins racing: one verified against the counter read before the
// other advanced it must not succeed. The test holds the credential row with
// an uncommitted counter of 5 (the faster ceremony's write), lets a counter-4
// sign-in verify against the committed 0 and block on its own write, then
// commits. The blocked write re-checks against 5 and must be rejected.
func TestPasskeyLogin_ConcurrentLowerCounterRejected(t *testing.T) {
	s := newPasskeyService(t)
	ctx := context.Background()
	user := newTestUser(t)
	key := passkeytest.New(t, testRPID, testOrigin)
	method := register(t, s, user, key, passkeytest.RegisterOpts{})

	tx, err := sharedStore.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE user_mfa_methods SET counter = 5 WHERE id = $1`, method.ID); err != nil {
		t.Fatalf("hold the row: %v", err)
	}

	c := begin(t, s)
	body := key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{Counter: 4})
	done := make(chan error, 1)
	go func() {
		_, err := finish(s, c, body)
		done <- err
	}()

	// wait until the sign-in has verified (against 0) and waits on the row
	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		if err := sharedStore.Pool().QueryRow(ctx,
			`SELECT count(*) FROM pg_stat_activity
			 WHERE datname = current_database() AND wait_event_type = 'Lock'
			   AND query LIKE 'UPDATE user_mfa_methods SET counter%'`).Scan(&n); err != nil {
			t.Fatalf("pg_stat_activity: %v", err)
		}
		if n > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("sign-in finished before reaching the counter write: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the sign-in never waited on the counter write")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit the faster sign-in: %v", err)
	}

	select {
	case err := <-done:
		if !errors.Is(err, ErrPasskeyInvalid) {
			t.Fatalf("lower-counter sign-in: error = %v, want ErrPasskeyInvalid", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the sign-in did not finish after the row was released")
	}
	got, err := sharedStore.GetMFAMethod(ctx, method.ID)
	if err != nil {
		t.Fatalf("reload method: %v", err)
	}
	if got.Counter != 5 {
		t.Fatalf("stored counter = %d, want 5", got.Counter)
	}
}

// failCounterWrites makes every UPDATE of one credential row fail, through a
// trigger scoped to that row so other tests sharing the database are unaffected
func failCounterWrites(t *testing.T, methodID [16]byte) {
	t.Helper()
	ctx := context.Background()
	b := methodID
	id := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	name := fmt.Sprintf("test_fail_counter_%x", b)
	for _, q := range []string{
		`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN RAISE EXCEPTION 'counter write blocked by test'; END $$`,
		`CREATE TRIGGER ` + name + ` BEFORE UPDATE ON user_mfa_methods
		 FOR EACH ROW WHEN (OLD.id = '` + id + `') EXECUTE FUNCTION ` + name + `()`,
	} {
		if _, err := sharedStore.Pool().Exec(ctx, q); err != nil {
			t.Fatalf("install failing trigger: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = sharedStore.Pool().Exec(ctx, `DROP TRIGGER IF EXISTS `+name+` ON user_mfa_methods`)
		_, _ = sharedStore.Pool().Exec(ctx, `DROP FUNCTION IF EXISTS `+name+`()`)
	})
}

// A sign-in whose signature counter could not be stored must fail: the
// stored counter is what the next assertion is checked against, so a
// silent write failure would let a later rolled-back counter through.
// Covers the passwordless sign-in and the second-factor WebAuthn step.
func TestWebAuthnLogin_CounterWriteFailureFailsSignIn(t *testing.T) {
	s := newPasskeyService(t)
	ctx := context.Background()
	cases := []struct {
		name   string
		signIn func(t *testing.T, user *postgres.User, key *passkeytest.Authenticator) error
	}{
		{"passkey sign-in", func(t *testing.T, user *postgres.User, key *passkeytest.Authenticator) error {
			c := begin(t, s)
			login, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{Counter: 2}))
			if err == nil && login == nil {
				t.Fatal("FinishPasskeyLogin returned neither a login nor an error")
			}
			return err
		}},
		{"second factor", func(t *testing.T, user *postgres.User, key *passkeytest.Authenticator) error {
			rec := httptest.NewRecorder()
			opts, err := s.BeginWebAuthnLogin(ctx, rec, user, true)
			if err != nil {
				t.Fatalf("BeginWebAuthnLogin: %v", err)
			}
			body := key.Sign(t, b64(opts.Response.Challenge), user.ID.Bytes[:], passkeytest.SignOpts{Counter: 2})
			_, _, err = s.FinishWebAuthnLogin(ctx, postWithCookies(body, rec.Result().Cookies()), httptest.NewRecorder(), user)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user := newTestUser(t)
			key := passkeytest.New(t, testRPID, testOrigin)
			method := register(t, s, user, key, passkeytest.RegisterOpts{})
			failCounterWrites(t, method.ID.Bytes)

			err := tc.signIn(t, user, key)
			if err == nil {
				t.Fatal("sign-in succeeded although its counter could not be stored")
			}
			if !strings.Contains(err.Error(), "counter write blocked by test") {
				t.Fatalf("error = %v, want the failed counter write", err)
			}
			got, err := sharedStore.GetMFAMethod(ctx, method.ID)
			if err != nil {
				t.Fatalf("reload method: %v", err)
			}
			if got.Counter != 0 {
				t.Fatalf("stored counter = %d, want it unchanged at 0", got.Counter)
			}
		})
	}
}

// the options ask for user verification and no particular account
func TestBeginPasskeyLogin_RequiresUserVerification(t *testing.T) {
	s := newPasskeyService(t)
	opts, err := s.BeginPasskeyLogin(httptest.NewRecorder(), true)
	if err != nil {
		t.Fatalf("BeginPasskeyLogin: %v", err)
	}
	if opts.Response.UserVerification != protocol.VerificationRequired {
		t.Fatalf("userVerification = %q, want required", opts.Response.UserVerification)
	}
	if len(opts.Response.AllowedCredentials) != 0 {
		t.Fatalf("allowCredentials has %d entries, a usernameless sign-in lists none", len(opts.Response.AllowedCredentials))
	}
}

func TestPasskeyLogin_Rejected(t *testing.T) {
	s := newPasskeyService(t)
	owner := newTestUser(t)
	key := passkeytest.New(t, testRPID, testOrigin)
	register(t, s, owner, key, passkeytest.RegisterOpts{})

	other := newTestUser(t)
	register(t, s, other, passkeytest.New(t, testRPID, testOrigin), passkeytest.RegisterOpts{})
	noKeys := newTestUser(t)
	unregistered := passkeytest.New(t, testRPID, testOrigin)

	cases := []struct {
		name string
		body func(challenge string) []byte
		want error
	}{
		{
			// touched, but no fingerprint, face or PIN: only one factor
			name: "no user verification",
			body: func(c string) []byte {
				return key.Sign(t, c, owner.ID.Bytes[:], passkeytest.SignOpts{NoUserVerification: true})
			},
			want: ErrPasskeyInvalid,
		},
		{
			name: "wrong origin",
			body: func(c string) []byte {
				return key.Sign(t, c, owner.ID.Bytes[:], passkeytest.SignOpts{Origin: "https://evil.example.com"})
			},
			want: ErrPasskeyInvalid,
		},
		{
			name: "key that was never registered",
			body: func(c string) []byte { return unregistered.Sign(t, c, owner.ID.Bytes[:], passkeytest.SignOpts{}) },
			want: ErrPasskeyUnknown,
		},
		{
			// the response claims another account, that account doesn't own the key
			name: "user handle of another user",
			body: func(c string) []byte { return key.Sign(t, c, other.ID.Bytes[:], passkeytest.SignOpts{}) },
			want: ErrPasskeyUnknown,
		},
		{
			name: "user handle of a user without passkeys",
			body: func(c string) []byte { return key.Sign(t, c, noKeys.ID.Bytes[:], passkeytest.SignOpts{}) },
			want: ErrPasskeyUnknown,
		},
		{
			name: "user handle that is not a user id",
			body: func(c string) []byte { return key.Sign(t, c, []byte("nope"), passkeytest.SignOpts{}) },
			want: ErrPasskeyUnknown,
		},
		{
			name: "malformed response",
			body: func(string) []byte { return []byte(`{"id":"x"}`) },
			want: ErrPasskeyInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := begin(t, s)
			login, err := finish(s, c, tc.body(c.challenge))
			if !errors.Is(err, tc.want) {
				t.Fatalf("FinishPasskeyLogin error = %v, want %v", err, tc.want)
			}
			if login != nil {
				t.Fatalf("FinishPasskeyLogin returned a login %+v with error %v", login, err)
			}
		})
	}
}

// a passkey response can't be sent again, also not twice at the same time
func TestPasskeyLogin_ChallengeIsSingleUse(t *testing.T) {
	s := newPasskeyService(t)
	user := newTestUser(t)
	key := passkeytest.New(t, testRPID, testOrigin)
	register(t, s, user, key, passkeytest.RegisterOpts{})

	c := begin(t, s)
	body := key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{})

	const n = 4
	var (
		wg   sync.WaitGroup
		errs = make([]error, n)
	)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = finish(s, c, body)
		}(i)
	}
	wg.Wait()

	ok := 0
	for i, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrPasskeyReplayed):
			t.Errorf("request %d: error = %v, want ErrPasskeyReplayed", i, err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d requests signed in with one challenge, want exactly 1", ok)
	}
	if _, err := finish(s, c, body); !errors.Is(err, ErrPasskeyReplayed) {
		t.Fatalf("replay later: error = %v, want ErrPasskeyReplayed", err)
	}
}

func TestPasskeyLogin_ChallengeCookie(t *testing.T) {
	s := newPasskeyService(t)
	user := newTestUser(t)
	key := passkeytest.New(t, testRPID, testOrigin)
	register(t, s, user, key, passkeytest.RegisterOpts{})

	t.Run("missing", func(t *testing.T) {
		c := begin(t, s)
		c.cookies = nil
		if _, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{})); !errors.Is(err, ErrPasskeyChallenge) {
			t.Fatalf("error = %v, want ErrPasskeyChallenge", err)
		}
	})

	t.Run("tampered", func(t *testing.T) {
		c := begin(t, s)
		for _, ck := range c.cookies {
			ck.Value = "x" + ck.Value
		}
		if _, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{})); !errors.Is(err, ErrPasskeyChallenge) {
			t.Fatalf("error = %v, want ErrPasskeyChallenge", err)
		}
	})

	t.Run("expired", func(t *testing.T) {
		// the browser drops the cookie after 5 minutes, the server must not
		// rely on that: a cookie kept by an attacker carries its expiry
		challenge := "expired-challenge-0123456789"
		sd, _ := json.Marshal(wa.SessionData{
			Challenge:        challenge,
			RelyingPartyID:   testRPID,
			UserVerification: protocol.VerificationRequired,
			Expires:          time.Now().Add(-time.Second),
		})
		c := ceremony{challenge: challenge, cookies: []*http.Cookie{{Name: passkeyCookieName, Value: s.signer.Sign(string(sd))}}}
		if _, err := finish(s, c, key.Sign(t, challenge, user.ID.Bytes[:], passkeytest.SignOpts{})); !errors.Is(err, ErrPasskeyChallenge) {
			t.Fatalf("error = %v, want ErrPasskeyChallenge", err)
		}
	})

	t.Run("challenge of another ceremony", func(t *testing.T) {
		first, second := begin(t, s), begin(t, s)
		// signed for the first challenge, sent with the second cookie
		first.cookies = second.cookies
		if _, err := finish(s, first, key.Sign(t, first.challenge, user.ID.Bytes[:], passkeytest.SignOpts{})); !errors.Is(err, ErrPasskeyInvalid) {
			t.Fatalf("error = %v, want ErrPasskeyInvalid", err)
		}
	})
}

func TestPasskeyLogin_InactiveUsers(t *testing.T) {
	s := newPasskeyService(t)
	ctx := context.Background()

	for _, status := range []string{"disabled", "locked"} {
		t.Run(status, func(t *testing.T) {
			user := newTestUser(t)
			key := passkeytest.New(t, testRPID, testOrigin)
			register(t, s, user, key, passkeytest.RegisterOpts{})
			if _, err := sharedStore.UpdateUser(ctx, postgres.UpdateUserParams{ID: user.ID, Status: &status}); err != nil {
				t.Fatalf("set status: %v", err)
			}
			c := begin(t, s)
			login, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{}))
			if !errors.Is(err, ErrPasskeyUserInactive) {
				t.Fatalf("error = %v, want ErrPasskeyUserInactive", err)
			}
			if login == nil || login.User == nil || login.User.ID != user.ID {
				t.Fatalf("login = %+v, want the user for the audit log", login)
			}
		})
	}

	t.Run("deleted", func(t *testing.T) {
		user := newTestUser(t)
		key := passkeytest.New(t, testRPID, testOrigin)
		register(t, s, user, key, passkeytest.RegisterOpts{})
		if err := sharedStore.SoftDeleteUser(ctx, user.ID); err != nil {
			t.Fatalf("delete user: %v", err)
		}
		c := begin(t, s)
		if _, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{})); !errors.Is(err, ErrPasskeyUnknown) {
			t.Fatalf("error = %v, want ErrPasskeyUnknown", err)
		}
	})
}

// someone guessing the password must not lock the passkey owner out
func TestPasskeyLogin_AllowedDuringPasswordLockout(t *testing.T) {
	s := newPasskeyService(t)
	ctx := context.Background()
	user := newTestUser(t)
	hash, err := crypto.HashPassword("correct horse battery")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if err := sharedStore.UpsertCredential(ctx, user.ID, hash); err != nil {
		t.Fatalf("set password: %v", err)
	}
	if err := sharedStore.SetLockout(ctx, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("lock out: %v", err)
	}
	key := passkeytest.New(t, testRPID, testOrigin)
	register(t, s, user, key, passkeytest.RegisterOpts{})

	c := begin(t, s)
	if _, err := finish(s, c, key.Sign(t, c.challenge, user.ID.Bytes[:], passkeytest.SignOpts{})); err != nil {
		t.Fatalf("FinishPasskeyLogin during a password lockout: %v", err)
	}
	cred, err := sharedStore.GetCredential(ctx, user.ID)
	if err != nil {
		t.Fatalf("load credential: %v", err)
	}
	if cred.LockedUntil == nil {
		t.Fatal("the passkey sign-in lifted the password lockout")
	}
}

func TestWebAuthnRegistration_PasskeyOptions(t *testing.T) {
	s := newPasskeyService(t)
	user := newTestUser(t)
	first := passkeytest.New(t, testRPID, testOrigin)
	register(t, s, user, first, passkeytest.RegisterOpts{})

	opts, err := s.BeginWebAuthnRegistration(context.Background(), httptest.NewRecorder(), user, true)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegistration: %v", err)
	}
	sel := opts.Response.AuthenticatorSelection
	if sel.ResidentKey != protocol.ResidentKeyRequirementPreferred {
		t.Errorf("residentKey = %q, want preferred", sel.ResidentKey)
	}
	if sel.RequireResidentKey == nil || *sel.RequireResidentKey {
		t.Errorf("requireResidentKey = %v, want false so a security key without storage can still be added", sel.RequireResidentKey)
	}
	if !opts.Response.Extensions.CredProps {
		t.Error("the credProps extension is not requested")
	}
	excluded := false
	for _, c := range opts.Response.CredentialExcludeList {
		if bytes.Equal(c.CredentialID, first.CredentialID) {
			excluded = true
		}
	}
	if !excluded {
		t.Error("the key the user already has is not in excludeCredentials")
	}
}

func TestWebAuthnRegistration_SavesDiscoverable(t *testing.T) {
	s := newPasskeyService(t)
	yes, no := true, false
	cases := []struct {
		name string
		o    passkeytest.RegisterOpts
		want *bool
	}{
		{"stored on the key", passkeytest.RegisterOpts{RK: &yes}, &yes},
		{"not stored on the key", passkeytest.RegisterOpts{RK: &no}, &no},
		{"browser didn't say", passkeytest.RegisterOpts{}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := register(t, s, newTestUser(t), passkeytest.New(t, testRPID, testOrigin), tc.o)
			got, err := sharedStore.GetMFAMethod(context.Background(), m.ID)
			if err != nil {
				t.Fatalf("reload method: %v", err)
			}
			if (got.Discoverable == nil) != (tc.want == nil) || (got.Discoverable != nil && *got.Discoverable != *tc.want) {
				t.Fatalf("discoverable = %v, want %v", deref(got.Discoverable), deref(tc.want))
			}
		})
	}
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

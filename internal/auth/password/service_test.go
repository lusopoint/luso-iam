package password

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	postgrestest.Main(m, "iam_test_password", func(s *postgres.Store) { sharedStore = s })
}

var seq int64

const (
	oldPassword = "correct horse battery"
	newPassword = "a brand new long password"
	minLength   = 12
)

// newTestUser creates an active user with oldPassword as its password
func newTestUser(t *testing.T) *postgres.User {
	t.Helper()
	postgrestest.Require(t, sharedStore)
	ctx := context.Background()
	n := atomic.AddInt64(&seq, 1)
	email := fmt.Sprintf("user-%d-%d@example.com", time.Now().UnixNano(), n)
	u, err := sharedStore.CreateUser(ctx, postgres.CreateUserParams{Email: &email})
	if err != nil {
		t.Fatalf("create test user: %v", err)
	}
	hash, err := crypto.HashPassword(oldPassword)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if err := sharedStore.UpsertCredential(ctx, u.ID, hash); err != nil {
		t.Fatalf("set password: %v", err)
	}
	return u
}

func passwordMatches(t *testing.T, u *postgres.User, pw string) bool {
	t.Helper()
	postgrestest.Require(t, sharedStore)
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

func TestChangePassword_Success(t *testing.T) {
	postgrestest.Require(t, sharedStore)
	svc := New(sharedStore)
	u := newTestUser(t)

	if err := svc.ChangePassword(context.Background(), u.ID, oldPassword, newPassword, minLength); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if !passwordMatches(t, u, newPassword) {
		t.Error("new password does not verify after the change")
	}
	if passwordMatches(t, u, oldPassword) {
		t.Error("old password still verifies after the change")
	}
}

func TestChangePassword_WrongCurrentCountsAsFailure(t *testing.T) {
	postgrestest.Require(t, sharedStore)
	svc := New(sharedStore)
	u := newTestUser(t)

	err := svc.ChangePassword(context.Background(), u.ID, "not the password", newPassword, minLength)
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err = %v, want ErrInvalidCredentials", err)
	}
	if !passwordMatches(t, u, oldPassword) {
		t.Error("password changed despite a wrong current password")
	}
	cred, err := sharedStore.GetCredential(context.Background(), u.ID)
	if err != nil {
		t.Fatalf("get credential: %v", err)
	}
	if cred.FailedAttempts != 1 {
		t.Errorf("failed_attempts = %d, want 1", cred.FailedAttempts)
	}
}

// a stolen session must not be usable to brute-force the current password
func TestChangePassword_LocksAfterRepeatedFailures(t *testing.T) {
	postgrestest.Require(t, sharedStore)
	svc := New(sharedStore)
	u := newTestUser(t)
	ctx := context.Background()

	for i := 0; i < maxFailedAttempts; i++ {
		if err := svc.ChangePassword(ctx, u.ID, "wrong", newPassword, minLength); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: err = %v, want ErrInvalidCredentials", i+1, err)
		}
	}

	// even the right password is refused while locked
	err := svc.ChangePassword(ctx, u.ID, oldPassword, newPassword, minLength)
	if !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("err = %v, want ErrAccountLocked", err)
	}
	if !passwordMatches(t, u, oldPassword) {
		t.Error("password changed while the account was locked")
	}
}

func TestChangePassword_TooShort(t *testing.T) {
	postgrestest.Require(t, sharedStore)
	svc := New(sharedStore)
	u := newTestUser(t)

	err := svc.ChangePassword(context.Background(), u.ID, oldPassword, "short", minLength)
	if !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("err = %v, want ErrPasswordTooShort", err)
	}
	if !passwordMatches(t, u, oldPassword) {
		t.Error("password changed despite being too short")
	}
	// a too-short new password is a typo, not a guess: it must not count
	cred, err := sharedStore.GetCredential(context.Background(), u.ID)
	if err != nil {
		t.Fatalf("get credential: %v", err)
	}
	if cred.FailedAttempts != 0 {
		t.Errorf("failed_attempts = %d, want 0", cred.FailedAttempts)
	}
}

func TestChangePassword_NoPassword(t *testing.T) {
	postgrestest.Require(t, sharedStore)
	svc := New(sharedStore)
	n := atomic.AddInt64(&seq, 1)
	email := fmt.Sprintf("federated-%d-%d@example.com", time.Now().UnixNano(), n)
	u, err := sharedStore.CreateUser(context.Background(), postgres.CreateUserParams{Email: &email})
	if err != nil {
		t.Fatalf("create test user: %v", err)
	}

	err = svc.ChangePassword(context.Background(), u.ID, "anything", newPassword, minLength)
	if !errors.Is(err, ErrNoPassword) {
		t.Fatalf("err = %v, want ErrNoPassword", err)
	}
	if _, err := sharedStore.GetCredential(context.Background(), u.ID); !errors.Is(err, postgres.ErrNotFound) {
		t.Errorf("a credential was created for a user without a password: %v", err)
	}
}

func TestChangePassword_ClearsFailureCounter(t *testing.T) {
	postgrestest.Require(t, sharedStore)
	svc := New(sharedStore)
	u := newTestUser(t)
	ctx := context.Background()

	_ = svc.ChangePassword(ctx, u.ID, "wrong", newPassword, minLength)
	if err := svc.ChangePassword(ctx, u.ID, oldPassword, newPassword, minLength); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	cred, err := sharedStore.GetCredential(ctx, u.ID)
	if err != nil {
		t.Fatalf("get credential: %v", err)
	}
	if cred.FailedAttempts != 0 || cred.LockedUntil != nil {
		t.Errorf("failed_attempts = %d, locked_until = %v; want 0 and nil", cred.FailedAttempts, cred.LockedUntil)
	}
}

func TestReplacePasswordHash_RejectsStaleHash(t *testing.T) {
	u := newTestUser(t)
	ctx := context.Background()

	stale, err := crypto.HashPassword("not the stored password")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	next, err := crypto.HashPassword(newPassword)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if err := sharedStore.ReplacePasswordHash(ctx, u.ID, stale, next); !errors.Is(err, postgres.ErrNotFound) {
		t.Fatalf("ReplacePasswordHash with a stale hash = %v, want ErrNotFound", err)
	}
	if !passwordMatches(t, u, oldPassword) {
		t.Error("password changed even though the expected hash did not match")
	}
}

// two requests that both know the current password must not both succeed:
// the loser would sign out the winner's other sessions
func TestChangePassword_ConcurrentChangesOnlyOneWins(t *testing.T) {
	postgrestest.Require(t, sharedStore)
	svc := New(sharedStore)
	u := newTestUser(t)
	ctx := context.Background()

	const n = 4
	errs := make([]error, n)
	var start, done sync.WaitGroup
	start.Add(1)
	for i := range n {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			errs[i] = svc.ChangePassword(ctx, u.ID, oldPassword, fmt.Sprintf("%s %d", newPassword, i), minLength)
		}()
	}
	start.Done()
	done.Wait()

	winner := -1
	for i, err := range errs {
		switch {
		case err == nil:
			if winner >= 0 {
				t.Fatalf("requests %d and %d both changed the password", winner, i)
			}
			winner = i
		case errors.Is(err, ErrPasswordChanged), errors.Is(err, ErrInvalidCredentials):
			// lost the race, before or after reading the credential
		default:
			t.Errorf("request %d: unexpected error %v", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no request changed the password")
	}
	if !passwordMatches(t, u, fmt.Sprintf("%s %d", newPassword, winner)) {
		t.Error("stored password is not the winner's")
	}
}

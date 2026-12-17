package passwordreset

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/email"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

// sharedStore is nil when postgres is unreachable, the tests that need it skip
var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	store, cleanup, err := postgrestest.Start(context.Background(), "iam_test_passwordreset")
	if err != nil {
		fmt.Fprintf(os.Stderr, "passwordreset: skipping integration tests, could not reach postgres (try `make compose-dev-up`): %v\n", err)
		os.Exit(m.Run())
	}
	sharedStore = store
	code := m.Run()
	cleanup()
	os.Exit(code)
}

type nopSender struct{}

func (nopSender) Send(context.Context, email.Message) error { return nil }

var seq int64

const (
	oldPassword = "correct horse battery"
	newPassword = "a brand new long password"
)

// setup returns the service, a user with oldPassword, one live session of
// theirs, and a valid reset token for them
func setup(t *testing.T) (*Service, *postgres.User, *postgres.Session, string) {
	t.Helper()
	if sharedStore == nil {
		t.Skip("postgres not reachable (try `make compose-dev-up`)")
	}
	ctx := context.Background()
	svc, err := New(Config{Store: sharedStore, Sender: nopSender{}, BaseURL: "https://iam.example.com", From: "iam@example.com"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	n := atomic.AddInt64(&seq, 1)
	addr := fmt.Sprintf("reset-%d-%d@example.com", time.Now().UnixNano(), n)
	u, err := sharedStore.CreateUser(ctx, postgres.CreateUserParams{Email: &addr})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	hash, err := crypto.HashPassword(oldPassword)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if err := sharedStore.UpsertCredential(ctx, u.ID, hash); err != nil {
		t.Fatalf("set password: %v", err)
	}
	sess, err := sharedStore.CreateSession(ctx, postgres.CreateSessionParams{UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	token := fmt.Sprintf("test-token-%d-%d", time.Now().UnixNano(), n)
	if err := sharedStore.CreatePasswordResetToken(ctx, hashToken(token), u.ID, time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatalf("create reset token: %v", err)
	}
	return svc, u, sess, token
}

func sessionActive(t *testing.T, s *postgres.Session) bool {
	t.Helper()
	_, err := sharedStore.GetActiveSession(context.Background(), s.ID)
	return err == nil
}

func TestReset_RevokesSessionsAndConsumesToken(t *testing.T) {
	svc, _, sess, token := setup(t)
	ctx := context.Background()

	if err := svc.Reset(ctx, token, newPassword); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if sessionActive(t, sess) {
		t.Error("the user's session is still active after the reset")
	}
	if _, err := svc.Verify(ctx, token); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("Verify after reset = %v, want ErrInvalidToken", err)
	}
}

// a reset that could not sign the user out must fail and leave the link
// usable, so the user can retry instead of keeping an intruder's session alive
func TestReset_FailedRevocationKeepsTokenForRetry(t *testing.T) {
	svc, u, sess, token := setup(t)
	ctx := context.Background()

	t.Run("revocation fails", func(t *testing.T) {
		postgrestest.FailUpdates(t, sharedStore, "sessions", u.ID)
		if err := svc.Reset(ctx, token, newPassword); err == nil {
			t.Fatal("Reset reported success although the sessions were not revoked")
		}
		if !sessionActive(t, sess) {
			t.Fatal("the injected failure did not stop the revocation, the test proves nothing")
		}
		if _, err := svc.Verify(ctx, token); err != nil {
			t.Fatalf("the token was consumed by a failed reset: %v", err)
		}
	})

	// the failure is removed when the subtest ends, the same link now works
	if err := svc.Reset(ctx, token, newPassword); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if sessionActive(t, sess) {
		t.Error("the user's session is still active after the retry")
	}
}

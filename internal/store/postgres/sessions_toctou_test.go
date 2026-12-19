package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

// sharedStore is provisioned once in TestMain and reused by every test in
// this file (same pattern as the service-level integration tests).
var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	store, cleanup, err := postgrestest.Start(context.Background(), "iam_test_store")
	if err != nil {
		fmt.Fprintf(os.Stderr, "postgres: skipping integration tests, could not reach postgres (try `make compose-dev-up`): %v\n", err)
		os.Exit(0)
	}
	sharedStore = store
	code := m.Run()
	cleanup()
	os.Exit(code)
}

var seq int64

func newUser(t *testing.T) *postgres.User {
	t.Helper()
	n := atomic.AddInt64(&seq, 1)
	email := fmt.Sprintf("toctou-%d-%d@example.com", time.Now().UnixNano(), n)
	u, err := sharedStore.CreateUser(context.Background(), postgres.CreateUserParams{Email: &email})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func activeParams(userID pgtype.UUID) postgres.CreateSessionParams {
	return postgres.CreateSessionParams{UserID: userID, ExpiresAt: time.Now().Add(time.Hour)}
}

func TestCreateSessionForActiveUser_ActiveSucceeds(t *testing.T) {
	ctx := context.Background()
	u := newUser(t)

	sess, err := sharedStore.CreateSessionForActiveUser(ctx, activeParams(u.ID))
	if err != nil {
		t.Fatalf("expected a session for an active user, got %v", err)
	}
	if sess == nil || !sess.ID.Valid {
		t.Fatal("expected a valid session row")
	}
}

func TestCreateSessionForActiveUser_RejectsDisabled(t *testing.T) {
	ctx := context.Background()
	u := newUser(t)
	disabled := "disabled"
	if _, err := sharedStore.UpdateUser(ctx, postgres.UpdateUserParams{ID: u.ID, Status: &disabled}); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	_, err := sharedStore.CreateSessionForActiveUser(ctx, activeParams(u.ID))
	if !errors.Is(err, postgres.ErrUserInactive) {
		t.Fatalf("want ErrUserInactive for a disabled user, got %v", err)
	}
	assertNoActiveSession(t, u.ID)
}

func TestCreateSessionForActiveUser_RejectsLocked(t *testing.T) {
	ctx := context.Background()
	u := newUser(t)
	locked := "locked"
	if _, err := sharedStore.UpdateUser(ctx, postgres.UpdateUserParams{ID: u.ID, Status: &locked}); err != nil {
		t.Fatalf("lock user: %v", err)
	}

	_, err := sharedStore.CreateSessionForActiveUser(ctx, activeParams(u.ID))
	if !errors.Is(err, postgres.ErrUserInactive) {
		t.Fatalf("want ErrUserInactive for a locked user, got %v", err)
	}
	assertNoActiveSession(t, u.ID)
}

func TestCreateSessionForActiveUser_RejectsDeleted(t *testing.T) {
	ctx := context.Background()
	u := newUser(t)
	if err := sharedStore.SoftDeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	_, err := sharedStore.CreateSessionForActiveUser(ctx, activeParams(u.ID))
	if !errors.Is(err, postgres.ErrUserInactive) {
		t.Fatalf("want ErrUserInactive for a deleted user, got %v", err)
	}
	assertNoActiveSession(t, u.ID)
}

// TestCreateSessionForActiveUser_RaceWithDisable is the TOCTOU regression:
// a sign-in and an account disable run concurrently. Whichever wins the
// user-row lock, the invariant must hold afterwards — no live (non-revoked)
// session for a disabled user. If the create wins the lock the disable's
// revocation must then catch the new session; if the disable wins the create
// must be refused. Running many iterations exercises both orderings.
func TestCreateSessionForActiveUser_RaceWithDisable(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 40; i++ {
		u := newUser(t)
		disabled := "disabled"

		var wg sync.WaitGroup
		wg.Add(2)
		var createErr error
		go func() {
			defer wg.Done()
			_, createErr = sharedStore.CreateSessionForActiveUser(ctx, activeParams(u.ID))
		}()
		go func() {
			defer wg.Done()
			if _, err := sharedStore.UpdateUser(ctx, postgres.UpdateUserParams{ID: u.ID, Status: &disabled}); err != nil {
				t.Errorf("disable user: %v", err)
			}
		}()
		wg.Wait()

		// create either succeeded (then the session must be revoked by the
		// disable) or was refused with ErrUserInactive — never any other error
		if createErr != nil && !errors.Is(createErr, postgres.ErrUserInactive) {
			t.Fatalf("iteration %d: unexpected create error: %v", i, createErr)
		}
		assertNoActiveSession(t, u.ID)
	}
}

func assertNoActiveSession(t *testing.T, userID pgtype.UUID) {
	t.Helper()
	sessions, err := sharedStore.ListSessionsForUser(context.Background(), userID)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("a non-active user must have no live session, found %d", len(sessions))
	}
}

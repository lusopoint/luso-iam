package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/store/postgres"
)

// newWebAuthnMethod stores a credential for a fresh user with the given
// counter; the credential blob is irrelevant to the counter column
func newWebAuthnMethod(t *testing.T, counter int64) pgtype.UUID {
	t.Helper()
	m, err := sharedStore.CreateWebAuthnMethod(context.Background(), postgres.CreateWebAuthnMethodParams{
		UserID:     newUser(t).ID,
		Credential: []byte(`{}`),
		Counter:    counter,
	})
	if err != nil {
		t.Fatalf("create webauthn method: %v", err)
	}
	return m.ID
}

func storedCounter(t *testing.T, id pgtype.UUID) int64 {
	t.Helper()
	m, err := sharedStore.GetMFAMethod(context.Background(), id)
	if err != nil {
		t.Fatalf("reload method: %v", err)
	}
	return m.Counter
}

// AdvanceWebAuthnCounter only writes a counter that moves forward, so the
// comparison can't be raced; counterless authenticators (0/0) still pass
func TestAdvanceWebAuthnCounter(t *testing.T) {
	ctx := context.Background()

	t.Run("advances and rejects stale counters", func(t *testing.T) {
		id := newWebAuthnMethod(t, 3)
		steps := []struct {
			counter int64
			stale   bool
			want    int64
		}{
			{5, false, 5},
			{4, true, 5}, // lower: rolled back
			{5, true, 5}, // equal: replayed
			{0, true, 5}, // a counting key can't fall back to 0
			{6, false, 6},
		}
		for _, st := range steps {
			err := sharedStore.AdvanceWebAuthnCounter(ctx, id, st.counter)
			if st.stale != errors.Is(err, postgres.ErrWebAuthnCounterStale) || (!st.stale && err != nil) {
				t.Fatalf("advance to %d: error = %v, want stale = %v", st.counter, err, st.stale)
			}
			if got := storedCounter(t, id); got != st.want {
				t.Fatalf("after advance to %d: stored = %d, want %d", st.counter, got, st.want)
			}
		}
	})

	t.Run("counterless authenticator stays accepted", func(t *testing.T) {
		id := newWebAuthnMethod(t, 0)
		for i := range 2 {
			if err := sharedStore.AdvanceWebAuthnCounter(ctx, id, 0); err != nil {
				t.Fatalf("sign-in %d with counter 0: %v", i+1, err)
			}
		}
		m, err := sharedStore.GetMFAMethod(ctx, id)
		if err != nil {
			t.Fatalf("reload method: %v", err)
		}
		if m.Counter != 0 || m.LastUsedAt == nil {
			t.Fatalf("counter = %d, last_used_at = %v; want 0 and set", m.Counter, m.LastUsedAt)
		}
	})

	t.Run("removed credential", func(t *testing.T) {
		id := newWebAuthnMethod(t, 0)
		if err := sharedStore.DeleteMFAMethod(ctx, id); err != nil {
			t.Fatalf("delete method: %v", err)
		}
		if err := sharedStore.AdvanceWebAuthnCounter(ctx, id, 1); !errors.Is(err, postgres.ErrWebAuthnCounterStale) {
			t.Fatalf("error = %v, want ErrWebAuthnCounterStale", err)
		}
	})
}

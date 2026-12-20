package postgrestest

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestNew_MigratesAndConnects is a smoke test for the helper itself: the
// database is created/reused, migrations apply cleanly, and the pool can
// query.
func TestNew_MigratesAndConnects(t *testing.T) {
	store := New(t, "iam_test_postgrestest_selftest")

	var one int
	if err := store.Pool().QueryRow(context.Background(), "SELECT 1").Scan(&one); err != nil {
		t.Fatalf("query after migrate: %v", err)
	}
	if one != 1 {
		t.Fatalf("got %d, want 1", one)
	}
}

// Only an unreachable server may make DB-backed tests skip. A malformed
// TEST_DATABASE_URL or a server that refuses the credentials must fail the
// run, or CI could report green without running the integration tests.
func TestStart_ClassifiesConnectErrors(t *testing.T) {
	ctx := context.Background()
	real := baseDSN()

	t.Run("unreachable server skips", func(t *testing.T) {
		t.Setenv("TEST_DATABASE_URL", "postgres://iam:iam@127.0.0.1:1?sslmode=disable&connect_timeout=2")
		if _, _, err := Start(ctx, "iam_test_postgrestest_classify"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v, want ErrUnavailable", err)
		}
	})

	t.Run("malformed url fails", func(t *testing.T) {
		t.Setenv("TEST_DATABASE_URL", "postgres://iam:iam@127.0.0.1:1?sslmode=disable&statement_cache_capacity=invalid")
		_, _, err := Start(ctx, "iam_test_postgrestest_classify")
		if err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v, want a setup failure that is not ErrUnavailable", err)
		}
	})

	t.Run("wrong password fails", func(t *testing.T) {
		// needs the real server to refuse the login
		conn, err := pgx.Connect(ctx, real)
		if err != nil {
			t.Skipf("postgres not reachable: %v", err)
		}
		_ = conn.Close(ctx)

		u, err := url.Parse(real)
		if err != nil {
			t.Fatalf("parse base url: %v", err)
		}
		// a password= query parameter would override the user-info one
		u.User = url.UserPassword(u.User.Username(), "definitely-not-the-password")
		q := u.Query()
		q.Del("password")
		u.RawQuery = q.Encode()
		t.Setenv("TEST_DATABASE_URL", u.String())
		_, _, err = Start(ctx, "iam_test_postgrestest_classify")
		if err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v, want a setup failure that is not ErrUnavailable", err)
		}
	})
}

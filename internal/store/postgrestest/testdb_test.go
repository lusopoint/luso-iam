package postgrestest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

	t.Run("missing unix socket skips", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no Unix-socket Postgres on Windows")
		}
		// a short directory under /tmp, not t.TempDir(): macOS caps socket
		// paths at 104 bytes and its $TMPDIR is long, so the dial would fail
		// with EINVAL before it could report the missing socket (ENOENT)
		sockDir, err := os.MkdirTemp("/tmp", "pgsock")
		if err != nil {
			t.Fatalf("mkdir socket dir: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		t.Setenv("TEST_DATABASE_URL", "postgres://iam:iam@localhost?host="+url.QueryEscape(sockDir+"/no-server")+"&sslmode=disable&connect_timeout=2")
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
		if conn, err := pgx.Connect(ctx, u.String()); err == nil {
			_ = conn.Close(ctx)
			t.Skip("this server ignores passwords (trust auth), nothing to refuse")
		}
		t.Setenv("TEST_DATABASE_URL", u.String())
		_, _, err = Start(ctx, "iam_test_postgrestest_classify")
		if err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v, want a setup failure that is not ErrUnavailable", err)
		}
	})

	t.Run("tls refused fails", func(t *testing.T) {
		// needs a reachable server without TLS, like the dev container
		conn, err := pgx.Connect(ctx, real)
		if err != nil {
			t.Skipf("postgres not reachable: %v", err)
		}
		_ = conn.Close(ctx)
		u, err := url.Parse(real)
		if err != nil {
			t.Fatalf("parse base url: %v", err)
		}
		q := u.Query()
		q.Set("sslmode", "require")
		u.RawQuery = q.Encode()
		if conn, err := pgx.Connect(ctx, u.String()); err == nil {
			_ = conn.Close(ctx)
			t.Skip("this server accepts TLS, nothing to refuse")
		}
		t.Setenv("TEST_DATABASE_URL", u.String())
		_, _, err = Start(ctx, "iam_test_postgrestest_classify")
		if err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("error = %v, want a setup failure that is not ErrUnavailable", err)
		}
	})
}

// serverUnavailable only lets a missing server skip the suite; every other
// connect failure is a configuration problem. DB-free, so it always runs.
func TestServerUnavailable(t *testing.T) {
	dial := func(errno syscall.Errno) error {
		return fmt.Errorf("dial error: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errno})
	}
	socketAbsent := fmt.Errorf("dial error: %w", &net.OpError{Op: "dial", Net: "unix", Err: syscall.ENOENT})
	tlsRefused := errors.New("tls error: server refused TLS connection")
	multiHost := func(attempts ...error) error {
		return fmt.Errorf("failed to connect: %w", errors.Join(attempts...))
	}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"connection refused", dial(syscall.ECONNREFUSED), true},
		{"host unreachable", dial(syscall.EHOSTUNREACH), true},
		{"network unreachable", dial(syscall.ENETUNREACH), true},
		{"reset while starting", dial(syscall.ECONNRESET), true},
		{"closed before answering", fmt.Errorf("receive message: %w", io.ErrUnexpectedEOF), true},
		{"timed out", fmt.Errorf("dial error: timeout: %w", context.DeadlineExceeded), true},
		{"server starting up", &pgconn.PgError{Code: "57P03"}, true},
		{"unix socket absent", fmt.Errorf("dial error: %w", &net.OpError{Op: "dial", Net: "unix", Err: syscall.ENOENT}), true},
		{"other missing file", fmt.Errorf("tls config: %w", &fs.PathError{Op: "open", Path: "/certs/ca.pem", Err: syscall.ENOENT}), false},
		{"tcp dial with enoent", fmt.Errorf("dial error: %w", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENOENT}), false},
		// a multi-host URL: pgx joins one failure per host under one error
		{"two hosts: refused, then socket absent", multiHost(dial(syscall.ECONNREFUSED), socketAbsent), true},
		{"two hosts: socket absent, then refused", multiHost(socketAbsent, dial(syscall.ECONNREFUSED)), true},
		{"two hosts: tls refused, then socket absent", multiHost(tlsRefused, socketAbsent), false},
		{"two hosts: socket absent, then tls refused", multiHost(socketAbsent, tlsRefused), false},
		{"wrong password", &pgconn.PgError{Code: "28P01"}, false},
		{"no pg_hba entry", &pgconn.PgError{Code: "28000"}, false},
		{"tls refused", errors.New("tls error: server refused TLS connection"), false},
		{"host does not resolve", fmt.Errorf("hostname resolving error: %w", &net.DNSError{Err: "no such host", IsNotFound: true}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := serverUnavailable(tc.err); got != tc.want {
				t.Fatalf("serverUnavailable(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

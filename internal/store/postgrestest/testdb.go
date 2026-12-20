package postgrestest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/lusopoint/lusoiam/internal/store/postgres"
)

// defaultBase matches deployments/docker-compose.dev.yml exactly, so
// `make compose-dev-up` is all a developer needs before running these
// tests locally. Override the server/credentials with TEST_DATABASE_URL
// (any database name in it is ignored see dsnForDB).
const defaultBase = "postgres://iam:iam@localhost:5432?sslmode=disable"

// ErrUnavailable means no Postgres server could be reached at all. It is the
// only Start error that tests may legitimately skip on: it's the "developer
// hasn't run `make compose-dev-up`" case. Every other Start failure (a failed
// migration or reset against a server that IS reachable) is a real problem
// and must fail the run, so CI can't go green without running the suite.
var ErrUnavailable = errors.New("postgrestest: no reachable postgres server")

func baseDSN() string {
	if v := os.Getenv("TEST_DATABASE_URL"); v != "" {
		return v
	}
	return defaultBase
}

// dsnForDB returns base with its database path replaced by dbName.
func dsnForDB(base, dbName string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse %q: %w", base, err)
	}
	u.Path = "/" + dbName
	return u.String(), nil
}

// Start ensures database dbName exists on the configured Postgres server
// (creating it against the "postgres" maintenance database if needed),
// applies every migration, wipes any data left over from a previous test
// run, and returns a connected *postgres.Store plus a cleanup func that
// closes the pool.
//
// dbName should be specific to the calling package (e.g. "iam_test_oidc")
// so concurrently-running packages don't truncate each other's data.
//
// Requires a reachable Postgres server run `make compose-dev-up`
// locally; CI starts one as a service container.
func Start(ctx context.Context, dbName string) (*postgres.Store, func(), error) {
	base := baseDSN()

	if err := ensureDatabaseExists(ctx, base, dbName); err != nil {
		return nil, nil, err
	}

	target, err := dsnForDB(base, dbName)
	if err != nil {
		return nil, nil, err
	}
	if err := postgres.Migrate(target); err != nil {
		return nil, nil, fmt.Errorf("apply migrations to %q: %w", dbName, err)
	}

	pool, err := pgxpool.New(ctx, target)
	if err != nil {
		return nil, nil, fmt.Errorf("connect pool to %q: %w", dbName, err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("ping %q: %w", dbName, err)
	}
	if err := truncateAll(ctx, pool); err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("reset %q: %w", dbName, err)
	}

	return postgres.NewStore(pool), pool.Close, nil
}

// Main is the TestMain body for an integration-test package. It provisions
// dbName once, hands the store to set (typically to assign a package-level
// sharedStore), runs the suite, and cleans up:
//
//	func TestMain(m *testing.M) {
//		postgrestest.Main(m, "iam_test_foo", func(s *postgres.Store) { sharedStore = s })
//	}
//
// If no server is reachable (ErrUnavailable) it runs the suite with no store
// set, so a developer without `make compose-dev-up` still runs the package's
// non-DB unit tests while the DB-backed ones skip themselves. If a server is
// reachable but setup fails (a failed migration or reset) it exits non-zero
// rather than skipping, so CI cannot report the package green without having
// actually run the suite.
func Main(m *testing.M, dbName string, set func(*postgres.Store)) {
	store, cleanup, err := Start(context.Background(), dbName)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			fmt.Fprintf(os.Stderr, "%v; DB-backed tests will skip\n", err)
			os.Exit(m.Run())
		}
		fmt.Fprintf(os.Stderr, "postgrestest: postgres is reachable but test setup failed: %v\n", err)
		os.Exit(1)
	}
	set(store)
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// Require skips t when the package's TestMain found no reachable server and
// so left its store nil. Call it before anything touches the store: at the
// top of each fixture helper, and at the top of a test that reaches the
// store (directly or through a service) before calling one.
func Require(t testing.TB, store *postgres.Store) {
	t.Helper()
	if store == nil {
		t.Skip("postgrestest: postgres not reachable, run `make compose-dev-up` first")
	}
}

// New starts (or reuses) the integration test database dbName for a
// single test, closing its pool automatically via t.Cleanup. See Start
// for the dbName convention and the required environment.
//
// If no Postgres server is reachable, the test is skipped rather than
// failed running `go test ./...` on a machine without
// `make compose-dev-up` running still passes, minus these tests. Any other
// setup failure (migration, reset) fails the test: the server is up, so a
// broken fixture is a real error, not an excuse to skip.
func New(t *testing.T, dbName string) *postgres.Store {
	t.Helper()

	store, cleanup, err := Start(context.Background(), dbName)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			t.Skipf("postgrestest: %v run `make compose-dev-up` first", err)
		}
		t.Fatalf("postgrestest: %v", err)
	}
	t.Cleanup(cleanup)
	return store
}

// ensureDatabaseExists connects to the "postgres" maintenance database on
// the same server as base and creates dbName if it doesn't already exist.
func ensureDatabaseExists(ctx context.Context, base, dbName string) error {
	adminDSN, err := dsnForDB(base, "postgres")
	if err != nil {
		return err
	}

	// a malformed TEST_DATABASE_URL is a setup error, never a reason to skip
	cfg, err := pgx.ParseConfig(adminDSN)
	if err != nil {
		return fmt.Errorf("parse test database url: %w", err)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		if !serverUnavailable(err) {
			// the server answered and refused (bad password, unknown role):
			// a real misconfiguration that must fail the run, not skip it
			return fmt.Errorf("connect to test postgres: %w", err)
		}
		// the server itself is unreachable: the one case tests may skip on
		return fmt.Errorf("%w (is postgres running? try `make compose-dev-up`): %w", ErrUnavailable, err)
	}
	defer conn.Close(ctx)

	_, err = conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize())
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P04" { // duplicate_database
			return nil
		}
		return fmt.Errorf("create database %q: %w", dbName, err)
	}
	return nil
}

// serverUnavailable reports whether a connect error means no server is there
// to talk to yet, the one case tests may skip on: connection refused or
// unreachable, timed out, the port open but closed before Postgres answered
// (a container still starting), a Unix socket whose file is absent (the
// server is stopped), or Postgres saying it is starting up (57P03).
// Anything else is a setup error that must fail the run, for example a
// refused login, TLS refused or rejected, or a host name that doesn't resolve.
// A multi-host URL (host=a,b) fails once per host: it counts as unavailable
// only when every attempt does, each judged on its own error.
func serverUnavailable(err error) bool {
	attempts := connectAttempts(err)
	for _, a := range attempts {
		if !attemptUnavailable(a) {
			return false
		}
	}
	return len(attempts) > 0
}

// connectAttempts splits a connect error into one error per attempted host:
// pgx joins the per-host failures (errors.Join) under its ConnectError
func connectAttempts(err error) []error {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if joined, ok := e.(interface{ Unwrap() []error }); ok {
			var out []error
			for _, c := range joined.Unwrap() {
				out = append(out, connectAttempts(c)...)
			}
			return out
		}
	}
	return []error{err}
}

// attemptUnavailable classifies the error of a single connection attempt
func attemptUnavailable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "57P03" // cannot_connect_now: starting up
	}
	if errors.Is(err, syscall.ENOENT) {
		// only a Unix-socket dial: a missing certificate or other file is a
		// configuration error, not a stopped server
		var op *net.OpError
		return errors.As(err, &op) && op.Op == "dial" && op.Net == "unix"
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) ||
		pgconn.Timeout(err)
}

// truncateAll wipes every application table so each test run starts from
// a clean slate without needing a throwaway database per run.
// schema_migrations (golang-migrate's bookkeeping table) is left alone.
func truncateAll(ctx context.Context, pool *pgxpool.Pool) error {
	rows, err := pool.Query(ctx, `
		SELECT tablename FROM pg_tables
		WHERE schemaname = 'public' AND tablename NOT IN ('schema_migrations')`)
	if err != nil {
		return fmt.Errorf("list tables: %w", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		tables = append(tables, pgx.Identifier{name}.Sanitize())
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(tables) == 0 {
		return nil
	}
	_, err = pool.Exec(ctx, "TRUNCATE TABLE "+strings.Join(tables, ", ")+" CASCADE")
	return err
}

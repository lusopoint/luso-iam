package postgrestest

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/store/postgres"
)

// FailUpdates makes every UPDATE of a row of table that belongs to userID
// fail until the test ends, so tests can check that a caller does not report
// success when that write fails
// table must have a user_id column, rows of other users are not affected
func FailUpdates(t testing.TB, store *postgres.Store, table string, userID pgtype.UUID) {
	t.Helper()
	ctx := context.Background()
	name := pgx.Identifier{fmt.Sprintf("fail_%s_%x", table, userID.Bytes)}.Sanitize()
	tbl := pgx.Identifier{table}.Sanitize()
	user := fmt.Sprintf("%x", userID.Bytes)

	stmts := []string{
		`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS
		 $$ BEGIN RAISE EXCEPTION 'postgrestest: injected update failure'; END $$`,
		`CREATE TRIGGER ` + name + ` BEFORE UPDATE ON ` + tbl + `
		 FOR EACH ROW WHEN (OLD.user_id = '` + user + `'::uuid) EXECUTE FUNCTION ` + name + `()`,
	}
	for _, q := range stmts {
		if _, err := store.Pool().Exec(ctx, q); err != nil {
			t.Fatalf("postgrestest: inject failure on %s: %v", table, err)
		}
	}
	t.Cleanup(func() {
		_, _ = store.Pool().Exec(ctx, `DROP TRIGGER IF EXISTS `+name+` ON `+tbl)
		_, _ = store.Pool().Exec(ctx, `DROP FUNCTION IF EXISTS `+name+`()`)
	})
}

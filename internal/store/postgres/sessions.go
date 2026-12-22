package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// host() gives the bare address, ip_address::text would add the mask ("/32")
const sessionColumns = `
	id, user_id, expires_at, last_seen_at,
	host(ip_address) AS ip_address, user_agent, created_at, revoked_at,
	acr, amr
`

// CreateSessionParams is the input to CreateSession
type CreateSessionParams struct {
	UserID    pgtype.UUID
	ExpiresAt time.Time
	IPAddress *string
	UserAgent *string
	// ACR / AMR carry the authentication context ACR="0" by default
	// the MFA service sets "1" once a second factor
	// succeeds, AMR may be empty, defaults to {} in the schema
	ACR string
	AMR []string
}

// CreateSession inserts a fresh session row and returns it. It performs no
// status check or user lock: sign-in paths must use CreateSessionForActiveUser
// so a session can't be minted for an account disabled during the race window.
// This lower-level insert is for tests and fixtures only.
func (s *Store) CreateSession(ctx context.Context, p CreateSessionParams) (*Session, error) {
	acr := p.ACR
	if acr == "" {
		acr = "0"
	}
	amr := p.AMR
	if amr == nil {
		amr = []string{}
	}
	q := `INSERT INTO sessions (user_id, expires_at, ip_address, user_agent, acr, amr)
	      VALUES ($1, $2, $3::inet, $4, $5, $6)
	      RETURNING ` + sessionColumns
	rows, err := s.pool.Query(ctx, q,
		p.UserID, p.ExpiresAt, p.IPAddress, p.UserAgent, acr, amr)
	if err != nil {
		return nil, fmt.Errorf("insert session: %w", err)
	}
	sess, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[Session])
	if err != nil {
		return nil, fmt.Errorf("scan session: %w", err)
	}
	return &sess, nil
}

// CreateSessionForActiveUser inserts a session only if the user is still
// active, serialized against the account-disable path to close a TOCTOU
// race. Sign-in reads the user's status well before the session is created;
// between the two an administrator may disable, lock or delete the account,
// whose revocation transaction only revokes the sessions that exist when it
// runs. Inserting with no further check would leave the fresh session live.
//
// This takes the same user-row lock (FOR UPDATE) the disable/lock/delete
// paths take via lockUserForRevocation, then rechecks status inside the same
// transaction before inserting. A concurrent disable therefore either runs
// first (the recheck sees a non-active user and no session is created) or
// waits on the lock until this insert commits (its revocation then sees the
// new session and revokes it). Either way no live session survives a disable.
func (s *Store) CreateSessionForActiveUser(ctx context.Context, p CreateSessionParams) (*Session, error) {
	acr := p.ACR
	if acr == "" {
		acr = "0"
	}
	amr := p.AMR
	if amr == nil {
		amr = []string{}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	if err := lockUserForRevocation(ctx, tx, p.UserID); err != nil {
		return nil, err
	}

	// recheck under the lock: a deleted user is gone, any non-active
	// status (disabled, locked) must not receive a session
	var status string
	var deletedAt *time.Time
	if err := tx.QueryRow(ctx,
		`SELECT status, deleted_at FROM users WHERE id = $1`, p.UserID,
	).Scan(&status, &deletedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("recheck user status: %w", err)
	}
	if deletedAt != nil || status != "active" {
		return nil, ErrUserInactive
	}

	q := `INSERT INTO sessions (user_id, expires_at, ip_address, user_agent, acr, amr)
	      VALUES ($1, $2, $3::inet, $4, $5, $6)
	      RETURNING ` + sessionColumns
	rows, err := tx.Query(ctx, q,
		p.UserID, p.ExpiresAt, p.IPAddress, p.UserAgent, acr, amr)
	if err != nil {
		return nil, fmt.Errorf("insert session: %w", err)
	}
	sess, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[Session])
	if err != nil {
		return nil, fmt.Errorf("scan session: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit tx: %w", err)
	}
	return &sess, nil
}

// GetActiveSession returns the session if it exists, is not revoked and has not expired
func (s *Store) GetActiveSession(ctx context.Context, id pgtype.UUID) (*Session, error) {
	q := `SELECT ` + sessionColumns + ` FROM sessions
	      WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()`
	rows, err := s.pool.Query(ctx, q, id)
	if err != nil {
		return nil, fmt.Errorf("query session: %w", err)
	}
	sess, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[Session])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan session: %w", err)
	}
	return &sess, nil
}

func (s *Store) TouchSession(ctx context.Context, id pgtype.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = now() WHERE id = $1`, id)
	return err
}

// lockUserForRevocation must be the first statement of every transaction
// that revokes a user's sessions and refresh tokens: it waits for token
// issuance in flight to commit, and holds new issuance until the revocation commits (see IssueOIDCTokens)
func lockUserForRevocation(ctx context.Context, tx pgx.Tx, userID pgtype.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		return fmt.Errorf("lock user: %w", err)
	}
	return nil
}

// RevokeSession marks a session as revoked
func (s *Store) RevokeSession(ctx context.Context, id pgtype.UUID) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`,
		id)
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// RevokeUserSession revokes one active session of userId, and the OIDC
// refresh tokens issued through it, so the apps signed in on that device lose access too
func (s *Store) RevokeUserSession(ctx context.Context, userID, sessionID pgtype.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	if err := lockUserForRevocation(ctx, tx, userID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx,
		`UPDATE sessions SET revoked_at = now()
		 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()`,
		sessionID, userID)
	if err != nil {
		return fmt.Errorf("revoke user session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at = now()
		 WHERE session_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
		sessionID, userID); err != nil {
		return fmt.Errorf("revoke session refresh tokens: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// RevokeOtherSessionsForUser signs userId out everywhere but keepId, it
// revokes their other sessions and every OIDC refresh token not issued
// through keepID, including tokens whose session was already cleaned up
func (s *Store) RevokeOtherSessionsForUser(ctx context.Context, userID, keepID pgtype.UUID) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	if err := lockUserForRevocation(ctx, tx, userID); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx,
		`UPDATE sessions SET revoked_at = now()
		 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`,
		userID, keepID)
	if err != nil {
		return 0, fmt.Errorf("revoke other sessions: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at = now()
		 WHERE user_id = $1 AND revoked_at IS NULL
		   AND (session_id IS NULL OR session_id <> $2)`,
		userID, keepID); err != nil {
		return 0, fmt.Errorf("revoke other refresh tokens: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("commit tx: %w", err)
	}
	return tag.RowsAffected(), nil
}

// DeleteExpiredSessions helper for the cleanup service
// it removes sessions whose absolute expiry passed more than an hour ago
// deletion is keyed on expires_at only, never on revoked_at
func (s *Store) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM sessions WHERE expires_at < now() - interval '1 hour'`)
	if err != nil {
		return 0, fmt.Errorf("delete expired sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}

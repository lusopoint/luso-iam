package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// execer is what the pool and a transaction have in common, so an insert can run on either
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

const oidcClientColumns = `
	id, secret_hash, name, redirect_uris,
	allowed_scopes, allowed_grant_types,
	is_public, require_pkce, require_consent,
	access_token_ttl, refresh_token_ttl, id_token_ttl,
	enabled, created_at, updated_at, deleted_at
`

// GetOIDCClient returns the active, enabled client with the given id
func (s *Store) GetOIDCClient(ctx context.Context, id string) (*OIDCClient, error) {
	q := `SELECT ` + oidcClientColumns + ` FROM oidc_clients
	      WHERE id = $1 AND deleted_at IS NULL AND enabled`
	rows, err := s.pool.Query(ctx, q, id)
	if err != nil {
		return nil, fmt.Errorf("query oidc_client: %w", err)
	}
	c, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[OIDCClient])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan oidc_client: %w", err)
	}
	return &c, nil
}

// ValidateRedirectURI returns nil if redirectURI is in the clients
// registered redirect_uris list (exact match, per OIDC spec)
func (s *Store) ValidateRedirectURI(ctx context.Context, clientID, redirectURI string) error {
	var ok bool
	err := s.pool.QueryRow(ctx,
		`SELECT $2 = ANY(redirect_uris)
		 FROM oidc_clients WHERE id = $1 AND deleted_at IS NULL`,
		clientID, redirectURI,
	).Scan(&ok)
	if err != nil {
		return fmt.Errorf("validate redirect_uri: %w", err)
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

const oidcAuthCodeColumns = `
	id, client_id, user_id, session_id,
	redirect_uri, scopes, nonce, pkce_challenge,
	acr, amr, auth_time,
	expires_at, consumed_at, created_at
`

// CreateOIDCAuthCodeParams carries all fields for a new auth code
type CreateOIDCAuthCodeParams struct {
	ID            string
	ClientID      string
	UserID        pgtype.UUID
	SessionID     pgtype.UUID
	RedirectURI   string
	Scopes        []string
	Nonce         *string
	PKCEChallenge *string
	ACR           string
	AMR           []string
	AuthTime      time.Time
	ExpiresAt     time.Time
}

// CreateOIDCAuthCode inserts a new authorization code
func (s *Store) CreateOIDCAuthCode(ctx context.Context, p CreateOIDCAuthCodeParams) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO oidc_auth_codes
		     (id, client_id, user_id, session_id,
		      redirect_uri, scopes, nonce, pkce_challenge,
		      acr, amr, auth_time, expires_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		p.ID, p.ClientID, p.UserID, p.SessionID,
		p.RedirectURI, p.Scopes, p.Nonce, p.PKCEChallenge,
		p.ACR, p.AMR, p.AuthTime, p.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert oidc_auth_code: %w", err)
	}
	return nil
}

// ConsumeOIDCAuthCode atomically marks the code as consumed and returns it
func (s *Store) ConsumeOIDCAuthCode(ctx context.Context, id string) (*OIDCAuthCode, error) {
	rows, err := s.pool.Query(ctx,
		`UPDATE oidc_auth_codes SET consumed_at = now()
		 WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()
		 RETURNING `+oidcAuthCodeColumns,
		id)
	if err != nil {
		return nil, fmt.Errorf("consume oidc_auth_code: %w", err)
	}
	code, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[OIDCAuthCode])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan oidc_auth_code: %w", err)
	}
	return &code, nil
}

// Access tokens
const oidcAccessTokenColumns = `
	id, client_id, user_id, session_id,
	scopes, expires_at, revoked_at, created_at
`

// CreateOIDCAccessTokenParams carries all fields for a new access token
type CreateOIDCAccessTokenParams struct {
	ID        string
	ClientID  string
	UserID    *pgtype.UUID
	SessionID *pgtype.UUID
	Scopes    []string
	ExpiresAt time.Time
}

// CreateOIDCAccessToken inserts a new opaque access token
// tokens issued for a user go through IssueOIDCTokens instead
func (s *Store) CreateOIDCAccessToken(ctx context.Context, p CreateOIDCAccessTokenParams) error {
	return insertOIDCAccessToken(ctx, s.pool, p)
}

func insertOIDCAccessToken(ctx context.Context, db execer, p CreateOIDCAccessTokenParams) error {
	_, err := db.Exec(ctx,
		`INSERT INTO oidc_access_tokens
		     (id, client_id, user_id, session_id, scopes, expires_at)
		 VALUES ($1,$2,$3,$4,$5,$6)`,
		p.ID, p.ClientID, p.UserID, p.SessionID, p.Scopes, p.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert oidc_access_token: %w", err)
	}
	return nil
}

// GetOIDCAccessToken returns the active (not revoked, not expired) access token, or ErrNotFound
func (s *Store) GetOIDCAccessToken(ctx context.Context, id string) (*OIDCAccessToken, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+oidcAccessTokenColumns+` FROM oidc_access_tokens
		 WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()`,
		id)
	if err != nil {
		return nil, fmt.Errorf("query oidc_access_token: %w", err)
	}
	t, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[OIDCAccessToken])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan oidc_access_token: %w", err)
	}
	return &t, nil
}

// GetOIDCAccessTokenAny returns the token regardless of expiry or revocation status
func (s *Store) GetOIDCAccessTokenAny(ctx context.Context, id string) (*OIDCAccessToken, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+oidcAccessTokenColumns+` FROM oidc_access_tokens WHERE id = $1`, id)
	if err != nil {
		return nil, fmt.Errorf("query oidc_access_token: %w", err)
	}
	t, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[OIDCAccessToken])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan oidc_access_token: %w", err)
	}
	return &t, nil
}

// RevokeOIDCAccessToken marks the access token as revoked
func (s *Store) RevokeOIDCAccessToken(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE oidc_access_tokens SET revoked_at = now()
		 WHERE id = $1 AND revoked_at IS NULL`,
		id)
	return err
}

// Refresh tokens
// a token issued before migration 0013 has no stored sign-in context and
// reads as the old values: acr 0, amr pwd, auth_time its own created_at
const oidcRefreshTokenColumns = `
	id, client_id, user_id, session_id,
	scopes, previous_id,
	COALESCE(acr, '0') AS acr, COALESCE(amr, '{pwd}') AS amr,
	COALESCE(auth_time, created_at) AS auth_time,
	expires_at, rotated_at, revoked_at, created_at
`

// CreateOIDCRefreshTokenParams carries all fields for a new refresh token
type CreateOIDCRefreshTokenParams struct {
	ID         string
	ClientID   string
	UserID     pgtype.UUID
	SessionID  *pgtype.UUID
	Scopes     []string
	PreviousID *string // chain link for refresh token rotation
	// how the user signed in for this grant, copied from the authorization
	// code and carried forward unchanged on every rotation
	ACR       string
	AMR       []string
	AuthTime  time.Time
	ExpiresAt time.Time
}

func insertOIDCRefreshToken(ctx context.Context, db execer, p CreateOIDCRefreshTokenParams) error {
	_, err := db.Exec(ctx,
		`INSERT INTO oidc_refresh_tokens
		     (id, client_id, user_id, session_id, scopes, previous_id, acr, amr, auth_time, expires_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		p.ID, p.ClientID, p.UserID, p.SessionID,
		p.Scopes, p.PreviousID, p.ACR, p.AMR, p.AuthTime, p.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("insert oidc_refresh_token: %w", err)
	}
	return nil
}

// GetOIDCRefreshToken returns an active (not rotated, not revoked, not expired) refresh token, or ErrNotFound
func (s *Store) GetOIDCRefreshToken(ctx context.Context, id string) (*OIDCRefreshToken, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+oidcRefreshTokenColumns+` FROM oidc_refresh_tokens
		 WHERE id = $1
		   AND revoked_at IS NULL AND rotated_at IS NULL
		   AND expires_at > now()`,
		id)
	if err != nil {
		return nil, fmt.Errorf("query oidc_refresh_token: %w", err)
	}
	t, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[OIDCRefreshToken])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan oidc_refresh_token: %w", err)
	}
	return &t, nil
}

// IssueOIDCTokensParams is the token set of one token response
type IssueOIDCTokensParams struct {
	UserID pgtype.UUID
	// ActiveSessionID, when set, must name a session that is neither revoked
	// nor expired: an authorization code is only redeemed while its session
	// is signed in
	ActiveSessionID *pgtype.UUID
	// RotateRefreshTokenID, when set, is the refresh token being exchanged:
	// it must still be active, and it is marked rotated in the same transaction
	RotateRefreshTokenID *string
	AccessToken          CreateOIDCAccessTokenParams
	// RefreshToken is nil when the response carries no refresh token
	RefreshToken *CreateOIDCRefreshTokenParams
}

// IssueOIDCTokens checks and stores one token response in a single transaction
//
// it holds a key-share lock on the user row while it checks and writes, and
// every session revocation locks that row FOR UPDATE first (see
// lockUserForRevocation): a revocation either commits before the checks here
// run, so they see it, or waits until these tokens are committed and then
// revokes them too, a signed-out device never keeps a token minted around
// the time it was signed out
//
// returns ErrNotFound when the session is revoked or expired, or the refresh
// token is no longer active (rotated, revoked or expired)
func (s *Store) IssueOIDCTokens(ctx context.Context, p IssueOIDCTokensParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR KEY SHARE`, p.UserID); err != nil {
		return fmt.Errorf("lock user: %w", err)
	}

	if p.ActiveSessionID != nil {
		var revoked bool
		// check with statement_timestamp and not now
		// because now is when the transaction began, before the wait for the user lock
		// and a session or token that expired during that wait must not pass
		err := tx.QueryRow(ctx,
			`SELECT revoked_at IS NOT NULL OR expires_at <= statement_timestamp() FROM sessions WHERE id = $1`,
			*p.ActiveSessionID).Scan(&revoked)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && revoked) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("check session: %w", err)
		}
	}

	if p.RotateRefreshTokenID != nil {
		tag, err := tx.Exec(ctx,
			`UPDATE oidc_refresh_tokens SET rotated_at = now()
			 WHERE id = $1 AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp()`,
			*p.RotateRefreshTokenID)
		if err != nil {
			return fmt.Errorf("rotate oidc_refresh_token: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
	}

	if err := insertOIDCAccessToken(ctx, tx, p.AccessToken); err != nil {
		return err
	}
	if p.RefreshToken != nil {
		if err := insertOIDCRefreshToken(ctx, tx, *p.RefreshToken); err != nil {
			return err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// RevokeOIDCRefreshToken marks the token (and its descendants via previous_id chain) as revoked
func (s *Store) RevokeOIDCRefreshToken(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at = now()
		 WHERE id = $1 AND revoked_at IS NULL`,
		id)
	return err
}

// RevokeAllRefreshTokensForSession revokes all non expired refresh tokens tied to a session
func (s *Store) RevokeAllRefreshTokensForSession(ctx context.Context, sessionID pgtype.UUID) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE oidc_refresh_tokens SET revoked_at = now()
		 WHERE session_id = $1 AND revoked_at IS NULL`,
		sessionID)
	return err
}

// DeleteExpiredOIDCTokens helper for the cleanup service it removes auth codes
// access tokens, and refresh tokens that expired more than an hour ago
func (s *Store) DeleteExpiredOIDCTokens(ctx context.Context) (int64, error) {
	// keep 1h post-expiry for audit
	cutoff := time.Now().Add(-time.Hour)
	var total int64
	for _, q := range []string{
		`DELETE FROM oidc_auth_codes WHERE expires_at < $1`,
		`DELETE FROM oidc_access_tokens WHERE expires_at < $1`,
		`DELETE FROM oidc_refresh_tokens WHERE expires_at < $1`,
	} {
		tag, err := s.pool.Exec(ctx, q, cutoff)
		if err != nil {
			return total, err
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

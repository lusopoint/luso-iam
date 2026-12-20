package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const mfaMethodColumns = `
	id, user_id, method, name,
	secret, credential, counter, discoverable,
	confirmed_at, last_used_at,
	created_at, updated_at
`

// ListConfirmedMFAMethods returns all confirmed MFA methods for a user
func (s *Store) ListConfirmedMFAMethods(ctx context.Context, userID pgtype.UUID) ([]UserMFAMethod, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+mfaMethodColumns+` FROM user_mfa_methods
		 WHERE user_id = $1 AND confirmed_at IS NOT NULL
		 ORDER BY created_at`,
		userID)
	if err != nil {
		return nil, fmt.Errorf("list mfa methods: %w", err)
	}
	methods, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[UserMFAMethod])
	if err != nil {
		return nil, fmt.Errorf("scan mfa methods: %w", err)
	}
	return methods, nil
}

// ListAllMFAMethods returns every MFA row for a user, including unconfirmed ones
func (s *Store) ListAllMFAMethods(ctx context.Context, userID pgtype.UUID) ([]UserMFAMethod, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+mfaMethodColumns+` FROM user_mfa_methods
		 WHERE user_id = $1 ORDER BY created_at`,
		userID)
	if err != nil {
		return nil, fmt.Errorf("list mfa methods: %w", err)
	}
	methods, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[UserMFAMethod])
	if err != nil {
		return nil, fmt.Errorf("scan mfa methods: %w", err)
	}
	return methods, nil
}

// GetMFAMethod returns one method by id, or ErrNotFound
func (s *Store) GetMFAMethod(ctx context.Context, id pgtype.UUID) (*UserMFAMethod, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+mfaMethodColumns+` FROM user_mfa_methods WHERE id = $1`, id)
	if err != nil {
		return nil, fmt.Errorf("query mfa method: %w", err)
	}
	m, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[UserMFAMethod])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan mfa method: %w", err)
	}
	return &m, nil
}

// TOTP

// CreateTOTPMethodParams is the input for enrolling a TOTP method
type CreateTOTPMethodParams struct {
	UserID pgtype.UUID
	Name   *string
	Secret string // base32 shared secret
}

// CreateTOTPMethod inserts an unconfirmed TOTP method
func (s *Store) CreateTOTPMethod(ctx context.Context, p CreateTOTPMethodParams) (*UserMFAMethod, error) {
	rows, err := s.pool.Query(ctx,
		`INSERT INTO user_mfa_methods (user_id, method, name, secret)
		 VALUES ($1, 'totp', $2, $3)
		 RETURNING `+mfaMethodColumns,
		p.UserID, p.Name, p.Secret)
	if err != nil {
		return nil, fmt.Errorf("insert totp method: %w", err)
	}
	m, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[UserMFAMethod])
	if err != nil {
		return nil, fmt.Errorf("scan inserted method: %w", err)
	}
	return &m, nil
}

// WebAuthn

// CreateWebAuthnMethodParams is the input for storing a WebAuthn credential
// unlike TOTP, WebAuthn methods are confirmed immediately on creation
type CreateWebAuthnMethodParams struct {
	UserID     pgtype.UUID
	Name       *string
	Credential []byte
	Counter    int64
	// Discoverable reports whether the key can sign in without a password,
	// nil when the browser did not say
	Discoverable *bool
}

// CreateWebAuthnMethod inserts a WebAuthn credential as a confirmed method
func (s *Store) CreateWebAuthnMethod(ctx context.Context, p CreateWebAuthnMethodParams) (*UserMFAMethod, error) {
	rows, err := s.pool.Query(ctx,
		`INSERT INTO user_mfa_methods
		     (user_id, method, name, credential, counter, discoverable, confirmed_at)
		 VALUES ($1, 'webauthn', $2, $3, $4, $5, now())
		 RETURNING `+mfaMethodColumns,
		p.UserID, p.Name, p.Credential, p.Counter, p.Discoverable)
	if err != nil {
		return nil, fmt.Errorf("insert webauthn method: %w", err)
	}
	m, err := pgx.CollectOneRow(rows, pgx.RowToStructByNameLax[UserMFAMethod])
	if err != nil {
		return nil, fmt.Errorf("scan inserted method: %w", err)
	}
	return &m, nil
}

// UpdateWebAuthnCounter advances the signature counter for a credential and
// records the use. The counter only ever moves forward (GREATEST), so a
// concurrent or out-of-order request can never lower an advance made by
// another, which is what makes clone detection meaningful; last_used_at is
// always refreshed, including for authenticators that always report zero
func (s *Store) UpdateWebAuthnCounter(ctx context.Context, id pgtype.UUID, counter int64) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE user_mfa_methods SET counter = GREATEST(counter, $2), last_used_at = now()
		 WHERE id = $1`, id, counter)
	if err != nil {
		return fmt.Errorf("update webauthn counter: %w", err)
	}
	return nil
}

// ErrWebAuthnCounterStale means AdvanceWebAuthnCounter changed nothing: the
// stored counter is already at or past the asserted one (a rolled-back or
// replayed counter, possibly from a concurrent sign-in that wrote first), or
// the credential was removed meanwhile. Either way the sign-in must fail.
var ErrWebAuthnCounterStale = errors.New("store: webauthn counter did not advance")

// AdvanceWebAuthnCounter stores counter and records the use only if it moves
// the stored counter forward, comparing and writing in one statement, so two
// concurrent sign-ins can't both pass against the same earlier value. An
// authenticator that never counts (0 stored, 0 asserted) is always accepted.
// Returns ErrWebAuthnCounterStale when the row was not updated.
func (s *Store) AdvanceWebAuthnCounter(ctx context.Context, id pgtype.UUID, counter int64) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE user_mfa_methods SET counter = $2, last_used_at = now()
		 WHERE id = $1 AND (counter < $2 OR (counter = 0 AND $2 = 0))`, id, counter)
	if err != nil {
		return fmt.Errorf("advance webauthn counter: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrWebAuthnCounterStale
	}
	return nil
}

// ConsumeWebAuthnChallenge records a passkey sign-in challenge as used and
// reports whether this call was the first to use it, so each challenge
// signs in at most once even when the same response is sent twice at once
func (s *Store) ConsumeWebAuthnChallenge(ctx context.Context, challengeHash []byte, expiresAt time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO webauthn_used_challenges (challenge_hash, expires_at)
		 VALUES ($1, $2) ON CONFLICT (challenge_hash) DO NOTHING`,
		challengeHash, expiresAt)
	if err != nil {
		return false, fmt.Errorf("consume webauthn challenge: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// DeleteExpiredWebAuthnChallenges helper for the cleanup service, an expired
// challenge is refused anyway, so its row is no longer needed
func (s *Store) DeleteExpiredWebAuthnChallenges(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM webauthn_used_challenges WHERE expires_at < now() - interval '1 hour'`)
	if err != nil {
		return 0, fmt.Errorf("delete expired webauthn_used_challenges: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ConfirmMFAMethod marks an unconfirmed method as confirmed
func (s *Store) ConfirmMFAMethod(ctx context.Context, id pgtype.UUID) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE user_mfa_methods SET confirmed_at = now()
		 WHERE id = $1 AND confirmed_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("confirm mfa method: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchMFAMethodUsage updates last_used_at, call after every successful
// challenge so admins can see stale credentials
func (s *Store) TouchMFAMethodUsage(ctx context.Context, id pgtype.UUID) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE user_mfa_methods SET last_used_at = now() WHERE id = $1`, id)
	return err
}

// DeleteMFAMethod removes a method by id
func (s *Store) DeleteMFAMethod(ctx context.Context, id pgtype.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM user_mfa_methods WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete mfa method: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ReplaceBackupCodes atomically replaces all backup codes for a user
// use case: when a user requests a new set, the old ones must be revoked
// in the same transaction to prevent a race where both sets are valid
func (s *Store) ReplaceBackupCodes(ctx context.Context, userID pgtype.UUID, hashes []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		`DELETE FROM user_backup_codes WHERE user_id = $1`, userID); err != nil {
		return fmt.Errorf("delete old codes: %w", err)
	}

	for _, h := range hashes {
		if _, err := tx.Exec(ctx,
			`INSERT INTO user_backup_codes (user_id, code_hash) VALUES ($1, $2)`,
			userID, h); err != nil {
			return fmt.Errorf("insert backup code: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}

// ListUnusedBackupCodes returns the hashes of all unused codes for a user
// we have to load all of them because we can't query by hash — argon2id
// salts make each hash unique, so verification iterates
func (s *Store) ListUnusedBackupCodes(ctx context.Context, userID pgtype.UUID) ([]UserBackupCode, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, user_id, code_hash, used_at, created_at
		 FROM user_backup_codes
		 WHERE user_id = $1 AND used_at IS NULL`,
		userID)
	if err != nil {
		return nil, fmt.Errorf("list backup codes: %w", err)
	}
	codes, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[UserBackupCode])
	if err != nil {
		return nil, fmt.Errorf("scan backup codes: %w", err)
	}
	return codes, nil
}

// MarkBackupCodeUsed atomically marks a code as consumed returns ErrNotFound
func (s *Store) MarkBackupCodeUsed(ctx context.Context, id pgtype.UUID) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE user_backup_codes SET used_at = now()
		 WHERE id = $1 AND used_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("mark backup code used: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CountUnusedBackupCodes returns how many codes a user has left
func (s *Store) CountUnusedBackupCodes(ctx context.Context, userID pgtype.UUID) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM user_backup_codes
		 WHERE user_id = $1 AND used_at IS NULL`,
		userID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count backup codes: %w", err)
	}
	return n, nil
}

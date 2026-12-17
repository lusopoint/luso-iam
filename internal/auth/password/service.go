package password

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
)

// generic "login failed" message on the login page
var (
	ErrInvalidCredentials = errors.New("password: invalid credentials")
	ErrUserDisabled       = errors.New("password: user disabled")
	ErrAccountLocked      = errors.New("password: account temporarily locked")
	// ErrNoPassword means the account has no local password (for example a
	// user that only signs in through an upstream provider)
	ErrNoPassword = errors.New("password: account has no password")
	// ErrPasswordTooShort means the new password is below the minimum length
	ErrPasswordTooShort = errors.New("password: new password too short")
	// ErrPasswordChanged means another request changed the password between
	// verifying the current one and writing the new one
	ErrPasswordChanged = errors.New("password: password changed by another request")
)

// TODO: maybe we could make this a configuration?
const (
	maxFailedAttempts = 5
	lockoutDuration   = 15 * time.Minute
)

// Service authenticates email + password combinations
type Service struct {
	store *postgres.Store
}

func New(store *postgres.Store) *Service {
	return &Service{store: store}
}

// Authenticate returns the user iff email + password match a valid credential
// the exact error returned indicates the failure mode but
// callers should usually not show the distinction to end users
//
// on success: failure counter is reset and last_login_at is touched
// on failure: failure counter is incremented; account may be locked
func (s *Service) Authenticate(ctx context.Context, email, password string) (*postgres.User, error) {
	user, err := s.store.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, postgres.ErrNotFound) {
			_, _ = crypto.VerifyPassword(password, dummyHash)
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	if user.Status != "active" {
		return nil, ErrUserDisabled
	}

	cred, err := s.store.GetCredential(ctx, user.ID)
	if err != nil {
		if errors.Is(err, postgres.ErrNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	if cred.LockedUntil != nil && cred.LockedUntil.After(time.Now()) {
		return nil, ErrAccountLocked
	}

	ok, err := crypto.VerifyPassword(password, cred.PasswordHash)
	if err != nil {
		return nil, err
	}
	if !ok {
		s.recordFailure(ctx, user.ID)
		return nil, ErrInvalidCredentials
	}

	// Successful login failures here are logged but don't fail the login
	if err := s.store.ResetFailedAttempts(ctx, user.ID); err != nil {
		slog.Warn("password: reset failed_attempts", "err", err)
	}
	if err := s.store.TouchUserLastLogin(ctx, user.ID); err != nil {
		slog.Warn("password: touch last_login_at", "err", err)
	}
	return user, nil
}

// ChangePassword replaces the password of a signed in user after checking the current one
// a wrong current password counts toward the lockout exactly like a failed login
// so a stolen session ca not be used to brute force the password
// the length check runs first so a too short new password never counts as a failure
// on success the failure counter and any lockout are cleared
func (s *Service) ChangePassword(ctx context.Context, userID pgtype.UUID, current, next string, minLength int) error {
	if len(next) < minLength {
		return ErrPasswordTooShort
	}

	cred, err := s.store.GetCredential(ctx, userID)
	if err != nil {
		if errors.Is(err, postgres.ErrNotFound) {
			return ErrNoPassword
		}
		return fmt.Errorf("changePassword: %w", err)
	}

	if cred.LockedUntil != nil && cred.LockedUntil.After(time.Now()) {
		return ErrAccountLocked
	}

	ok, err := crypto.VerifyPassword(current, cred.PasswordHash)
	if err != nil {
		return fmt.Errorf("changePassword: %w", err)
	}
	if !ok {
		s.recordFailure(ctx, userID)
		return ErrInvalidCredentials
	}

	hash, err := crypto.HashPassword(next)
	if err != nil {
		return fmt.Errorf("changePassword: %w", err)
	}
	// write only over the hash that was just verified, so of two concurrent
	// changes with the same current password exactly one wins
	if err := s.store.ReplacePasswordHash(ctx, userID, cred.PasswordHash, hash); err != nil {
		if errors.Is(err, postgres.ErrNotFound) {
			return ErrPasswordChanged
		}
		return fmt.Errorf("changePassword: %w", err)
	}
	return nil
}

// recordFailure bumps the failure counter and, on threshold, sets a lockout window
// errors are logged but not returned failure to record should not affect the user-visible login outcome
func (s *Service) recordFailure(ctx context.Context, userID pgtype.UUID) {
	n, err := s.store.IncrementFailedAttempts(ctx, userID)
	if err != nil {
		slog.Warn("password: increment failed_attempts", "err", err)
		return
	}
	if n >= maxFailedAttempts {
		until := time.Now().Add(lockoutDuration)
		if err := s.store.SetLockout(ctx, userID, until); err != nil {
			slog.Warn("password: set lockout", "err", err)
		}
	}
}

// dummyHash equalizes timing between the not-found and wrong-password
// paths so an attacker can't distinguish registered emails by request timing
var dummyHash string

func init() {
	h, err := crypto.HashPassword("\x00not-a-real-password\x00")
	if err != nil {
		panic(err)
	}
	dummyHash = h
}

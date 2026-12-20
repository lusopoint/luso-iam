package mfa

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/store/postgres"
)

// Passkey sign-in: the user signs in with a passkey alone, no password and no second step
// the passkey must verify the user (fingerprint, face or PIN)
// so it counts as two factors: the device and the user's verification
// the ceremony is usernameless, the browser picks the passkey and returns the
// user handle (the user's UUID) that was stored with it at registration

var (
	// ErrPasskeyChallenge means the sign-in challenge cookie is missing,
	// tampered with or expired, the page must start a new ceremony
	ErrPasskeyChallenge = errors.New("mfa: passkey challenge missing or expired")

	// ErrPasskeyUnknown means no account owns this passkey: an unknown key,
	// a key of another account than the user handle says, or a deleted user
	ErrPasskeyUnknown = errors.New("mfa: passkey is not registered")

	// ErrPasskeyInvalid means the response failed verification: signature,
	// origin, missing user verification, or a cloned authenticator
	ErrPasskeyInvalid = errors.New("mfa: passkey response is invalid")

	// ErrPasskeyReplayed means the challenge was already used to sign in
	ErrPasskeyReplayed = errors.New("mfa: passkey challenge already used")

	// ErrPasskeyUserInactive means the passkey is valid but its account is
	// locked or disabled. FinishPasskeyLogin returns the user with this error
	// so the caller can record who tried
	ErrPasskeyUserInactive = errors.New("mfa: passkey account is not active")
)

const (
	// separate from the second-step cookie (iam_webauthn_session), so a
	// ceremony started for one flow can never complete the other
	passkeyCookieName = "iam_passkey_login"
	passkeyCookiePath = "/cas/login/passkey"
	passkeyCookieTTL  = 5 * time.Minute
)

// PasskeyLogin is the result of a verified passkey sign-in
type PasskeyLogin struct {
	User   *postgres.User
	Method *postgres.UserMFAMethod
	// AMR is the RFC 8176 authentication-method list for the session: the
	// key factor ("hwk" device-bound or "swk" synced) plus "mfa", since the
	// passkey verified the user. Empty on a failed sign-in.
	AMR []string
}

// BeginPasskeyLogin starts a usernameless sign-in ceremony and stores its
// state in a signed cookie, the options go to navigator.credentials.get()
func (s *Service) BeginPasskeyLogin(w http.ResponseWriter, secure bool) (*protocol.CredentialAssertion, error) {
	if s.webauthn == nil {
		return nil, ErrWebAuthnDisabled
	}
	opts, sd, err := s.webauthn.BeginDiscoverableLogin(
		wa.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, fmt.Errorf("webauthn begin passkey login: %w", err)
	}
	blob, err := json.Marshal(sd)
	if err != nil {
		return nil, fmt.Errorf("encode session data: %w", err)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     passkeyCookieName,
		Value:    s.signer.Sign(string(blob)),
		Path:     passkeyCookiePath,
		MaxAge:   int(passkeyCookieTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	return opts, nil
}

// FinishPasskeyLogin verifies the browser's response to BeginPasskeyLogin and
// returns the signed-in user. Each challenge signs in at most once. A
// temporary password lockout does not block this path: a passkey can't be
// guessed, and someone trying passwords must not lock the owner out
func (s *Service) FinishPasskeyLogin(ctx context.Context, r *http.Request, w http.ResponseWriter) (*PasskeyLogin, error) {
	if s.webauthn == nil {
		return nil, ErrWebAuthnDisabled
	}

	sd, err := s.readPasskeySession(r)
	// one attempt per challenge, the page asks for a new one after a failure
	s.clearPasskeySession(w, secureFromRequest(r))
	if err != nil {
		return nil, err
	}

	parsed, err := protocol.ParseCredentialRequestResponse(r)
	if err != nil {
		return nil, fmt.Errorf("%w: parse assertion: %w", ErrPasskeyInvalid, err)
	}

	var (
		user      *postgres.User
		methods   []postgres.UserMFAMethod
		lookupErr error
	)
	// the library calls this with the user handle from the response, before
	// it checks the signature, so it only loads, it decides nothing
	lookup := func(_, userHandle []byte) (wa.User, error) {
		if len(userHandle) != 16 {
			lookupErr = ErrPasskeyUnknown
			return nil, lookupErr
		}
		id := pgtype.UUID{Valid: true}
		copy(id.Bytes[:], userHandle)
		u, err := s.store.GetUserByID(ctx, id)
		if err != nil {
			if errors.Is(err, postgres.ErrNotFound) {
				lookupErr = ErrPasskeyUnknown
			} else {
				lookupErr = fmt.Errorf("load user: %w", err)
			}
			return nil, lookupErr
		}
		waUser, ms, err := s.buildWebAuthnUser(ctx, u)
		if err != nil {
			lookupErr = err
			return nil, lookupErr
		}
		if len(ms) == 0 {
			lookupErr = ErrPasskeyUnknown
			return nil, lookupErr
		}
		user, methods = u, ms
		return waUser, nil
	}

	_, cred, err := s.webauthn.ValidatePasskeyLogin(lookup, *sd, parsed)
	if err != nil {
		switch {
		case lookupErr != nil:
			return nil, lookupErr
		case user != nil && !ownsCredential(methods, parsed.RawID):
			// a key of another account, or one that was removed
			return nil, ErrPasskeyUnknown
		default:
			return nil, fmt.Errorf("%w: %w", ErrPasskeyInvalid, err)
		}
	}
	if cred.Authenticator.CloneWarning {
		// the signature counter went backwards: two devices share this key.
		// The second step tolerates it, a sign-in on its own must not
		return nil, fmt.Errorf("%w: signature counter went backwards", ErrPasskeyInvalid)
	}

	// the signed cookie stays valid until it expires, so a captured cookie
	// and response could be sent again, the first use wins
	expires := sd.Expires
	if expires.IsZero() {
		expires = time.Now().Add(passkeyCookieTTL)
	}
	hash := sha256.Sum256([]byte(sd.Challenge))
	fresh, err := s.store.ConsumeWebAuthnChallenge(ctx, hash[:], expires)
	if err != nil {
		return nil, err
	}
	if !fresh {
		return nil, ErrPasskeyReplayed
	}

	// checked after the signature, so only the key's owner learns it
	if user.Status != "active" {
		return &PasskeyLogin{User: user}, ErrPasskeyUserInactive
	}

	for i := range methods {
		var stored wa.Credential
		if err := json.Unmarshal(methods[i].Credential, &stored); err != nil {
			continue
		}
		if bytes.Equal(stored.ID, cred.ID) {
			// verification compared against the counter read before it; a
			// concurrent sign-in may have advanced it since. The write only
			// succeeds if the counter still moves forward, checked atomically,
			// and a sign-in whose counter can't be stored must not succeed
			if err := s.store.AdvanceWebAuthnCounter(ctx, methods[i].ID, int64(cred.Authenticator.SignCount)); err != nil {
				if errors.Is(err, postgres.ErrWebAuthnCounterStale) {
					return nil, fmt.Errorf("%w: signature counter did not advance", ErrPasskeyInvalid)
				}
				return nil, fmt.Errorf("mfa: store passkey counter: %w", err)
			}
			// the last login is recorded like a password sign-in, but the
			// failed password counter is left alone: it guards the password,
			// which wasn't used
			if err := s.store.TouchUserLastLogin(ctx, user.ID); err != nil {
				slog.Warn("mfa: touch last_login_at", "err", err)
			}
			return &PasskeyLogin{
				User:   user,
				Method: &methods[i],
				AMR:    []string{PasskeyFactor(parsed), "mfa"},
			}, nil
		}
	}
	// the library verified a credential from this list, so this can't happen
	return nil, errors.New("mfa: passkey credential not found after verification")
}

// ownsCredential reports whether credentialID is one of the user's passkeys
func ownsCredential(methods []postgres.UserMFAMethod, credentialID []byte) bool {
	for _, m := range methods {
		var stored wa.Credential
		if json.Unmarshal(m.Credential, &stored) == nil && bytes.Equal(stored.ID, credentialID) {
			return true
		}
	}
	return false
}

func (s *Service) readPasskeySession(r *http.Request) (*wa.SessionData, error) {
	c, err := r.Cookie(passkeyCookieName)
	if err != nil {
		return nil, ErrPasskeyChallenge
	}
	payload, err := s.signer.Verify(c.Value)
	if err != nil {
		return nil, ErrPasskeyChallenge
	}
	var sd wa.SessionData
	if err := json.Unmarshal([]byte(payload), &sd); err != nil {
		return nil, ErrPasskeyChallenge
	}
	if !sd.Expires.IsZero() && sd.Expires.Before(time.Now()) {
		return nil, ErrPasskeyChallenge
	}
	return &sd, nil
}

func (s *Service) clearPasskeySession(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     passkeyCookieName,
		Value:    "",
		Path:     passkeyCookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

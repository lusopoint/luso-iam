package account

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/audit"
	"github.com/lusopoint/lusoiam/internal/auth/password"
	"github.com/lusopoint/lusoiam/internal/auth/session"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
)

// defaultMinPasswordLength matches the password reset flow's default
const defaultMinPasswordLength = 12

// Handler owns GET / and /account/v1/*
type Handler struct {
	store    *postgres.Store
	sessions *session.Service
	password *password.Service
	// optional, nil disables audit logging
	audit             *audit.Service
	minPasswordLength int
	// baseOrigin is the scheme+host of BASE_URL, used for the same-origin
	// check on state-changing requests (see protected)
	baseOrigin string
}

type Config struct {
	Store             *postgres.Store
	Sessions          *session.Service
	Password          *password.Service
	Audit             *audit.Service
	BaseURL           string
	MinPasswordLength int
}

func New(c Config) *Handler {
	if c.Store == nil || c.Sessions == nil || c.Password == nil {
		panic("account: nil store, sessions or password service")
	}
	minLen := c.MinPasswordLength
	if minLen <= 0 {
		minLen = defaultMinPasswordLength
	}
	origin := ""
	if u, err := url.Parse(c.BaseURL); err == nil && u.Host != "" {
		origin = u.Scheme + "://" + u.Host
	}
	return &Handler{
		store:             c.Store,
		sessions:          c.Sessions,
		password:          c.Password,
		audit:             c.Audit,
		minPasswordLength: minLen,
		baseOrigin:        origin,
	}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", h.root)
	mux.HandleFunc("GET /account/v1/me", h.protected(h.me))
	mux.HandleFunc("GET /account/v1/sessions", h.protected(h.listSessions))
	mux.HandleFunc("DELETE /account/v1/sessions/{id}", h.protected(h.revokeSession))
	mux.HandleFunc("POST /account/v1/sessions/revoke-others", h.protected(h.revokeOtherSessions))
	mux.HandleFunc("POST /account/v1/password", h.protected(h.changePassword))
}

// root sends each visitor to the page that fits them
// admins to the admin console, every other signed-in user to their account
// and anyone else to sign in signing in without a destination lands back here
func (h *Handler) root(w http.ResponseWriter, r *http.Request) {
	sess, err := h.sessions.Get(r.Context(), r)
	if err != nil {
		if errors.Is(err, session.ErrEnrollmentRequired) {
			http.Redirect(w, r, "/mfa/enroll?required=1", http.StatusFound)
			return
		}
		if !errors.Is(err, session.ErrInvalidSession) {
			slog.Error("account: load session", "err", err)
		}
		http.Redirect(w, r, "/cas/login", http.StatusFound)
		return
	}

	user, err := h.store.GetUserByID(r.Context(), sess.UserID)
	if err == nil && user.Status == "active" && user.IsAdmin {
		http.Redirect(w, r, "/account/admin/", http.StatusFound)
		return
	}
	// the account api answers a missing or disabled user itself
	http.Redirect(w, r, "/account/", http.StatusFound)
}

// meResponse is the body of GET /account/v1/me
type meResponse struct {
	User     accountUser     `json:"user"`
	Security accountSecurity `json:"security"`
}

type accountUser struct {
	ID            string     `json:"id"`
	Email         string     `json:"email,omitempty"`
	Username      string     `json:"username,omitempty"`
	DisplayName   string     `json:"display_name,omitempty"`
	FirstName     string     `json:"first_name,omitempty"`
	LastName      string     `json:"last_name,omitempty"`
	EmailVerified bool       `json:"email_verified"`
	IsAdmin       bool       `json:"is_admin"`
	LastLoginAt   *time.Time `json:"last_login_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

type accountSecurity struct {
	TwoFactorEnabled     bool       `json:"two_factor_enabled"`
	TOTPCount            int        `json:"totp_count"`
	WebAuthnCount        int        `json:"webauthn_count"`
	BackupCodesRemaining int        `json:"backup_codes_remaining"`
	HasPassword          bool       `json:"has_password"`
	PasswordChangedAt    *time.Time `json:"password_changed_at,omitempty"`
	MinPasswordLength    int        `json:"min_password_length"`
}

func (h *Handler) me(w http.ResponseWriter, r *http.Request, _ *postgres.Session, user *postgres.User) {
	ctx := r.Context()
	resp := meResponse{
		User: accountUser{
			ID:            uuidToString(user.ID),
			Email:         deref(user.Email),
			Username:      deref(user.Username),
			DisplayName:   deref(user.DisplayName),
			FirstName:     deref(user.FirstName),
			LastName:      deref(user.LastName),
			EmailVerified: user.EmailVerifiedAt != nil,
			IsAdmin:       user.IsAdmin,
			LastLoginAt:   user.LastLoginAt,
			CreatedAt:     user.CreatedAt,
		},
		Security: accountSecurity{MinPasswordLength: h.minPasswordLength},
	}

	methods, err := h.store.ListAllMFAMethods(ctx, user.ID)
	if err != nil {
		h.internalError(w, "list mfa methods", err)
		return
	}
	for _, m := range methods {
		// abandoned enrollments are never confirmed and don't protect anything
		if m.ConfirmedAt == nil {
			continue
		}
		switch m.Method {
		case "totp":
			resp.Security.TOTPCount++
		case "webauthn":
			resp.Security.WebAuthnCount++
		}
	}
	resp.Security.TwoFactorEnabled = resp.Security.TOTPCount+resp.Security.WebAuthnCount > 0

	if resp.Security.BackupCodesRemaining, err = h.store.CountUnusedBackupCodes(ctx, user.ID); err != nil {
		h.internalError(w, "count backup codes", err)
		return
	}

	cred, err := h.store.GetCredential(ctx, user.ID)
	switch {
	case err == nil:
		resp.Security.HasPassword = true
		resp.Security.PasswordChangedAt = &cred.PasswordChangedAt
	case !errors.Is(err, postgres.ErrNotFound):
		h.internalError(w, "load credential", err)
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// accountSession is one entry of GET /account/v1/sessions
type accountSession struct {
	ID         string    `json:"id"`
	Device     string    `json:"device"`
	UserAgent  string    `json:"user_agent,omitempty"`
	IPAddress  string    `json:"ip_address,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	// Current marks the session making this request
	Current bool `json:"current"`
	// MFA is true when the session was established with a second factor
	MFA bool `json:"mfa"`
}

// listSessions handles GET /account/v1/sessions
// the current session is always first, the others follow newest activity first
func (h *Handler) listSessions(w http.ResponseWriter, r *http.Request, sess *postgres.Session, user *postgres.User) {
	sessions, err := h.store.ListSessionsForUser(r.Context(), user.ID)
	if err != nil {
		h.internalError(w, "list sessions", err)
		return
	}
	out := make([]accountSession, 0, len(sessions))
	for _, s := range sessions {
		v := accountSession{
			ID:         uuidToString(s.ID),
			Device:     describeUserAgent(deref(s.UserAgent)),
			UserAgent:  deref(s.UserAgent),
			IPAddress:  displayIP(deref(s.IPAddress)),
			CreatedAt:  s.CreatedAt,
			LastSeenAt: s.LastSeenAt,
			ExpiresAt:  s.ExpiresAt,
			Current:    s.ID == sess.ID,
			MFA:        s.ACR == "1",
		}
		if v.Current {
			out = append([]accountSession{v}, out...)
			continue
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

// revokeSession handles DELETE /account/v1/sessions/{id}
func (h *Handler) revokeSession(w http.ResponseWriter, r *http.Request, sess *postgres.Session, user *postgres.User) {
	id, ok := parseUUID(r.PathValue("id"))
	if !ok {
		writeProblem(w, http.StatusNotFound, "not_found", "Session not found.")
		return
	}
	// the current session ends through sign out, which also clears the cookie
	if id == sess.ID {
		writeProblem(w, http.StatusBadRequest, "current_session",
			"Use sign out to end the session on this device.")
		return
	}

	// the store only revokes the session if it belongs to this user
	if err := h.store.RevokeUserSession(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, postgres.ErrNotFound) {
			writeProblem(w, http.StatusNotFound, "not_found", "Session not found.")
			return
		}
		h.internalError(w, "revoke session", err)
		return
	}

	h.log(r, audit.EventSessionRevoked, user, map[string]any{"by": "self", "session_id": uuidToString(id)})
	w.WriteHeader(http.StatusNoContent)
}

// revokeOtherSessions handles POST /account/v1/sessions/revoke-others
func (h *Handler) revokeOtherSessions(w http.ResponseWriter, r *http.Request, sess *postgres.Session, user *postgres.User) {
	revoked, err := h.store.RevokeOtherSessionsForUser(r.Context(), user.ID, sess.ID)
	if err != nil {
		h.internalError(w, "revoke other sessions", err)
		return
	}
	h.log(r, audit.EventSessionRevoked, user, map[string]any{"by": "self", "scope": "others", "count": revoked})
	writeJSON(w, http.StatusOK, map[string]int64{"revoked": revoked})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// changePassword handles POST /account/v1/password
// a wrong current password answers 400, not 401: the SPA reads 401 as
// "the session is gone" and sends the user to sign in
func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request, sess *postgres.Session, user *postgres.User) {
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Invalid request body.")
		return
	}

	err := h.password.ChangePassword(r.Context(), user.ID, req.CurrentPassword, req.NewPassword, h.minPasswordLength)
	switch {
	case err == nil:
	case errors.Is(err, password.ErrInvalidCredentials):
		writeProblem(w, http.StatusBadRequest, "invalid_current_password", "Your current password is incorrect.")
		return
	case errors.Is(err, password.ErrAccountLocked):
		writeProblem(w, http.StatusTooManyRequests, "account_locked",
			"Too many incorrect attempts. Wait a few minutes and try again.")
		return
	case errors.Is(err, password.ErrPasswordTooShort):
		writeProblem(w, http.StatusBadRequest, "password_too_short",
			fmt.Sprintf("Use at least %d characters for the new password.", h.minPasswordLength))
		return
	case errors.Is(err, password.ErrNoPassword):
		writeProblem(w, http.StatusConflict, "no_password", "Your account has no password to change.")
		return
	case errors.Is(err, password.ErrPasswordChanged):
		// the request that won already signed out the other sessions
		writeProblem(w, http.StatusConflict, "password_changed",
			"Your password was just changed by another request. Enter your current password and try again.")
		return
	default:
		h.internalError(w, "change password", err)
		return
	}

	// whoever else holds a session may know the old password
	// end every session except the one that just proved it knows the current password
	// and we refreesh the tokens issued
	revoked, revokeErr := h.store.RevokeOtherSessionsForUser(r.Context(), user.ID, sess.ID)
	h.log(r, audit.EventPasswordChanged, user, map[string]any{
		"by": "self", "sessions_revoked": revoked, "sessions_revoke_failed": revokeErr != nil,
	})
	if revokeErr != nil {
		slog.Error("account: revoke sessions after password change", "err", revokeErr)
		writeProblem(w, http.StatusInternalServerError, "sessions_not_revoked",
			"Your password was changed, but signing out your other devices failed. Sign them out from the Devices page.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// accountHandler is an endpoint that runs for an authenticated active user
type accountHandler func(w http.ResponseWriter, r *http.Request, sess *postgres.Session, user *postgres.User)

// protected loads the session and user and answers the request itself when either is missing:
//   - 401 unauthorized: no valid session (or the account is gone or disabled
//     in which case its session is ended too)
//   - 403 mfa_enrollment_required: FORCE_MFA and no second factor yet
//   - 403 forbidden: a state-changing request from another origin
func (h *Handler) protected(next accountHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := h.sessions.Get(r.Context(), r)
		if err != nil {
			switch {
			case errors.Is(err, session.ErrEnrollmentRequired):
				writeProblem(w, http.StatusForbidden, "mfa_enrollment_required",
					"Set up two-factor authentication to continue.")
			case errors.Is(err, session.ErrInvalidSession):
				writeProblem(w, http.StatusUnauthorized, "unauthorized", "Sign-in required.")
			default:
				h.internalError(w, "load session", err)
			}
			return
		}

		user, err := h.store.GetUserByID(r.Context(), sess.UserID)
		if err != nil && !errors.Is(err, postgres.ErrNotFound) {
			h.internalError(w, "load user", err)
			return
		}
		if err != nil || user.Status != "active" {
			// a deleted or disabled account can still hold a live session
			// cookie, end that session instead of serving the account
			_ = h.sessions.Destroy(r.Context(), w, r)
			writeProblem(w, http.StatusUnauthorized, "unauthorized", "Account is not active.")
			return
		}

		// defence in depth next to the CSRF middleware, same as /admin/v1
		switch r.Method {
		case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
			if !h.sameOrigin(r) {
				writeProblem(w, http.StatusForbidden, "forbidden", "Cross-origin request rejected.")
				return
			}
		}

		next(w, r, sess, user)
	}
}

// sameOrigin reports whether the request's Origin (or Referer) matches BASE_URL
func (h *Handler) sameOrigin(r *http.Request) bool {
	if h.baseOrigin == "" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		return origin == h.baseOrigin
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		return strings.HasPrefix(ref, h.baseOrigin+"/") || ref == h.baseOrigin
	}
	return false
}

func (h *Handler) log(r *http.Request, event string, user *postgres.User, meta map[string]any) {
	if h.audit == nil {
		return
	}
	h.audit.Log(r.Context(), audit.FromRequest(r, audit.Event{
		Type:     event,
		Actor:    &user.ID,
		Target:   &user.ID,
		Metadata: meta,
	}))
}

func (h *Handler) internalError(w http.ResponseWriter, what string, err error) {
	slog.Error("account: "+what, "err", err)
	writeProblem(w, http.StatusInternalServerError, "internal_error", "Something went wrong. Please try again.")
}

// Problem is an RFC 7807 problem document, the same shape /admin/v1 uses:
// plain prose for humans, a machine-readable `code` for the SPA
type Problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	writeJSON(w, status, Problem{
		Type:   "about:blank",
		Title:  http.StatusText(status),
		Status: status,
		Code:   code,
		Detail: detail,
	})
}

// decodeJSON reads a JSON request body of at most 1 MiB, rejecting unknown fields
func decodeJSON(r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// displayIP drops the prefix length Postgres adds when an inet is cast to
// text ("203.0.113.7/32" -> "203.0.113.7")
func displayIP(ip string) string {
	if i := strings.IndexByte(ip, '/'); i >= 0 {
		return ip[:i]
	}
	return ip
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// parseUUID accepts a canonical 8-4-4-4-12 UUID string
func parseUUID(s string) (pgtype.UUID, bool) {
	var u pgtype.UUID
	if err := u.Scan(s); err != nil {
		return pgtype.UUID{}, false
	}
	return u, u.Valid
}

// uuidToString renders pgtype.UUID in canonical 8-4-4-4-12 form
func uuidToString(u pgtype.UUID) string {
	if !u.Valid {
		return ""
	}
	const hx = "0123456789abcdef"
	out := make([]byte, 36)
	pos := 0
	for i, b := range u.Bytes {
		switch i {
		case 4, 6, 8, 10:
			out[pos] = '-'
			pos++
		}
		out[pos] = hx[b>>4]
		out[pos+1] = hx[b&0x0f]
		pos += 2
	}
	return string(out)
}

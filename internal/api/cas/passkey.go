package cas

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lusopoint/lusoiam/internal/audit"
	authcas "github.com/lusopoint/lusoiam/internal/auth/cas"
	authmfa "github.com/lusopoint/lusoiam/internal/auth/mfa"
	"github.com/lusopoint/lusoiam/internal/auth/session"
)

// passkey sign-in from the login page, without a password. The page calls
// begin when it loads and finish with the browser's response, finish takes
// the login page's service / next / rd / renew as query parameters

// the browser only gets a generic message for a passkey that can't sign in,
// so it can't tell an unknown key from a bad response, the audit log has why
const passkeyRejected = "This passkey can't be used to sign in here. Use your email and password instead."

func (h *Handler) passkeysEnabled() bool {
	return h.mfa != nil && h.mfa.WebAuthnEnabled()
}

// passkeyBegin handles POST /cas/login/passkey/begin
func (h *Handler) passkeyBegin(w http.ResponseWriter, r *http.Request) {
	if !h.passkeysEnabled() {
		writeProblem(w, http.StatusNotFound, "passkey_unavailable", "Passkey sign-in is not available on this server.")
		return
	}
	opts, err := h.mfa.BeginPasskeyLogin(w, h.cookieSecure)
	if err != nil {
		slog.Error("cas: begin passkey login", "err", err)
		writeProblem(w, http.StatusInternalServerError, "passkey_error", "Could not start passkey sign-in. Please try again.")
		return
	}
	writeJSONValue(w, http.StatusOK, opts)
}

// passkeyFinish handles POST /cas/login/passkey/finish
func (h *Handler) passkeyFinish(w http.ResponseWriter, r *http.Request) {
	if !h.passkeysEnabled() {
		writeProblem(w, http.StatusNotFound, "passkey_unavailable", "Passkey sign-in is not available on this server.")
		return
	}

	q := r.URL.Query()
	target := loginTarget{
		Service:  q.Get("service"),
		Next:     safeNext(q.Get("next")),
		Redirect: h.safeRedirect(q.Get("rd")),
		Renew:    q.Get("renew") == "true",
	}

	// verify the service before using the passkey, like the password form,
	// so the challenge isn't spent on a sign-in that leads nowhere
	if target.Service != "" {
		if _, err := h.cas.ResolveService(r.Context(), target.Service); err != nil {
			if errors.Is(err, authcas.ErrUnauthorizedService) {
				writeProblem(w, http.StatusForbidden, "service_not_authorized", "This application is not registered with the LusoIAM server.")
				return
			}
			slog.Error("cas: resolve service for passkey login", "err", err)
			writeProblem(w, http.StatusInternalServerError, "passkey_error", "Could not verify the requesting service.")
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	login, err := h.mfa.FinishPasskeyLogin(r.Context(), r, w)
	if err != nil {
		h.passkeyFailed(w, r, login, err)
		return
	}

	// AMR comes from the verified assertion: the key factor
	// ("hwk" for a device-bound key, "swk" for a synced one) plus "mfa"
	// since the passkey verified the user, so the sign-in counts as MFA (ACR 1)
	dest, err := h.signIn(w, r, login.User.ID, target, "1", login.AMR,
		map[string]any{"method": "passkey", "mfa": true, "amr": login.AMR})
	if err != nil {
		// disabled, locked or deleted in the race window after the passkey
		// verified; signIn already audited the failure
		if errors.Is(err, session.ErrUserInactive) {
			writeProblem(w, http.StatusUnauthorized, "account_disabled", "Your account has been disabled. Contact your administrator.")
			return
		}
		slog.Error("cas: passkey sign-in", "err", err)
		// the session exists and its cookie is set by now; only the ticket
		// hand-off to the app failed, so don't claim the sign-in itself did
		if errors.Is(err, errIssueTicket) {
			writeProblem(w, http.StatusInternalServerError, "ticket_error", "Could not issue a service ticket. Please try again.")
			return
		}
		writeProblem(w, http.StatusInternalServerError, "passkey_error", "Could not create a login session. Please try again.")
		return
	}
	writeJSONValue(w, http.StatusOK, map[string]string{"redirect": dest})
}

// passkeyFailed records a rejected passkey sign-in and answers the browser
func (h *Handler) passkeyFailed(w http.ResponseWriter, r *http.Request, login *authmfa.PasskeyLogin, err error) {
	code, detail := "passkey_rejected", passkeyRejected
	var reason string
	switch {
	case errors.Is(err, authmfa.ErrPasskeyChallenge):
		// nothing was checked yet, the page just asks for a new challenge
		writeProblem(w, http.StatusBadRequest, "passkey_expired", "The passkey request expired. Please try again.")
		return
	case errors.Is(err, authmfa.ErrPasskeyUserInactive):
		// the signature was verified, so only the key's owner sees this
		reason = "user_disabled"
		code = "account_disabled"
		detail = "Your account has been disabled. Contact your administrator."
	case errors.Is(err, authmfa.ErrPasskeyUnknown):
		reason = "passkey_unknown"
	case errors.Is(err, authmfa.ErrPasskeyReplayed):
		reason = "passkey_replayed"
	case errors.Is(err, authmfa.ErrPasskeyInvalid):
		reason = "passkey_invalid"
		slog.Info("cas: passkey rejected", "err", err)
	default:
		slog.Error("cas: finish passkey login", "err", err)
		writeProblem(w, http.StatusInternalServerError, "passkey_error", "Could not sign in with your passkey. Please try again.")
		return
	}

	if h.audit != nil {
		ev := audit.Event{
			Type:     audit.EventLoginFailure,
			Metadata: map[string]any{"method": "passkey", "reason": reason},
		}
		if login != nil && login.User != nil {
			ev.Actor = &login.User.ID
		}
		h.audit.Log(r.Context(), audit.FromRequest(r, ev))
	}
	writeProblem(w, http.StatusUnauthorized, code, detail)
}

// problem is an RFC 7807 Problem Details body with a stable code
type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{
		Type:   "about:blank",
		Title:  http.StatusText(status),
		Status: status,
		Code:   code,
		Detail: detail,
	})
}

func writeJSONValue(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

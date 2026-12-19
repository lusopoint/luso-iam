package cas

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/audit"
	authcas "github.com/lusopoint/lusoiam/internal/auth/cas"
	authmfa "github.com/lusopoint/lusoiam/internal/auth/mfa"
	"github.com/lusopoint/lusoiam/internal/auth/password"
	"github.com/lusopoint/lusoiam/internal/auth/session"
	"github.com/lusopoint/lusoiam/internal/middleware"
)

// loginGET handles GET /cas/login
func (h *Handler) loginGET(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	serviceURL := q.Get("service")
	nextURL := safeNext(q.Get("next"))
	redirectURL := h.safeRedirect(q.Get("rd"))
	renew := q.Get("renew") == "true"
	gateway := q.Get("gateway") == "true"

	// check for an existing session
	if !renew {
		sess, err := h.sessions.Get(r.Context(), r)
		if err == nil {
			// already authenticated, cases in priority order:
			//   1. service=<URL>  -> CAS ticket flow (downstream app login)
			//   2. next=<path>    -> first-party redirect (admin UI, ...)
			//   3. rd=<URL>       -> cross-origin redirect (proxy companion)
			//   4. nothing        -> fall back to /
			if serviceURL != "" {
				if _, regErr := h.cas.ResolveService(r.Context(), serviceURL); regErr != nil {
					renderError(w, http.StatusForbidden, errorPageData{
						CSPNonce: middleware.CSPNonceFromContext(r.Context()),
						Title:    "Service not authorized",
						Message:  "This application is not registered with the LusoIAM server.",
						Detail:   serviceURL,
					})
					return
				}
				ticket, err := h.cas.IssueServiceTicket(r.Context(), sess.ID, serviceURL, false)
				if err != nil {
					renderError(w, http.StatusInternalServerError, errorPageData{
						CSPNonce: middleware.CSPNonceFromContext(r.Context()),
						Title:    "Login error",
						Message:  "Could not create a service ticket. Please try again.",
					})
					return
				}
				http.Redirect(w, r, appendTicket(serviceURL, ticket), http.StatusFound)
				return
			}
			if nextURL != "" {
				http.Redirect(w, r, nextURL, http.StatusFound)
				return
			}
			if redirectURL != "" {
				http.Redirect(w, r, redirectURL, http.StatusFound)
				return
			}
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
	}

	// gateway mode: redirect to service without authenticating
	if gateway && serviceURL != "" {
		http.Redirect(w, r, serviceURL, http.StatusFound)
		return
	}

	// show the login form
	renderLogin(w, http.StatusOK, loginPageData{
		CSRFToken:      middleware.CSRFTokenFromContext(r.Context()),
		CSPNonce:       middleware.CSPNonceFromContext(r.Context()),
		Service:        serviceURL,
		Next:           nextURL,
		Redirect:       redirectURL,
		Renew:          renew,
		Gateway:        gateway,
		Error:          r.URL.Query().Get("error"), // set by federation callback on failure
		Providers:      h.providers(),
		SignupEnabled:  h.signupEnabled,
		PasskeyEnabled: h.passkeysEnabled(),
	})
}

// loginPOST handles POST /cas/login (form submission)
func (h *Handler) loginPOST(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderError(w, http.StatusBadRequest, errorPageData{
			CSPNonce: middleware.CSPNonceFromContext(r.Context()),
			Title:    "Bad request",
			Message:  "Could not parse form data.",
		})
		return
	}

	email := r.FormValue("email")
	pwd := r.FormValue("password")
	serviceURL := r.FormValue("service")
	nextURL := safeNext(r.FormValue("next"))
	redirectURL := h.safeRedirect(r.FormValue("rd"))
	renew := r.FormValue("renew") == "true"

	// Authenticate
	user, err := h.password.Authenticate(r.Context(), email, pwd)
	if err != nil {
		msg := "Invalid email or password. Please try again."
		switch {
		case errors.Is(err, password.ErrUserDisabled):
			msg = "Your account has been disabled. Contact your administrator."
		case errors.Is(err, password.ErrAccountLocked):
			msg = "Account temporarily locked due to too many failed attempts. Try again later."
		}
		// audit the failed attempt. Actor is unknown (we never confirmed
		// who the user was) so leave it nil; record the submitted email
		// in metadata for forensic review
		if h.audit != nil {
			reason := "invalid_credentials"
			switch {
			case errors.Is(err, password.ErrUserDisabled):
				reason = "user_disabled"
			case errors.Is(err, password.ErrAccountLocked):
				reason = "account_locked"
			}
			h.audit.Log(r.Context(), audit.FromRequest(r, audit.Event{
				Type:     audit.EventLoginFailure,
				Metadata: map[string]any{"email": email, "reason": reason},
			}))
		}
		renderLogin(w, http.StatusUnauthorized, loginPageData{
			CSRFToken:      middleware.CSRFTokenFromContext(r.Context()),
			CSPNonce:       middleware.CSPNonceFromContext(r.Context()),
			Email:          email,
			Service:        serviceURL,
			Next:           nextURL,
			Redirect:       redirectURL,
			Renew:          renew,
			Error:          msg,
			SignupEnabled:  h.signupEnabled,
			PasskeyEnabled: h.passkeysEnabled(),
		})
		return
	}

	// verify the service before creating a session
	// we check early so we don't create a session that leads nowhere
	if serviceURL != "" {
		if _, err := h.cas.ResolveService(r.Context(), serviceURL); err != nil {
			if errors.Is(err, authcas.ErrUnauthorizedService) {
				renderError(w, http.StatusForbidden, errorPageData{
					CSPNonce: middleware.CSPNonceFromContext(r.Context()),
					Title:    "Service not authorized",
					Message:  "This application is not registered with the LusoIAM server.",
					Detail:   serviceURL,
				})
				return
			}
			renderError(w, http.StatusInternalServerError, errorPageData{
				CSPNonce: middleware.CSPNonceFromContext(r.Context()),
				Title:    "Login error",
				Message:  "Could not verify the requesting service.",
			})
			return
		}
	}

	// mfa gate
	// if the user has any confirmed second factors, we don't create a
	// session yet, we issue a pending MFA cookie and redirect to /mfa
	if h.mfa != nil {
		status, err := h.mfa.StatusForUser(r.Context(), user.ID)
		if err != nil {
			slog.Error("cas: load mfa status", "err", err)
			renderError(w, http.StatusInternalServerError, errorPageData{
				CSPNonce: middleware.CSPNonceFromContext(r.Context()),
				Title:    "Login error",
				Message:  "Could not verify your security settings. Please try again.",
			})
			return
		}
		if status.Required && !status.EnrollmentRequired {
			ch := authmfa.Challenge{
				UserID:    uuidToString(user.ID),
				Service:   serviceURL,
				NextURL:   nextURL,
				Redirect:  redirectURL,
				Methods:   status.MethodTypes,
				HasBackup: status.HasBackupCodes,
			}
			if err := authmfa.IssueChallenge(w, h.signer, h.cookieSecure, ch); err != nil {
				slog.Error("cas: issue mfa challenge", "err", err)
				renderError(w, http.StatusInternalServerError, errorPageData{
					CSPNonce: middleware.CSPNonceFromContext(r.Context()),
					Title:    "Login error",
					Message:  "Could not start two-factor verification.",
				})
				return
			}
			http.Redirect(w, r, "/mfa", http.StatusFound)
			return
		}
	}

	// create session (single-factor: password only)
	dest, err := h.signIn(w, r, user.ID, loginTarget{
		Service:  serviceURL,
		Next:     nextURL,
		Redirect: redirectURL,
		Renew:    renew,
	}, "0", []string{"pwd"}, map[string]any{"method": "password", "mfa": false})
	if err != nil {
		if errors.Is(err, session.ErrUserInactive) {
			renderError(w, http.StatusForbidden, errorPageData{
				CSPNonce: middleware.CSPNonceFromContext(r.Context()),
				Title:    "Login error",
				Message:  "Your account has been disabled. Contact your administrator.",
			})
			return
		}
		slog.Error("cas: password sign-in", "err", err)
		msg := "Could not create a login session. Please try again."
		if errors.Is(err, errIssueTicket) {
			msg = "Could not issue a service ticket. Please try again."
		}
		renderError(w, http.StatusInternalServerError, errorPageData{
			CSPNonce: middleware.CSPNonceFromContext(r.Context()),
			Title:    "Login error",
			Message:  msg,
		})
		return
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// loginTarget is where the browser goes once signed in, from the login
// page's service / next / rd / renew parameters (next and rd already checked)
type loginTarget struct {
	Service  string
	Next     string
	Redirect string
	Renew    bool
}

var (
	errCreateSession = errors.New("cas: create session")
	errIssueTicket   = errors.New("cas: issue service ticket")
)

// signIn finishes a sign-in once the user is verified: it creates the
// session, records the login, and returns where to send the browser.
// Shared by the password form and passkey sign-in so the two can't drift
// apart. A requested service must already be resolved by the caller
func (h *Handler) signIn(
	w http.ResponseWriter, r *http.Request, userID pgtype.UUID,
	t loginTarget, acr string, amr []string, auditMeta map[string]any,
) (string, error) {
	sess, err := h.sessions.Create(r.Context(), w, r, session.CreateParams{
		UserID: userID,
		ACR:    acr,
		AMR:    amr,
	})
	if err != nil {
		// the account was disabled, locked or deleted between the status
		// check and here; fail closed and record the attempt
		if errors.Is(err, session.ErrUserInactive) {
			if h.audit != nil {
				h.audit.Log(r.Context(), audit.FromRequest(r, audit.Event{
					Type:     audit.EventLoginFailure,
					Actor:    &userID,
					Metadata: map[string]any{"method": auditMeta["method"], "reason": "user_disabled"},
				}))
			}
			return "", session.ErrUserInactive
		}
		return "", fmt.Errorf("%w: %w", errCreateSession, err)
	}

	if h.audit != nil {
		h.audit.Log(r.Context(), audit.FromRequest(r, audit.Event{
			Type:     audit.EventLoginSuccess,
			Actor:    &userID,
			Metadata: auditMeta,
		}))
	}

	// force mfa, if the server requires MFA globally but this user
	// has no enrolled methods, send them to enrollment
	if h.mfa != nil {
		if status, err := h.mfa.StatusForUser(r.Context(), userID); err == nil && status.EnrollmentRequired {
			return "/mfa/enroll?required=1", nil
		}
	}

	// issue service ticket and redirect
	if t.Service != "" {
		ticket, err := h.cas.IssueServiceTicket(r.Context(), sess.ID, t.Service, t.Renew)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errIssueTicket, err)
		}
		return appendTicket(t.Service, ticket), nil
	}

	// first-party redirect (example admin SPA)
	if t.Next != "" {
		return t.Next, nil
	}
	// cross-origin redirect for the reverse-proxy companion, checked
	// against PROXY_ALLOWED_CALLBACK_ORIGINS by safeRedirect
	if t.Redirect != "" {
		return t.Redirect, nil
	}
	return "/", nil
}

func safeNext(s string) string {
	if s == "" {
		return ""
	}
	// must start with "/" but NOT "//" (which is protocol-relative)
	if len(s) < 1 || s[0] != '/' {
		return ""
	}
	if len(s) >= 2 && s[1] == '/' {
		return ""
	}
	// reject \, which some user-agents treat as / on Windows paths
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\\' {
			return ""
		}
	}
	return s
}

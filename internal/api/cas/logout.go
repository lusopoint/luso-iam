package cas

import (
	"net/http"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/audit"
)

// logout handles GET /cas/logout
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	var actor pgtype.UUID
	if sess, err := h.sessions.Get(r.Context(), r); err == nil {
		actor = sess.UserID
	}

	_ = h.sessions.Destroy(r.Context(), w, r)

	if h.audit != nil && actor.Valid {
		h.audit.Log(r.Context(), audit.FromRequest(r, audit.Event{
			Type:  audit.EventLogout,
			Actor: &actor,
		}))
	}
	http.Redirect(w, r, h.logoutDestination(r), http.StatusFound)
}

// logoutDestination is where to send the browser after sign-out: the
// service= (or url=) given, but only when it is a registered CAS service or
// an allowed proxy origin, so a trusted sign-out link can't land on any
// site (an open redirect). Anything else goes to the sign-in page
func (h *Handler) logoutDestination(r *http.Request) string {
	dest := r.URL.Query().Get("service")
	if dest == "" {
		dest = r.URL.Query().Get("url")
	}
	if dest == "" {
		return "/cas/login"
	}
	if _, err := h.cas.ResolveService(r.Context(), dest); err == nil {
		return dest
	}
	if safe := h.safeRedirect(dest); safe != "" {
		return safe
	}
	return "/cas/login"
}

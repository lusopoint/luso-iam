package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/lusopoint/lusoiam/internal/audit"
	"github.com/lusopoint/lusoiam/internal/auth/session"
	"github.com/lusopoint/lusoiam/internal/crypto"
	"github.com/lusopoint/lusoiam/internal/store/postgres"
	"github.com/lusopoint/lusoiam/internal/store/postgrestest"
)

// sharedStore is provisioned once in TestMain and reused by every test in this file
var sharedStore *postgres.Store

func TestMain(m *testing.M) {
	postgrestest.Main(m, "iam_test_admin", func(s *postgres.Store) { sharedStore = s })
}

const testBaseURL = "https://iam.example.com"

var (
	seq    int64
	signer = crypto.NewCookieSigner("admin-test-secret-0123456789abcdef")
)

func newMux(t *testing.T) *http.ServeMux {
	t.Helper()
	if sharedStore == nil {
		t.Skip("postgres not reachable (try `make compose-dev-up`)")
	}
	h := New(Config{
		Store:    sharedStore,
		Sessions: session.New(session.Config{Store: sharedStore, Signer: signer}),
		Audit:    audit.New(sharedStore),
		BaseURL:  testBaseURL,
	})
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

func newUser(t *testing.T, admin bool) *postgres.User {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("user-%d-%d@example.com", time.Now().UnixNano(), atomic.AddInt64(&seq, 1))
	u, err := sharedStore.CreateUser(ctx, postgres.CreateUserParams{Email: &email})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if admin {
		yes := true
		if u, err = sharedStore.UpdateUser(ctx, postgres.UpdateUserParams{ID: u.ID, IsAdmin: &yes}); err != nil {
			t.Fatalf("make admin: %v", err)
		}
	}
	return u
}

func newSession(t *testing.T, userID pgtype.UUID) *postgres.Session {
	t.Helper()
	s, err := sharedStore.CreateSession(context.Background(), postgres.CreateSessionParams{
		UserID:    userID,
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return s
}

func isActive(t *testing.T, s *postgres.Session) bool {
	t.Helper()
	_, err := sharedStore.GetActiveSession(context.Background(), s.ID)
	return err == nil
}

// patchUser sends PATCH /admin/v1/users/{id} as the given admin session
func patchUser(t *testing.T, mux *http.ServeMux, admin *postgres.Session, target *postgres.User, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPatch, "/admin/v1/users/"+uuidString(target.ID), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", testBaseURL)
	req.AddCookie(&http.Cookie{Name: session.CookieName, Value: signer.Sign(uuidString(admin.ID))})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// disabling a user from the edit form must end their access like the lock
// action does, or their live session keeps signing them in to every app
func TestUpdateUser_DisablingRevokesSessions(t *testing.T) {
	mux := newMux(t)
	adminSess := newSession(t, newUser(t, true).ID)
	target := newUser(t, false)
	targetSess := newSession(t, target.ID)

	rec := patchUser(t, mux, adminSess, target, `{"status":"disabled"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if isActive(t, targetSess) {
		t.Error("the disabled user's session is still active")
	}
	if !isActive(t, adminSess) {
		t.Error("the admin's own session was revoked")
	}
}

func TestUpdateUser_OtherChangesKeepSessions(t *testing.T) {
	mux := newMux(t)
	adminSess := newSession(t, newUser(t, true).ID)
	target := newUser(t, false)
	targetSess := newSession(t, target.ID)

	for _, body := range []string{`{"display_name":"Renamed"}`, `{"status":"active"}`} {
		rec := patchUser(t, mux, adminSess, target, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (body: %s)", body, rec.Code, rec.Body.String())
		}
		if !isActive(t, targetSess) {
			t.Fatalf("%s: the user's session was revoked", body)
		}
	}
}

// resetPassword sends POST /admin/v1/users/{id}/password as the given admin session
func resetPassword(t *testing.T, mux *http.ServeMux, admin *postgres.Session, target *postgres.User) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/admin/v1/users/"+uuidString(target.ID)+"/password",
		strings.NewReader(`{"new_password":"a brand new long password"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", testBaseURL)
	req.AddCookie(&http.Cookie{Name: session.CookieName, Value: signer.Sign(uuidString(admin.ID))})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestResetUserPassword_RevokesSessions(t *testing.T) {
	mux := newMux(t)
	adminSess := newSession(t, newUser(t, true).ID)
	target := newUser(t, false)
	targetSess := newSession(t, target.ID)

	rec := resetPassword(t, mux, adminSess, target)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", rec.Code, rec.Body.String())
	}
	if isActive(t, targetSess) {
		t.Error("the user's session is still active after the reset")
	}
}

func TestResetUserPassword_ReportsFailedRevocation(t *testing.T) {
	mux := newMux(t)
	adminSess := newSession(t, newUser(t, true).ID)
	target := newUser(t, false)
	targetSess := newSession(t, target.ID)
	postgrestest.FailUpdates(t, sharedStore, "sessions", target.ID)

	rec := resetPassword(t, mux, adminSess, target)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"code":"sessions_not_revoked"`) {
		t.Fatalf("status = %d body = %s, want 500 sessions_not_revoked", rec.Code, rec.Body.String())
	}
	if !isActive(t, targetSess) {
		t.Fatal("the injected failure did not stop the revocation, the test proves nothing")
	}
}

// adminRequest sends method path with body as the given admin session
func adminRequest(t *testing.T, mux *http.ServeMux, admin *postgres.Session, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", testBaseURL)
	req.AddCookie(&http.Cookie{Name: session.CookieName, Value: signer.Sign(uuidString(admin.ID))})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// disabling, locking and deleting a user sign them out in the same
// transaction: when the sign-out fails nothing changes, the admin gets an
// error, and the same request works once the failure is gone. A user can
// never end up disabled with sessions that work again once reactivated
func TestEndingAccess_IsAllOrNothing(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		path       func(target *postgres.User) string
		body       string
		wantStatus int
	}{
		{"disable", http.MethodPatch, func(u *postgres.User) string { return "/admin/v1/users/" + uuidString(u.ID) }, `{"status":"disabled"}`, http.StatusOK},
		{"lock", http.MethodPost, func(u *postgres.User) string { return "/admin/v1/users/" + uuidString(u.ID) + "/lock" }, ``, http.StatusOK},
		{"delete", http.MethodDelete, func(u *postgres.User) string { return "/admin/v1/users/" + uuidString(u.ID) }, ``, http.StatusNoContent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := newMux(t)
			adminSess := newSession(t, newUser(t, true).ID)
			target := newUser(t, false)
			targetSess := newSession(t, target.ID)

			t.Run("sign-out fails", func(t *testing.T) {
				postgrestest.FailUpdates(t, sharedStore, "sessions", target.ID)
				rec := adminRequest(t, mux, adminSess, tc.method, tc.path(target), tc.body)
				if rec.Code != http.StatusInternalServerError {
					t.Fatalf("status = %d, want 500 (body: %s)", rec.Code, rec.Body.String())
				}
				if !isActive(t, targetSess) {
					t.Fatal("the injected failure did not stop the sign-out, the test proves nothing")
				}
				u, err := sharedStore.GetUserByID(context.Background(), target.ID)
				if err != nil {
					t.Fatalf("the user is gone although the request failed: %v", err)
				}
				if u.Status != "active" {
					t.Errorf("status = %q although the request failed, want active", u.Status)
				}
			})

			// the failure is removed when the subtest ends, the same request now works
			rec := adminRequest(t, mux, adminSess, tc.method, tc.path(target), tc.body)
			if rec.Code != tc.wantStatus {
				t.Fatalf("retry: status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if isActive(t, targetSess) {
				t.Error("the user's session is still active after the retry")
			}
		})
	}
}

// the status values are the ones the users table allows (active, locked,
// disabled): anything else is a 400, never a database error (500)
func TestUpdateUser_StatusValues(t *testing.T) {
	mux := newMux(t)
	adminSess := newSession(t, newUser(t, true).ID)

	for _, c := range []struct {
		body string
		want int
	}{
		{`{"status":"locked"}`, http.StatusOK},
		{`{"status":"disabled"}`, http.StatusOK},
		{`{"status":"active"}`, http.StatusOK},
		{`{"status":"pending"}`, http.StatusBadRequest},
		{`{"status":"banana"}`, http.StatusBadRequest},
	} {
		rec := patchUser(t, mux, adminSess, newUser(t, false), c.body)
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d (body: %s)", c.body, rec.Code, c.want, rec.Body.String())
		}
	}
}

// an admin can't lock or disable their own account, they'd be shut out
func TestUpdateUser_CannotLockOrDisableSelf(t *testing.T) {
	mux := newMux(t)
	admin := newUser(t, true)
	adminSess := newSession(t, admin.ID)

	for _, status := range []string{"locked", "disabled"} {
		rec := patchUser(t, mux, adminSess, admin, `{"status":"`+status+`"}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "self_disable") {
			t.Errorf("%s: status = %d (body: %s), want 400 self_disable", status, rec.Code, rec.Body.String())
		}
	}
}

// the lock action sets the status the UI's "Locked" filter looks for
func TestLockUser_SetsLockedStatus(t *testing.T) {
	mux := newMux(t)
	adminSess := newSession(t, newUser(t, true).ID)
	target := newUser(t, false)

	for _, step := range []struct{ action, want string }{{"lock", "locked"}, {"unlock", "active"}} {
		rec := adminRequest(t, mux, adminSess, http.MethodPost, "/admin/v1/users/"+uuidString(target.ID)+"/"+step.action, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (body: %s)", step.action, rec.Code, rec.Body.String())
		}
		u, err := sharedStore.GetUserByID(context.Background(), target.ID)
		if err != nil {
			t.Fatalf("load user: %v", err)
		}
		if u.Status != step.want {
			t.Errorf("after %s: user status = %q, want %q", step.action, u.Status, step.want)
		}
	}
}

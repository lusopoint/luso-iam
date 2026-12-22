package mfa

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// guard against the bug that shipped
func TestRenderedTemplateNamesResolve(t *testing.T) {
	for _, name := range []string{"challenge.html", "backup.html", "backup_codes.html", "enroll.html", "totp_enroll.html"} {
		if _, ok := templates[name]; !ok {
			t.Errorf("handler renders %q but no such template was parsed", name)
		}
	}
}

// every form that removes something must ask first: it needs data-confirm, and
// the page must load the script that shows the question
func TestEnrollPage_ConfirmsDestructiveActions(t *testing.T) {
	rec := httptest.NewRecorder()
	renderTemplate(rec, "enroll.html", http.StatusOK, enrollData{
		TOTPMethods:     []methodView{{ID: "totp-1"}},
		WebAuthnMethods: []methodView{{ID: "key-1"}},
		WebAuthnEnabled: true,
		HasBackupCodes:  true,
	})
	body := rec.Body.String()

	if regexp.MustCompile(`(?i)\son[a-z]+=`).MatchString(body) {
		t.Error("the page has an inline event handler, which the CSP blocks")
	}
	for _, action := range []string{`/mfa/methods/totp-1/delete`, `/mfa/methods/key-1/delete`, `/mfa/enroll/backup`} {
		form := regexp.MustCompile(`<form[^>]*action="` + regexp.QuoteMeta(action) + `"[^>]*>`).FindString(body)
		if !strings.Contains(form, "data-confirm=") {
			t.Errorf("the form posting to %s asks no confirmation: %s", action, form)
		}
	}
	if !strings.Contains(body, `<script src="/static/confirm-submit.js"></script>`) {
		t.Error("the page doesn't load /static/confirm-submit.js")
	}
}

// without backup codes there is nothing to replace, so nothing to ask
func TestEnrollPage_FirstBackupCodesNeedNoConfirmation(t *testing.T) {
	rec := httptest.NewRecorder()
	renderTemplate(rec, "enroll.html", http.StatusOK, enrollData{})
	form := regexp.MustCompile(`<form[^>]*action="/mfa/enroll/backup"[^>]*>`).FindString(rec.Body.String())
	if form == "" {
		t.Fatal("the backup codes form is missing")
	}
	if strings.Contains(form, "data-confirm") {
		t.Errorf("generating the first backup codes asks for confirmation: %s", form)
	}
}

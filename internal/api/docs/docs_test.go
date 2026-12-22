package docs

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func get(t *testing.T, enabled bool) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	New(Config{Enabled: enabled}).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/docs", nil))
	return rec
}

func TestServe_DisabledIsNotFound(t *testing.T) {
	if rec := get(t, false); rec.Code != http.StatusNotFound {
		t.Errorf("GET /docs = %d, want 404 when the docs are off", rec.Code)
	}
}

// a template error can cut the page but still return 200, so check the end
func TestServe_RendersTheWholePage(t *testing.T) {
	rec := get(t, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /docs = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "</html>") {
		t.Error("the page is cut off before </html>")
	}
}

var (
	idAttr   = regexp.MustCompile(`\sid="([^"]*)"`)
	pageAttr = regexp.MustCompile(`<section class="page[^"]*" id="([^"]*)"`)
	hashHref = regexp.MustCompile(`href="#([^"]*)"`)
)

func matches(re *regexp.Regexp, body string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestPage_EveryLinkHasOneTarget(t *testing.T) {
	body := get(t, true).Body.String()

	seen := map[string]int{}
	for _, id := range matches(idAttr, body) {
		seen[id]++
	}
	for id, n := range seen {
		if id == "" || n > 1 {
			t.Errorf("id %q is used %d times", id, n)
		}
	}
	for _, id := range matches(hashHref, body) {
		if seen[id] == 0 {
			t.Errorf("a link points to #%s, which is not on the page", id)
		}
	}
}

// the sections must be in the same order as the menu
func TestPage_SectionsMatchTheNavigation(t *testing.T) {
	want := []string{"home"}
	for _, g := range navGroups() {
		for _, p := range g.Pages {
			want = append(want, p.ID)
		}
	}
	got := matches(pageAttr, get(t, true).Body.String())
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("sections = %v\nnavigation = %v", got, want)
	}
}

// links to the docs that people may have saved
func TestPage_KeepsOldAnchors(t *testing.T) {
	body := get(t, true).Body.String()
	for _, id := range []string{
		"introduction", "installation", "development", "database", "scripts",
		"environment", "contribution", "production", "api", "csrf", "cas",
		"oidc", "mfa", "federation", "systems", "security", "operations",
		// docs.js adds api- to the old links
		"api-admin-api", "api-self-service", "api-health-discovery",
	} {
		if !strings.Contains(body, ` id="`+id+`"`) {
			t.Errorf("#%s no longer exists", id)
		}
	}
}

// the CSP blocks inline scripts and styles
func TestPage_HasNothingTheCSPBlocks(t *testing.T) {
	body := get(t, true).Body.String()
	if n, src := strings.Count(body, "<script"), strings.Count(body, `<script src="/static/`); n != src {
		t.Errorf("%d of %d scripts are inline", n-src, n)
	}
	inline := regexp.MustCompile(`<style|<[a-z][^>]*\s(?:style|on[a-z]+)=`)
	if m := inline.FindString(body); m != "" {
		t.Errorf("found %q, which the CSP blocks", m)
	}
}

var route = regexp.MustCompile(`"(GET|POST|PUT|PATCH|DELETE)\s+(/[^"\s]*)"`)

// the docs must list every route of the server, and no other
func TestAPIReference_MatchesTheRoutes(t *testing.T) {
	registered := map[string]bool{}
	for _, dir := range []string{"account", "admin", "cas", "docs", "federation", "health", "mfa", "oidc", "passwordreset", "proxy", "signup", "spa"} {
		files, err := os.ReadDir("../" + dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
				continue
			}
			src, err := os.ReadFile("../" + dir + "/" + f.Name())
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range route.FindAllStringSubmatch(string(src), -1) {
				registered[m[1]+" "+strings.TrimSuffix(m[2], "{$}")] = true
			}
		}
	}
	// part of the web app under /account/
	registered["GET /account/admin"] = true

	documented := map[string]bool{}
	for _, g := range apiGroups() {
		for _, e := range g.Items {
			key := e.Method + " " + e.Path
			documented[key] = true
			if !registered[key] {
				t.Errorf("%s is documented, but no handler registers it", key)
			}
		}
	}
	for key := range registered {
		if !documented[key] {
			t.Errorf("%s is registered, but not documented", key)
		}
	}
}

var envName = regexp.MustCompile(`"([A-Z][A-Z0-9_]+)"`)

// the docs must list every setting of the server, and no other
func TestSettings_MatchTheConfig(t *testing.T) {
	src, err := os.ReadFile("../../config/config.go")
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, m := range envName.FindAllStringSubmatch(string(src), -1) {
		read[m[1]] = true
	}
	documented := map[string]bool{}
	for _, g := range envGroups() {
		for _, v := range g.Vars {
			documented[v.Name] = true
			// used by the Docker entrypoint, not by the server
			if strings.HasPrefix(v.Name, "ADMIN_") {
				continue
			}
			// the config only contains the last part of OIDC_<SLUG>_ISSUER
			if name := strings.TrimPrefix(v.Name, "OIDC_<SLUG>_"); !read[name] {
				t.Errorf("%s is documented, but the config does not read it", v.Name)
			}
		}
	}
	for name := range read {
		if name != "OIDC_" && !documented[name] && !documented["OIDC_<SLUG>_"+name] {
			t.Errorf("the config reads %s, which is not documented", name)
		}
	}
}

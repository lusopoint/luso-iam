package spa

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// testMux serves files the way production does: through fs.Sub of a
// "dist" directory, like distRoot over the embedded web/dist. A bare MapFS
// is not enough, fs.Sub answers invalid names such as "admin/" with
// ErrInvalid where MapFS says ErrNotExist
func testMux(files fstest.MapFS) *http.ServeMux {
	dist := fstest.MapFS{}
	for name, f := range files {
		dist["dist/"+name] = f
	}
	mux := http.NewServeMux()
	register(mux, mustSub(dist, "dist"))
	return mux
}

var builtDist = fstest.MapFS{
	"index.html":           {Data: []byte("app shell")},
	"assets/app-abc.js":    {Data: []byte("console.log(1)")},
	"manifest.webmanifest": {Data: []byte("{}")},
	"sw.js":                {Data: []byte("// new worker")},
}

func get(t *testing.T, mux *http.ServeMux, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestRegister(t *testing.T) {
	t.Parallel()
	mux := testMux(builtDist)

	cases := []struct {
		name       string
		path       string
		wantStatus int
		wantBody   string // substring, empty to skip
		wantCache  string // empty to skip
		wantType   string // empty to skip
	}{
		{"root", "/account/", http.StatusOK, "app shell", "no-store", ""},
		{"account route", "/account/devices", http.StatusOK, "app shell", "no-store", ""},
		{"admin route", "/account/admin/users/123", http.StatusOK, "app shell", "no-store", ""},
		// trailing slashes are not valid fs paths: still client routes
		{"admin root", "/account/admin/", http.StatusOK, "app shell", "no-store", ""},
		{"route with trailing slash", "/account/devices/", http.StatusOK, "app shell", "no-store", ""},
		{"assets directory", "/account/assets/", http.StatusOK, "app shell", "no-store", ""},
		{"asset", "/account/assets/app-abc.js", http.StatusOK, "console.log", "immutable", ""},
		{"service worker", "/account/sw.js", http.StatusOK, "new worker", "no-store", ""},
		{"manifest", "/account/manifest.webmanifest", http.StatusOK, "{}", "no-store", "application/manifest+json"},
		{"missing asset", "/account/assets/gone.js", http.StatusNotFound, "", "", ""},
		{"unknown api", "/account/v1/nope", http.StatusNotFound, `"code":"not_found"`, "", "application/json"},
		{"api root", "/account/v1", http.StatusNotFound, `"code":"not_found"`, "", "application/json"},
		{"api root with slash", "/account/v1/", http.StatusNotFound, `"code":"not_found"`, "", "application/json"},
		{"route that only starts like the api", "/account/v1x", http.StatusOK, "app shell", "no-store", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := get(t, mux, tc.path)
			if rec.Code != tc.wantStatus {
				t.Fatalf("GET %s: status = %d, want %d", tc.path, rec.Code, tc.wantStatus)
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("GET %s: body %q does not contain %q", tc.path, rec.Body.String(), tc.wantBody)
			}
			if tc.wantCache != "" && !strings.Contains(rec.Header().Get("Cache-Control"), tc.wantCache) {
				t.Errorf("GET %s: Cache-Control = %q, want it to contain %q", tc.path, rec.Header().Get("Cache-Control"), tc.wantCache)
			}
			if tc.wantType != "" && rec.Header().Get("Content-Type") != tc.wantType {
				t.Errorf("GET %s: Content-Type = %q, want %q", tc.path, rec.Header().Get("Content-Type"), tc.wantType)
			}
		})
	}
}

func TestRegister_RedirectsWithoutSlash(t *testing.T) {
	t.Parallel()
	rec := get(t, testMux(builtDist), "/account")
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/account/" {
		t.Errorf("GET /account: %d %q, want 301 /account/", rec.Code, rec.Header().Get("Location"))
	}
}

// a binary built without `make web-build` says so instead of panicking or
// serving an empty page
func TestRegister_NotBuilt(t *testing.T) {
	t.Parallel()
	rec := get(t, testMux(fstest.MapFS{}), "/account/")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "make web-build") {
		t.Errorf("body %q does not explain how to build the UI", rec.Body.String())
	}
}

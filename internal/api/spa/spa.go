package spa

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"

	"github.com/lusopoint/lusoiam/web"
)

// distRoot is the sub-filesystem rooted at the embedded "dist" dir, so
// we can serve files at their natural paths (index.html, assets/...)
var distRoot fs.FS = mustSub(web.DistFS, "dist")

func mustSub(f fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

// appPrefix is where the react app lives, it matches the Vite base and the
// pwa scope (web/vite.config.ts)
// the JSON APIs stay where they are (/account/v1, /admin/v1)
// they are registered by their own packages
const appPrefix = "/account/"

// Register attaches the react app built from web/ to mux
func Register(mux *http.ServeMux) {
	register(mux, distRoot)
}

func register(mux *http.ServeMux, dist fs.FS) {
	mux.Handle("GET "+appPrefix, &handler{fs: dist})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, appPrefix, http.StatusMovedPermanently)
	})
}

// handler serves the app, its static files, and index.html for every
// client route (/account/devices, /account/admin/users/123, ...)
type handler struct {
	fs fs.FS
}

const index = "index.html"

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// unknown API routes under the app's prefix answer JSON, never the HTML shell
	if r.URL.Path == appPrefix+"v1" || strings.HasPrefix(r.URL.Path, appPrefix+"v1/") {
		writeNotFoundJSON(w)
		return
	}

	relPath := strings.TrimPrefix(r.URL.Path, appPrefix)
	if relPath == "" {
		relPath = index
	}

	// only names that can be files are looked up
	if fs.ValidPath(relPath) {
		f, err := h.fs.Open(relPath)
		if err == nil {
			defer f.Close()
			info, statErr := f.Stat()
			if statErr == nil && !info.IsDir() {
				setCacheHeaders(w, relPath)
				if strings.HasSuffix(relPath, ".webmanifest") {
					w.Header().Set("Content-Type", "application/manifest+json")
				}
				http.ServeFileFS(w, r, h.fs, relPath)
				return
			}
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Error("spa: open file", "path", relPath, "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}

	if isAssetPath(relPath) {
		http.NotFound(w, r)
		return
	}

	// the entry is missing when the server was built without `make web-build`
	if _, err := fs.Stat(h.fs, index); err != nil {
		http.Error(w, "web UI not built, run `make web-build`", http.StatusNotFound)
		return
	}
	setCacheHeaders(w, index)
	http.ServeFileFS(w, r, h.fs, index)
}

func writeNotFoundJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"type":"about:blank","title":"Not Found","status":404,"code":"not_found"}`))
}

// isAssetPath reports whether p looks like a file request (has an
// extension that isn't an SPA route segment). We deliberately keep this
// list short: the common cases are JS, CSS, fonts, images, and source maps
func isAssetPath(p string) bool {
	dot := strings.LastIndexByte(p, '.')
	if dot < 0 {
		return false
	}
	ext := strings.ToLower(p[dot:])
	switch ext {
	case ".js", ".mjs", ".css", ".map",
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
		".woff", ".woff2", ".ttf", ".otf", ".eot",
		".json", ".txt", ".webmanifest":
		return true
	}
	return false
}

// setCacheHeaders applies a long max-age to fingerprinted assets (path
// segment "assets/") and no-store for the SPA shell. Vite emits hashed
// filenames under /assets/ so they can safely be cached forever
func setCacheHeaders(w http.ResponseWriter, relPath string) {
	if strings.HasPrefix(relPath, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
}

package serve

import (
	"embed"
	"fmt"
	"net/http"

	"github.com/r3oof-900/darb/internal/rules/catalog"
	"github.com/r3oof-900/darb/internal/version"
)

// web holds every asset the page loads: nothing comes from another server
// (no CDN, no web fonts).
//
//go:embed web
var web embed.FS

// assets: the files the page is made of, and their types.
func assets() map[string]string {
	return map[string]string{
		"index.html": "text/html; charset=utf-8",
		"app.js":     "text/javascript; charset=utf-8",
		"app.css":    "text/css; charset=utf-8",
	}
}

// routes: the page, the session exchange, and the API (every API route but
// the exchange behind a session).
func (s *Server) routes() (http.Handler, error) {
	mux := http.NewServeMux()
	for name, typ := range assets() {
		data, err := web.ReadFile("web/" + name)
		if err != nil {
			return nil, fmt.Errorf("serve: asset %s: %w", name, err)
		}
		pattern := "GET /" + name
		if name == "index.html" {
			pattern = "GET /{$}"
		}
		mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", typ)
			_, _ = w.Write(data)
		})
	}
	mux.HandleFunc("POST /api/v1/session", s.exchangeToken)
	mux.HandleFunc("GET /api/v1/status", s.authed(s.status))
	return mux, nil
}

// status: GET /api/v1/status, what this build is (the sources come with
// the scans, PR 8.2).
func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	v := version.Get()
	writeJSON(w, http.StatusOK, map[string]string{
		"version": v.Version, "commit": v.Commit, "rule_catalog": catalog.Version,
	})
}

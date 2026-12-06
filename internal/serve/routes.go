package serve

import (
	"embed"
	"fmt"
	"net/http"

	"github.com/r3oof-900/darb/internal/rules/catalog"
	"github.com/r3oof-900/darb/internal/version"
	"github.com/r3oof-900/darb/pkg/schema"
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
	mux.HandleFunc("GET /api/v1/findings", s.authed(s.findings))
	mux.HandleFunc("GET /api/v1/paths", s.authed(s.paths))
	mux.HandleFunc("GET /api/v1/graph", s.authed(s.graph))
	mux.HandleFunc("GET /api/v1/fixes", s.authed(s.fixes))
	return mux, nil
}

// statusBody is GET /api/v1/status: what this build is, and whether a scan
// is loaded (its findings by severity). The sources of a live scan come
// with PR 8.3.
type statusBody struct {
	Version     string          `json:"version"`
	Commit      string          `json:"commit"`
	RuleCatalog string          `json:"rule_catalog"`
	Scan        *schema.Summary `json:"scan"`
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	v := version.Get()
	body := statusBody{Version: v.Version, Commit: v.Commit, RuleCatalog: catalog.Version}
	if s.rep != nil {
		body.Scan = &s.rep.Summary
	}
	writeJSON(w, http.StatusOK, body)
}

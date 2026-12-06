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
	mux.HandleFunc("GET /api/v1/sources", s.authed(s.sources))
	mux.HandleFunc("POST /api/v1/scans", s.authed(s.startScan))
	mux.HandleFunc("POST /api/v1/scans/{id}/cancel", s.authed(s.cancelScan))
	mux.HandleFunc("GET /api/v1/scans/{id}/events", s.authed(s.scanEvents))
	return mux, nil
}

// statusBody is GET /api/v1/status: what this build is, whether a scan
// is loaded (its findings by severity), whether live scans are available,
// and the last live scan (its id and state), so a page that reloads
// finds a running scan again.
type statusBody struct {
	Version     string          `json:"version"`
	Commit      string          `json:"commit"`
	RuleCatalog string          `json:"rule_catalog"`
	Scan        *schema.Summary `json:"scan"`
	LiveScans   bool            `json:"live_scans"`
	LiveScan    *liveScanBody   `json:"live_scan"`
}

type liveScanBody struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	v := version.Get()
	body := statusBody{Version: v.Version, Commit: v.Commit, RuleCatalog: catalog.Version, LiveScans: s.scanner != nil}
	if rep := s.rep.Load(); rep != nil {
		body.Scan = &rep.Summary
	}
	s.scans.mu.Lock()
	if cur := s.scans.current; cur != nil {
		body.LiveScan = &liveScanBody{ID: cur.id, State: cur.state}
	}
	s.scans.mu.Unlock()
	writeJSON(w, http.StatusOK, body)
}

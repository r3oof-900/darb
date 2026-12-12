package serve

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/r3oof-900/darb/internal/rules/catalog"
	"github.com/r3oof-900/darb/internal/version"
	"github.com/r3oof-900/darb/pkg/schema"
)

// web holds every asset the page loads: nothing comes from another server
// (no CDN; the fonts are darb's own copies, web/fonts/README.md). The
// fonts' README is documentation and stays out of the binary; their
// licences are served beside them.
//
//go:embed web/*.html web/*.js web/*.css web/js/*.js web/fonts/*/*.woff2 web/fonts/*/*.ttf web/fonts/*/OFL.txt
var web embed.FS

// assetTypes: the content type of each kind of asset.
func assetTypes() map[string]string {
	return map[string]string{
		".html":  "text/html; charset=utf-8",
		".js":    "text/javascript; charset=utf-8",
		".css":   "text/css; charset=utf-8",
		".woff2": "font/woff2",
		".ttf":   "font/ttf",
		".txt":   "text/plain; charset=utf-8",
	}
}

// assets: every embedded file, by its path under web/.
func assets() ([]string, error) {
	var names []string
	err := fs.WalkDir(web, "web", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, strings.TrimPrefix(p, "web/"))
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("serve: assets: %w", err)
	}
	return names, nil
}

// routes: the page, the session exchange, and the API (every API route but
// the exchange behind a session).
func (s *Server) routes() (http.Handler, error) {
	mux := http.NewServeMux()
	names, err := assets()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		typ, ok := assetTypes()[path.Ext(name)]
		if !ok {
			return nil, fmt.Errorf("serve: asset %s: no content type", name)
		}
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
	// The panel has no icon: a browser asks for one anyway, and a 404 here
	// is an error on its console. No content, and nothing to load.
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	s.apiRoutes(mux)
	return mux, nil
}

// apiRoutes: the session exchange, and the API behind a session.
func (s *Server) apiRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/session", s.exchangeToken)
	mux.HandleFunc("GET /api/v1/status", s.authed(s.status))
	mux.HandleFunc("GET /api/v1/findings", s.authed(s.findings))
	mux.HandleFunc("GET /api/v1/paths", s.authed(s.paths))
	mux.HandleFunc("GET /api/v1/graph", s.authed(s.graph))
	mux.HandleFunc("GET /api/v1/findings/{fingerprint}/explanation", s.authed(s.explainTemplate))
	mux.HandleFunc("GET /api/v1/fixes", s.authed(s.fixes))
	mux.HandleFunc("GET /api/v1/fixes/{fingerprint}/remediation", s.authed(s.remediation))
	mux.HandleFunc("POST /api/v1/fixes/{fingerprint}/export/preview", s.authed(s.exportPreview))
	mux.HandleFunc("POST /api/v1/exports", s.authed(s.exportWrite))
	mux.HandleFunc("GET /api/v1/coverage", s.authed(s.coverage))
	mux.HandleFunc("GET /api/v1/sources", s.authed(s.sources))
	mux.HandleFunc("POST /api/v1/scans", s.authed(s.startScan))
	mux.HandleFunc("POST /api/v1/scans/{id}/cancel", s.authed(s.cancelScan))
	mux.HandleFunc("GET /api/v1/scans/{id}/events", s.authed(s.scanEvents))
	mux.HandleFunc("GET /api/v1/fs", s.authed(s.browse))
	mux.HandleFunc("GET /api/v1/rules", s.authed(s.rules))
	mux.HandleFunc("GET /api/v1/doctor", s.authed(s.doctor))
	mux.HandleFunc("GET /api/v1/report", s.authed(s.download))
	mux.HandleFunc("GET /api/v1/history", s.authed(s.historyList))
	mux.HandleFunc("POST /api/v1/history/{id}/select", s.authed(s.historySelect))
	mux.HandleFunc("GET /api/v1/history/{id}/compare", s.authed(s.historyCompare))
	mux.HandleFunc("POST /api/v1/fixes/{fingerprint}/patch", s.authed(s.patchPreview))
	mux.HandleFunc("POST /api/v1/fixes/{fingerprint}/patch/copy", s.authed(s.patchCopy))
	mux.HandleFunc("POST /api/v1/fixes/{fingerprint}/patch/apply", s.authed(s.patchApply))
	mux.HandleFunc("POST /api/v1/snapshots", s.authed(s.startCollect))
	mux.HandleFunc("GET /api/v1/aws/credentials", s.authed(s.awsKeysStatus))
	mux.HandleFunc("POST /api/v1/aws/credentials", s.authed(s.awsKeysSet))
	mux.HandleFunc("DELETE /api/v1/aws/credentials", s.authed(s.awsKeysForget))
	mux.HandleFunc("GET /api/v1/llm", s.authed(s.llmStatus))
	mux.HandleFunc("POST /api/v1/llm/settings", s.authed(s.llmSettings))
	mux.HandleFunc("POST /api/v1/llm/key", s.authed(s.llmKey))
	mux.HandleFunc("DELETE /api/v1/llm/key", s.authed(s.llmForget))
	mux.HandleFunc("POST /api/v1/llm/test", s.authed(s.llmTest))
	mux.HandleFunc("POST /api/v1/llm/previews", s.authed(s.llmPreview))
	mux.HandleFunc("POST /api/v1/llm/explanations", s.authed(s.llmExplain))
}

// statusBody is GET /api/v1/status: what this build is, whether a scan
// is loaded (its findings by severity, its coverage gaps), whether live
// scans are available, and the last live scan (its id and state), so a
// page that reloads finds a running scan again.
type statusBody struct {
	Version     string          `json:"version"`
	Commit      string          `json:"commit"`
	RuleCatalog string          `json:"rule_catalog"`
	Scan        *schema.Summary `json:"scan"`
	// CoverageGaps: the loaded report's coverage gaps (coverage.gaps: what
	// the scan could not read), or null when no scan is loaded.
	CoverageGaps *int `json:"coverage_gaps"`
	// LoadedAt: when this server loaded the report (RFC 3339, UTC): the
	// snapshot at start, a live scan when it finished; null without one.
	LoadedAt  *string       `json:"loaded_at"`
	LiveScans bool          `json:"live_scans"`
	LiveScan  *liveScanBody `json:"live_scan"`
	// ExportDir: darb serve --out (where exported fixes go), or null:
	// exports are off.
	ExportDir *string `json:"export_dir"`
}

type liveScanBody struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	v := version.Get()
	body := statusBody{Version: v.Version, Commit: v.Commit, RuleCatalog: catalog.Version, LiveScans: s.scanner != nil}
	if s.out != nil {
		body.ExportDir = &s.outPath
	}
	if l := s.cur.Load(); l != nil {
		body.Scan = &l.rep.Summary
		gaps := len(l.rep.Coverage.Gaps)
		body.CoverageGaps = &gaps
		at := l.at.Format(time.RFC3339)
		body.LoadedAt = &at
	}
	s.scans.mu.Lock()
	if cur := s.scans.current; cur != nil {
		body.LiveScan = &liveScanBody{ID: cur.id, State: cur.state}
	}
	s.scans.mu.Unlock()
	writeJSON(w, http.StatusOK, body)
}

package serve

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/r3oof-900/darb/internal/export"
	"github.com/r3oof-900/darb/internal/rules/catalog"
	"github.com/r3oof-900/darb/pkg/schema"
)

// Every CLI command from the page (Phase 10.1): each handler calls what
// the command calls (internal/cli implements Tools and Patcher), never a
// second evaluation or remediation.

// Tools are the commands that do not need a scan's analysis.
type Tools interface {
	// Doctor is darb doctor (probeAWS: --probe-aws with the profile;
	// probeK8s: --probe-k8s CONTEXT). It says what exists, never a value.
	Doctor(ctx context.Context, probeAWS bool, profile, probeK8s string) []DoctorCheck
	// WriteReport is darb scan --format F [--lang L]: the same writers.
	WriteReport(w io.Writer, format, lang string, rep *schema.Report) error
	// Compare is darb scan --baseline's comparison of two reports.
	Compare(cur, prev *schema.Report) *Comparison
	// Collect is darb collect-snapshot --out DIR with the request's AWS
	// source, telling feed its progress.
	Collect(ctx context.Context, req *ScanRequest, dir string, feed *Feed) (*Collected, error)
}

// Patcher is the part of a fixer that writes files: darb remediate's
// patch (a copy in --out, or --write).
type Patcher interface {
	// Patch: the finding's verified patch (the diff and each file as it
	// would be), and why remediate --write would refuse it ("" if not).
	Patch(ctx context.Context, fp string) (*FilePatch, error)
	// Apply is remediate --write: refused under the same conditions.
	Apply(ctx context.Context, fp string) ([]string, error)
	// Graph is darb graph --format F of the scan.
	Graph(w io.Writer, format string) error
}

// DoctorCheck is one line of darb doctor.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Comparison is GET /api/v1/history/{id}/compare.
type Comparison struct {
	New       []schema.Finding      `json:"new"`
	Unchanged []schema.Finding      `json:"unchanged"`
	Resolved  []schema.ResolvedItem `json:"resolved"`
}

// Collected is a collect-snapshot run's result.
type Collected struct {
	Accounts []string `json:"accounts"`
	Calls    int      `json:"calls"`
	Failed   int      `json:"failed"`
}

// FilePatch is a finding's patch of the scanned files.
type FilePatch struct {
	Diff  string        `json:"diff"`
	Files []export.File `json:"-"`
	Paths []string      `json:"paths"`
	// Accepted: both verifications passed (remediate's exit 0).
	Accepted bool `json:"accepted"`
	// Refused: why remediate --write would not write it ("" if it would).
	Refused string `json:"refused"`
}

// rulesBody is GET /api/v1/rules: the catalog (darb rules list / show).
type ruleBody struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Rationale string `json:"rationale"`
	// TitleAR and RationaleAR: the same in Arabic (rules.Meta.In).
	TitleAR     string   `json:"title_ar"`
	RationaleAR string   `json:"rationale_ar"`
	Base        int      `json:"base"`
	Techniques  []string `json:"attack_techniques"`
}

func (s *Server) rules(w http.ResponseWriter, _ *http.Request) {
	reg, err := catalog.New()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the rule catalog")
		return
	}
	out := []ruleBody{}
	for _, r := range reg.Rules() {
		m := r.Meta()
		ar := m.In("ar")
		out = append(out, ruleBody{
			ID: m.ID, Version: m.Version, Kind: m.Kind, Title: m.Title, Rationale: m.Rationale,
			TitleAR: ar.Title, RationaleAR: ar.Rationale, Base: m.Base, Techniques: nonNil(m.Techniques),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"catalog": catalog.Version, "rules": out})
}

// doctor is GET /api/v1/doctor[?probe_aws=PROFILE][&probe_k8s=CONTEXT]:
// darb doctor, plus the AI explanation's state and whether AWS keys are
// set for this session (never a value). A probe names one of the
// sources.
func (s *Server) doctor(w http.ResponseWriter, r *http.Request) {
	t, ok := s.scanner.(Tools)
	if !ok {
		failCode(w, http.StatusNotFound, "tools_off", "not available in this server")
		return
	}
	profile, kctx := r.URL.Query().Get("probe_aws"), r.URL.Query().Get("probe_k8s")
	if profile != "" || kctx != "" {
		src, err := s.scanner.Sources()
		if err != nil || (profile != "" && !slices.Contains(src.AWSProfiles, profile)) || (kctx != "" && !slices.Contains(src.K8sContexts, kctx)) {
			fail(w, http.StatusBadRequest, "a probe names one of the profiles or contexts of GET /api/v1/sources")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	checks := t.Doctor(ctx, profile != "", profile, kctx)
	for i := range checks {
		checks[i].Detail = clean(checks[i].Detail)
	}
	d, model, why := s.llm.ready()
	llm := map[string]any{"ready": why == "", "provider": d.provider, "host": d.host, "model": model, "local": d.local}
	if why != "" {
		llm["why"] = why
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"checks": checks, "llm": llm, "aws_keys": s.keys.get(s.sessionID(r), false) != nil,
		"allowed_dirs": len(s.allow), "exports": s.out != nil,
	})
}

// reportFormats and their files.
var reportFiles = map[string]struct{ name, typ string }{
	"html":     {"darb-report.html", "text/html; charset=utf-8"},
	"markdown": {"darb-report.md", "text/markdown; charset=utf-8"},
	"json":     {"darb-report.json", "application/json; charset=utf-8"},
	"sarif":    {"darb-report.sarif", "application/sarif+json"},
	"junit":    {"darb-report.junit.xml", "application/xml"},
	"dot":      {"darb-graph.dot", "text/vnd.graphviz; charset=utf-8"},
	"graph":    {"darb-graph.json", "application/json; charset=utf-8"},
}

// download is GET /api/v1/report?format=F[&lang=en|ar]: the report served,
// written in memory by darb scan's writer, as an attachment. format dot
// and graph are darb graph --format dot and json of the scan.
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	l := s.cur.Load()
	format, lang := r.URL.Query().Get("format"), r.URL.Query().Get("lang")
	file, known := reportFiles[format]
	t, ok := s.scanner.(Tools)
	switch {
	case l == nil:
		failCode(w, http.StatusNotFound, "no_report", "no scan is loaded: run a scan first")
		return
	case !known:
		failCode(w, http.StatusBadRequest, "bad_format", "format is html, markdown, json, sarif, junit, dot or graph")
		return
	case lang != "" && lang != "en" && lang != "ar":
		failCode(w, http.StatusBadRequest, "bad_lang", "lang is en or ar")
		return
	case !ok:
		failCode(w, http.StatusNotFound, "tools_off", "not available in this server")
		return
	}
	var buf bytes.Buffer
	var err error
	if format == "dot" || format == "graph" {
		p, isPatcher := l.fix.(Patcher)
		if !isPatcher {
			failCode(w, http.StatusNotFound, "no_graph", "this scan has no access graph to write")
			return
		}
		err = p.Graph(&buf, map[string]string{"dot": "dot", "graph": "json"}[format])
	} else {
		err = t.WriteReport(&buf, format, lang, l.rep)
	}
	if err != nil {
		failCode(w, http.StatusInternalServerError, "write_failed", clean(err.Error()))
		return
	}
	w.Header().Set("Content-Type", file.typ)
	w.Header().Set("Content-Disposition", `attachment; filename="`+file.name+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

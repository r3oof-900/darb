package serve

import (
	"net/http"

	"github.com/r3oof-900/darb/pkg/schema"
)

// TemplateExplainer is the scanner that explains a finding without a
// model: darb explain FINGERPRINT without --llm, in lang (en or ar).
type TemplateExplainer interface {
	ExplainTemplate(r *schema.Report, fingerprint, lang string) (*schema.Explanation, error)
}

// explainTemplate is GET /api/v1/findings/{fingerprint}/explanation?lang=L:
// the template explanation of one finding of the served report (which
// stays as it is).
func (s *Server) explainTemplate(w http.ResponseWriter, r *http.Request) {
	x, ok := s.scanner.(TemplateExplainer)
	if !ok {
		failCode(w, http.StatusNotFound, "tools_off", "not available in this server")
		return
	}
	lang := r.URL.Query().Get("lang")
	if lang != "" && lang != "en" && lang != "ar" {
		failCode(w, http.StatusBadRequest, "bad_lang", "lang is en or ar")
		return
	}
	rep := s.report(w)
	if rep == nil {
		return
	}
	fp := r.PathValue("fingerprint")
	found := false
	for i := range rep.Findings {
		if rep.Findings[i].Fingerprint == fp {
			found = true
			break
		}
	}
	if !found {
		failCode(w, http.StatusNotFound, "no_finding", "no finding has this fingerprint")
		return
	}
	e, err := x.ExplainTemplate(rep, fp, lang)
	if err != nil {
		failCode(w, http.StatusInternalServerError, "explain_failed", clean(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, e)
}

package serve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/r3oof-900/darb/internal/llm"
	"github.com/r3oof-900/darb/internal/llm/pseudonymize"
	"github.com/r3oof-900/darb/internal/redact"
	"github.com/r3oof-900/darb/pkg/schema"
)

// The sending half of the AI explanation (llm.go): the connection test,
// the preview of exactly what would be sent, and the explanation, sent
// only with this session's consent for the destination.

// testRequest: what "Test connection" sends: no report data.
func testRequest() llm.ExplainRequest {
	return llm.ExplainRequest{Kind: llm.KindSummary, Findings: []llm.Evidence{{
		Rule: "DARB-TEST-000", Title: "Connection test: no report data", Severity: "info", Status: "confirmed",
	}}}
}

type testBody struct {
	OK     bool   `json:"ok"`
	Model  string `json:"model"`
	Reason string `json:"reason,omitempty"`
}

// llmTest: POST /api/v1/llm/test sends a fixed request with no report data
// and says whether an answer came back.
func (s *Server) llmTest(w http.ResponseWriter, r *http.Request) {
	p, _, why := s.llm.explainer()
	if why != "" {
		failCode(w, http.StatusConflict, why, "the AI explanation is not set up")
		return
	}
	model := p.Model()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(llmTestTimeout + 5*time.Second))
	ctx, cancel := context.WithTimeout(r.Context(), llmTestTimeout)
	defer cancel()
	got, err := p.Explain(ctx, testRequest())
	if err == nil && strings.TrimSpace(got.Summary) == "" {
		err = errors.New("the answer is empty")
	}
	if err != nil {
		writeJSON(w, http.StatusOK, testBody{Model: model, Reason: s.llm.scrub(err.Error())})
		return
	}
	writeJSON(w, http.StatusOK, testBody{OK: true, Model: model})
}

// scrub: an error's text, without any key this server holds.
func (l *llmState) scrub(msg string) string {
	l.mu.Lock()
	keys := []string{l.key}
	for _, e := range l.conf.EnvKeys {
		keys = append(keys, e.Value)
	}
	l.mu.Unlock()
	for _, k := range keys {
		if k != "" {
			msg = strings.ReplaceAll(msg, k, "[key]")
		}
	}
	return redact.Redact(msg)
}

type previewIn struct {
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	Lang        string `json:"lang"`
}

// llmPreviewBody: what would be sent, to whom; consented says whether this
// session agreed to send to this destination already.
type llmPreviewBody struct {
	ID        string `json:"id"`
	Provider  string `json:"provider"`
	Host      string `json:"host"`
	Local     bool   `json:"local"`
	Model     string `json:"model"`
	Consented bool   `json:"consented"`
	// RedactedIdentifiers: identifiers are tokens in Payload.
	RedactedIdentifiers bool `json:"redacted_identifiers"`
	// Payload is the evidence exactly as it is sent (JSON).
	Payload string `json:"payload"`
}

// llmPreview: POST /api/v1/llm/previews {"kind": "finding"|"summary",
// "fingerprint": "...", "lang": "en"|"ar"} prepares a request (redacted,
// identifiers as tokens when set) and keeps it to send.
func (s *Server) llmPreview(w http.ResponseWriter, r *http.Request) {
	var in previewIn
	if !decodeStrict(r, &in) || (in.Kind != llm.KindFinding && in.Kind != llm.KindSummary) || !slices.Contains(llm.Languages(), in.Lang) {
		fail(w, http.StatusBadRequest, `the body is {"kind": "finding"|"summary", "fingerprint": "...", "lang": "en"|"ar"}`)
		return
	}
	rep := s.report(w)
	if rep == nil {
		return
	}
	req := llm.ExplainRequest{Kind: in.Kind, Language: in.Lang}
	if in.Kind == llm.KindFinding {
		f := findingOf(rep, in.Fingerprint)
		if f == nil {
			failCode(w, http.StatusNotFound, LLMNoFinding, "no finding has this fingerprint")
			return
		}
		req.Findings = []llm.Evidence{llm.EvidenceOf(f)}
	} else {
		for i := range rep.Findings {
			req.Findings = append(req.Findings, llm.EvidenceOf(&rep.Findings[i]))
		}
	}
	d, model, why := s.llm.ready()
	if why != "" {
		failCode(w, http.StatusConflict, why, "the AI explanation is not set up: see Settings")
		return
	}
	body, err := s.llm.keep(s.sessionID(r), req, d, model, s.now())
	if err != nil {
		fail(w, http.StatusInternalServerError, "the request could not be prepared")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func findingOf(rep *schema.Report, fp string) *schema.Finding {
	for i := range rep.Findings {
		if fp != "" && rep.Findings[i].Fingerprint == fp {
			return &rep.Findings[i]
		}
	}
	return nil
}

// keep prepares req for d and keeps it, for this session, to send.
func (l *llmState) keep(sess string, req llm.ExplainRequest, d destination, model string, now time.Time) (llmPreviewBody, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var m *pseudonymize.Mapping
	if l.settings.RedactIdentifiers {
		m = pseudonymize.New()
	}
	prepared := llm.Prepare(req, m)
	payload, err := json.Marshal(prepared)
	if err != nil {
		return llmPreviewBody{}, err
	}
	id, err := secret()
	if err != nil {
		return llmPreviewBody{}, err
	}
	p := &llmPreview{
		id: id, session: sess, dest: d.key(), original: req, prepared: prepared, mapping: m,
		expires: now.Add(llmPreviewTTL), model: model, payload: string(payload),
		provider: d.provider, host: d.host, local: d.local, redactedIdentifiers: m != nil,
	}
	l.previews = slices.DeleteFunc(l.previews, func(x *llmPreview) bool { return now.After(x.expires) })
	if len(l.previews) >= llmPreviewMax {
		l.previews = l.previews[1:]
	}
	l.previews = append(l.previews, p)
	return llmPreviewBody{
		ID: id, Provider: d.provider, Host: d.host, Local: d.local, Model: model,
		Consented: l.consent[sess][d.key()], RedactedIdentifiers: p.redactedIdentifiers, Payload: p.payload,
	}, nil
}

// sessionID: the request's session (its cookie; authed checked it).
func (s *Server) sessionID(r *http.Request) string {
	if c, err := r.Cookie(s.cookieName()); err == nil {
		return c.Value
	}
	return ""
}

type explainIn struct {
	ID string `json:"id"`
	// Consent: the person ticked "I agree to send this to <host>" for the
	// preview's provider and host.
	Consent bool `json:"consent"`
}

// explanationBody: the explanation, in the preview's language; on a
// failure, ai_generated is false and note says why (the page shows the
// note, not the template text).
type explanationBody struct {
	AIGenerated bool   `json:"ai_generated"`
	Model       string `json:"model,omitempty"`
	Summary     string `json:"summary,omitempty"`
	Attack      string `json:"attack,omitempty"`
	Fix         string `json:"fix,omitempty"`
	Note        string `json:"note,omitempty"`
}

// llmExplain: POST /api/v1/llm/explanations {"id": "...", "consent": true}
// sends a preview, once, if this session consented to its destination
// (now or before) and the settings still send there.
func (s *Server) llmExplain(w http.ResponseWriter, r *http.Request) {
	var in explainIn
	if !decodeStrict(r, &in) || in.ID == "" {
		fail(w, http.StatusBadRequest, `the body is {"id": "...", "consent": true}`)
		return
	}
	pv, code, msg := s.llm.take(s.sessionID(r), in, s.now())
	if code != "" {
		status := http.StatusConflict
		if code == LLMNoPreview {
			status = http.StatusNotFound
		}
		failCode(w, status, code, msg)
		return
	}
	p, d, why := s.llm.explainer()
	if why != "" || d.key() != pv.dest {
		failCode(w, http.StatusConflict, LLMChanged, "the settings changed since the preview: preview again")
		return
	}
	// A provider may take its whole timeout (2 minutes, retries included):
	// longer than the server's write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(llmWriteWait))
	got := llm.ExplainPrepared(r.Context(), p, pv.original, pv.prepared, pv.mapping)
	if !got.AIGenerated {
		writeJSON(w, http.StatusOK, explanationBody{Note: s.llm.scrub(got.Note)})
		return
	}
	writeJSON(w, http.StatusOK, explanationBody{AIGenerated: true, Model: got.Model, Summary: got.Summary, Attack: got.Attack, Fix: got.Fix})
}

// take: the preview id of this session, removed (sent once), after the
// consent check; or an error code and message.
func (l *llmState) take(sess string, in explainIn, now time.Time) (p *llmPreview, code, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := slices.IndexFunc(l.previews, func(q *llmPreview) bool { return q.id == in.ID && q.session == sess && !now.After(q.expires) })
	if i < 0 {
		return nil, LLMNoPreview, "no preview with this id: it expired (10 minutes), was sent already, or was never made; preview again"
	}
	pv := l.previews[i]
	cur, _ := destOf(&l.settings)
	if cur.key() != pv.dest {
		return nil, LLMChanged, "the provider or the host changed since the preview: preview again"
	}
	if in.Consent {
		if l.consent[sess] == nil {
			l.consent[sess] = map[string]bool{}
		}
		l.consent[sess][pv.dest] = true
	}
	if !l.consent[sess][pv.dest] {
		return nil, LLMConsentRequired, "agree to send this to " + pv.host + " first"
	}
	l.previews = slices.Delete(l.previews, i, i+1)
	return pv, "", ""
}

package serve

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/r3oof-900/darb/internal/export"
)

// Exporter gives a fix of a path finding to export (PR 8.6c): fix i of
// its remediation, as the report lists them (ErrNoFinding, ErrNoFix). The
// server sets the revoke confirmation; nothing is written or run.
type Exporter interface {
	ExportInput(ctx context.Context, fingerprint string, fix int) (*export.Input, error)
	// ExportOrigin: what the scan's data is, for the page to say.
	ExportOrigin() ExportOrigin
}

// ExportOrigin is what an export's data is, in parts the page words in
// its language (export.Source's Label and CollectedNote are the files'
// own English): a snapshot's directory, or a live scan's profile, regions
// and contexts (names), and how the data's time is known (Time).
type ExportOrigin struct {
	Snapshot string
	Profile  string
	Regions  []string
	Contexts []string
	Time     string
}

// How an export's data time is known (ExportOrigin.Time): a snapshot's
// manifest.json's modification time (it records none), when a live scan
// started, or not at all.
const (
	TimeFromManifest = "collected_from_mtime"
	TimeLiveStart    = "live_scan_started"
	TimeUnknown      = "collected_unknown"
)

// What an export's data is (previewSource.Label.Code).
const (
	LabelSnapshot = "snapshot"
	LabelLiveScan = "live_scan"
)

// ErrNoFix is an Exporter's error for a fix the remediation does not have.
var ErrNoFix = errors.New("no such fix")

// The previews kept in memory: at most previewMax, each at most
// previewBytes of files, each for previewTTL and written once.
const (
	previewMax   = 20
	previewBytes = 5 << 20
	previewTTL   = 10 * time.Minute
)

// preview is an export shown to the person, waiting to be written.
type preview struct {
	hash          string
	fingerprint   string
	files         []export.File
	live, revokes bool
	expires       time.Time
}

// previews: the previews kept, oldest first.
type previews struct {
	mu   sync.Mutex
	list []*preview
}

// put keeps p (replacing one with the same hash), dropping the expired
// ones and then the oldest beyond previewMax.
func (ps *previews) put(now time.Time, p *preview) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	kept := ps.list[:0]
	for _, q := range ps.list {
		if now.Before(q.expires) && q.hash != p.hash {
			kept = append(kept, q)
		}
	}
	kept = append(kept, p)
	if n := len(kept) - previewMax; n > 0 {
		kept = kept[n:]
	}
	ps.list = kept
}

// get is the preview with hash, unless expired; take also removes it (a
// preview is written once).
func (ps *previews) get(now time.Time, hash string, take bool) *preview {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for i, q := range ps.list {
		if q.hash != hash {
			continue
		}
		if !now.Before(q.expires) {
			return nil
		}
		if take {
			ps.list = append(ps.list[:i], ps.list[i+1:]...)
		}
		return q
	}
	return nil
}

// previewRequest is POST /api/v1/fixes/{fingerprint}/export/preview.
type previewRequest struct {
	Fix         int  `json:"fix"`
	AllowRevoke bool `json:"allow_revoke"`
}

type previewFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// previewSource: what an export is built on, in codes the page
// translates (as a scan's log lines): label {"code": "snapshot", "dir"}
// or {"code": "live_scan", "profile", "regions", "contexts"}; note
// {"code": "collected_from_mtime" | "live_scan_started" |
// "collected_unknown"}.
type previewSource struct {
	Live        bool        `json:"live"`
	Label       sourceLabel `json:"label"`
	CollectedAt *string     `json:"collected_at"`
	Note        sourceNote  `json:"note"`
}

type sourceLabel struct {
	Code     string   `json:"code"`
	Dir      string   `json:"dir,omitempty"`
	Profile  string   `json:"profile,omitempty"`
	Regions  []string `json:"regions,omitempty"`
	Contexts []string `json:"contexts,omitempty"`
}

type sourceNote struct {
	Code string `json:"code"`
}

// previewStep is a step as a code and its values (export.Step), which the
// page words: replace_inline_policy or delete_inline_policy (kind,
// principal, policy, account; why: a manual step's reason), or todo (text:
// the engine's words, shown as they are).
type previewStep struct {
	Code      string `json:"code"`
	Kind      string `json:"kind,omitempty"`
	Principal string `json:"principal,omitempty"`
	Policy    string `json:"policy,omitempty"`
	Account   string `json:"account,omitempty"`
	Why       string `json:"why,omitempty"`
	Text      string `json:"text,omitempty"`
}

func stepsOf(steps []export.Step) []previewStep {
	out := make([]previewStep, 0, len(steps))
	for i := range steps {
		s := &steps[i]
		out = append(out, previewStep{Code: s.Code, Kind: s.Kind, Principal: s.Principal, Policy: s.Policy, Account: s.Account, Why: s.Why, Text: s.Text})
	}
	return out
}

// previewBody: what the export does (its steps with commands and by
// hand), the data it is built on, and its files whole; NeedsRevoke: the
// fix removes a grant and the request did not confirm it (no files then).
type previewBody struct {
	Fingerprint string        `json:"fingerprint"`
	Fix         int           `json:"fix"`
	NeedsRevoke bool          `json:"needs_revoke"`
	Hash        string        `json:"hash,omitempty"`
	ExpiresAt   string        `json:"expires_at,omitempty"`
	Source      previewSource `json:"source"`
	ModelOnly   bool          `json:"model_only"`
	Revokes     bool          `json:"revokes"`
	Scripted    bool          `json:"scripted"`
	Commands    []previewStep `json:"commands"`
	Manual      []previewStep `json:"manual"`
	Files       []previewFile `json:"files"`
	OutDir      string        `json:"out_dir"`
}

const noOut = "exports are off: start darb serve with --out DIR"

// toExport: a preview request, its fix to export and what its data is.
type toExport struct {
	req    previewRequest
	in     *export.Input
	origin ExportOrigin
}

// exportInput reads a preview request and gives its fix to export; on
// false, the response is written.
func (s *Server) exportInput(w http.ResponseWriter, r *http.Request) (*toExport, bool) {
	if s.out == nil {
		fail(w, http.StatusConflict, noOut)
		return nil, false
	}
	var req previewRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Fix < 0 {
		fail(w, http.StatusBadRequest, "the body is {\"fix\": 0, \"allow_revoke\": false}")
		return nil, false
	}
	fp := r.PathValue("fingerprint")
	l := s.cur.Load()
	if l == nil || l.exp == nil || !isPath(l.rep, fp) {
		fail(w, http.StatusNotFound, "no path finding with this fingerprint has a fix to export")
		return nil, false
	}
	in, err := l.exp.ExportInput(r.Context(), fp, req.Fix)
	switch {
	case errors.Is(err, ErrNoFinding), errors.Is(err, ErrNoFix):
		fail(w, http.StatusNotFound, "this finding has no such fix to export")
		return nil, false
	case err != nil:
		s.log.Warn("export failed", "fingerprint", fp, "error", err)
		fail(w, http.StatusInternalServerError, "the fix could not be exported")
		return nil, false
	}
	return &toExport{req: req, in: in, origin: l.exp.ExportOrigin()}, true
}

// exportPreview builds a fix's export and keeps it to write: what it
// does, the data it is built on, and every file whole.
func (s *Server) exportPreview(w http.ResponseWriter, r *http.Request) {
	x, ok := s.exportInput(w, r)
	if !ok {
		return
	}
	in, req := x.in, &x.req
	fp := r.PathValue("fingerprint")
	o, err := export.Describe(in)
	if err != nil {
		s.exportError(w, fp, err)
		return
	}
	body := previewBody{
		Fingerprint: fp, Fix: req.Fix, Source: sourceOf(&in.Source, &x.origin), ModelOnly: in.Source.Live,
		Revokes: o.Revokes, Scripted: o.Scripted, Commands: stepsOf(o.Commands), Manual: stepsOf(o.Manual),
		Files: []previewFile{}, OutDir: s.outPath,
	}
	if o.Revokes && !req.AllowRevoke {
		body.NeedsRevoke = true
		writeJSON(w, http.StatusOK, body)
		return
	}
	in.AllowRevoke = req.AllowRevoke
	files, err := export.Build(in)
	if err != nil {
		s.exportError(w, fp, err)
		return
	}
	size := 0
	for _, f := range files {
		size += len(f.Data)
		body.Files = append(body.Files, previewFile{Path: f.Path, Content: string(f.Data)})
	}
	if size > previewBytes {
		fail(w, http.StatusRequestEntityTooLarge, "this export is larger than 5 MiB: darb serve does not preview it")
		return
	}
	now := s.now()
	p := &preview{
		hash: hashOf(fp, req.Fix, files), fingerprint: fp, files: files, live: in.Source.Live, revokes: o.Revokes,
		expires: now.Add(previewTTL),
	}
	s.previews.put(now, p)
	body.Hash, body.ExpiresAt = p.hash, p.expires.UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) exportError(w http.ResponseWriter, fp string, err error) {
	if errors.Is(err, export.ErrNothing) {
		fail(w, http.StatusUnprocessableEntity, "this fix changes nothing to export")
		return
	}
	s.log.Warn("export failed", "fingerprint", fp, "error", err)
	fail(w, http.StatusInternalServerError, "the fix could not be exported")
}

// sourceOf: the data an export is built on, as codes and names (o); its
// time from src.
func sourceOf(src *export.Source, o *ExportOrigin) previewSource {
	p := previewSource{Live: src.Live, Note: sourceNote{Code: o.Time}}
	if src.Live {
		p.Label = sourceLabel{Code: LabelLiveScan, Profile: o.Profile, Regions: o.Regions, Contexts: o.Contexts}
	} else {
		p.Label = sourceLabel{Code: LabelSnapshot, Dir: o.Snapshot}
	}
	if src.Collected.IsZero() {
		p.Note.Code = TimeUnknown
	} else {
		at := src.Collected.UTC().Format(time.RFC3339)
		p.CollectedAt = &at
	}
	return p
}

// hashOf: the SHA-256 of an export, its finding, its fix and each file
// (path and content, each with its length).
func hashOf(fp string, fix int, files []export.File) string {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte(fp))
	field([]byte(strconv.Itoa(fix)))
	for _, f := range files {
		field([]byte(f.Path))
		field(f.Data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// writeRequest is POST /api/v1/exports: the preview to write, by its
// hash, and the person's confirmations: that they read the files and know
// the data's time (always), that the fix is verified in darb's model only
// (a live scan), that it removes a grant (a revoke).
type writeRequest struct {
	Hash         string `json:"hash"`
	AckData      bool   `json:"ack_data"`
	AckModelOnly bool   `json:"ack_model_only"`
	AckRevoke    bool   `json:"ack_revoke"`
}

type writeBody struct {
	Fingerprint string   `json:"fingerprint"`
	Dir         string   `json:"dir"`
	Files       []string `json:"files"`
}

// exportWrite writes a preview, once, into a new directory of --out. The
// page names no path: only the preview's hash.
func (s *Server) exportWrite(w http.ResponseWriter, r *http.Request) {
	if s.out == nil {
		fail(w, http.StatusConflict, noOut)
		return
	}
	var req writeRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Hash == "" {
		fail(w, http.StatusBadRequest, "the body is {\"hash\": \"...\", \"ack_data\": true, \"ack_model_only\": false, \"ack_revoke\": false}")
		return
	}
	now := s.now()
	p := s.previews.get(now, req.Hash, false)
	if p == nil {
		fail(w, http.StatusNotFound, "no preview with this hash: it expired (10 minutes), was written already, or was never made; preview again")
		return
	}
	switch {
	case !req.AckData:
		fail(w, http.StatusBadRequest, "confirm that you read the files and know the time of the data they are built on")
		return
	case p.live && !req.AckModelOnly:
		fail(w, http.StatusBadRequest, "confirm that this fix is verified in darb's model only")
		return
	case p.revokes && !req.AckRevoke:
		fail(w, http.StatusBadRequest, "confirm that this fix removes a grant")
		return
	}
	if s.previews.get(now, req.Hash, true) == nil {
		fail(w, http.StatusNotFound, "this preview was just written")
		return
	}
	name, err := writeExport(s.out, exportName(p.fingerprint, now), p.files)
	if err != nil {
		s.log.Warn("export write failed", "fingerprint", p.fingerprint, "error", err)
		fail(w, http.StatusInternalServerError, "the files could not be written: "+clean(err.Error()))
		return
	}
	body := writeBody{Fingerprint: p.fingerprint, Dir: filepath.Join(s.outPath, name), Files: []string{}}
	for _, f := range p.files {
		body.Files = append(body.Files, f.Path)
	}
	writeJSON(w, http.StatusCreated, body)
}

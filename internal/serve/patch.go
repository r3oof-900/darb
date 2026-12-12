package serve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/r3oof-900/darb/internal/export"
)

// Patches (10.1.4).

// patchBody is POST /api/v1/fixes/{fingerprint}/patch's answer: the diff
// to review, its hash (the confirmation names it), and whether it may be
// written to the files.
type patchBody struct {
	FilePatch
	Hash string `json:"hash"`
	// CanCopy: --out is set, a copy can be written.
	CanCopy bool `json:"can_copy"`
}

func (s *Server) patcherOf(w http.ResponseWriter, r *http.Request) (Patcher, string, bool) {
	l := s.cur.Load()
	fp := r.PathValue("fingerprint")
	p, ok := l.fixer().(Patcher)
	if l == nil || !ok || !isPath(l.rep, fp) {
		failCode(w, http.StatusNotFound, "no_fix", "no path finding with this fingerprint has a patch")
		return nil, "", false
	}
	return p, fp, true
}

func (l *loaded) fixer() Fixer {
	if l == nil {
		return nil
	}
	return l.fix
}

func patchHash(fp string, p *FilePatch) string {
	h := sha256.New()
	_, _ = io.WriteString(h, fp+"\x00"+p.Diff)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) patchOf(w http.ResponseWriter, r *http.Request) (Patcher, string, *FilePatch, bool) {
	p, fp, ok := s.patcherOf(w, r)
	if !ok {
		return nil, "", nil, false
	}
	fpatch, err := p.Patch(r.Context(), fp)
	if err != nil {
		failCode(w, http.StatusUnprocessableEntity, "no_patch", clean(err.Error()))
		return nil, "", nil, false
	}
	return p, fp, fpatch, true
}

// patchPreview is POST /api/v1/fixes/{fingerprint}/patch: the patch, to
// review before it is copied or applied.
func (s *Server) patchPreview(w http.ResponseWriter, r *http.Request) {
	_, fp, p, ok := s.patchOf(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, patchBody{FilePatch: *p, Hash: patchHash(fp, p), CanCopy: s.out != nil})
}

type patchConfirm struct {
	Hash    string `json:"hash"`
	Confirm bool   `json:"confirm"`
}

// confirmed reads the confirmation: the hash of the patch reviewed, and
// confirm true; the patch must not have changed since.
func confirmed(w http.ResponseWriter, r *http.Request, fp string, p *FilePatch) bool {
	var c patchConfirm
	if !decodeStrict(r, &c) || !c.Confirm {
		failCode(w, http.StatusBadRequest, "confirm_required", `the body is {"hash": "<the preview's>", "confirm": true}`)
		return false
	}
	if c.Hash != patchHash(fp, p) {
		failCode(w, http.StatusConflict, "patch_changed", "the patch is not the one reviewed: review it again")
		return false
	}
	return true
}

// patchCopy is POST /api/v1/fixes/{fingerprint}/patch/copy: the patch
// written into a new directory of --out (fix.diff, and each patched file
// under files/), never over the scanned files.
func (s *Server) patchCopy(w http.ResponseWriter, r *http.Request) {
	if s.out == nil {
		failCode(w, http.StatusConflict, "exports_off", "darb serve was started without --out: no copy can be written")
		return
	}
	_, fp, p, ok := s.patchOf(w, r)
	if !ok || !confirmed(w, r, fp, p) {
		return
	}
	files := []export.File{{Path: "fix.diff", Data: []byte(p.Diff)}}
	for _, f := range p.Files {
		files = append(files, export.File{Path: "files/" + f.Path, Data: f.Data})
	}
	name, err := writeExport(s.out, strings.Replace(exportName(fp, s.now()), "darb-fix-", "darb-patch-", 1), files)
	if err != nil {
		failCode(w, http.StatusInternalServerError, "write_failed", "the copy could not be written")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dir": name, "files": len(files)})
}

// patchApply is POST /api/v1/fixes/{fingerprint}/patch/apply: darb
// remediate --write, refused as it refuses (a revoke, no file, a git tree
// that is not clean, a fix not verified twice).
func (s *Server) patchApply(w http.ResponseWriter, r *http.Request) {
	pr, fp, p, ok := s.patchOf(w, r)
	if !ok || !confirmed(w, r, fp, p) {
		return
	}
	if p.Refused != "" {
		failCode(w, http.StatusConflict, "write_refused", p.Refused)
		return
	}
	written, err := pr.Apply(r.Context(), fp)
	if err != nil {
		failCode(w, http.StatusConflict, "write_refused", clean(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"written": nonNil(written)})
}

// Snapshots (10.1.3).

type collectIn struct {
	AWSProfile  string   `json:"aws_profile"`
	AWSKeys     bool     `json:"aws_keys"`
	Regions     []string `json:"regions"`
	AssumeRoles []string `json:"aws_assume_roles"`
	ExternalID  string   `json:"aws_external_id"`
	Confirm     bool     `json:"confirm"`
}

// startCollect is POST /api/v1/snapshots: darb collect-snapshot into a new
// directory of --out, after confirm; it runs in the scan's slot (one at a
// time) and its events are a scan's (GET /api/v1/scans/{id}/events),
// ending with collected.
func (s *Server) startCollect(w http.ResponseWriter, r *http.Request) {
	t, ok := s.scanner.(Tools)
	switch {
	case !ok:
		failCode(w, http.StatusNotFound, "tools_off", "not available in this server")
		return
	case s.out == nil:
		failCode(w, http.StatusConflict, "exports_off", "darb serve was started without --out: a snapshot is written there only")
		return
	}
	var in collectIn
	if !decodeStrict(r, &in) || !in.Confirm {
		failCode(w, http.StatusBadRequest, "confirm_required", `the body is {"aws_profile" or "aws_keys", "regions", "aws_assume_roles", "aws_external_id", "confirm": true}`)
		return
	}
	req := &ScanRequest{AWSProfile: in.AWSProfile, AWSKeys: in.AWSKeys, Regions: in.Regions, AssumeRoles: in.AssumeRoles, ExternalID: in.ExternalID}
	if !req.awsLive() {
		fail(w, http.StatusBadRequest, "a snapshot is collected from AWS: choose a profile or keys")
		return
	}
	src, err := s.scanner.Sources()
	if err != nil {
		fail(w, http.StatusInternalServerError, clean(err.Error()))
		return
	}
	if msg := checkAWS(req, src); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	if req.AWSKeys {
		k := s.keys.get(s.sessionID(r), true)
		if k == nil {
			failCode(w, http.StatusConflict, "aws_keys_unset", "no AWS keys are set for this session: enter them again")
			return
		}
		keys := k.keys
		req.Keys = &keys
		if len(req.Regions) == 0 {
			req.Regions = []string{k.region}
		}
	}
	name := "darb-snapshot-" + s.now().UTC().Format("20060102T150405Z")
	s.startJob(w, func(ctx context.Context, ls *liveScan) { //nolint:contextcheck // the collection outlives the request; Run's ctx cancels it
		res, err := t.Collect(ctx, req, filepath.Join(s.outPath, name), ls.feed)
		s.endCollect(ctx, ls, name, res, err)
	})
}

func (s *Server) endCollect(ctx context.Context, ls *liveScan, name string, res *Collected, err error) {
	state := stateDone
	switch {
	case ctx.Err() != nil:
		state = stateCancelled
	case err != nil && res == nil:
		state = stateFailed
	}
	s.scans.mu.Lock()
	ls.state = state
	s.scans.mu.Unlock()
	switch state {
	case stateDone:
		if res == nil {
			res = &Collected{}
		}
		ls.feed.end("collected", map[string]any{"id": ls.id, "dir": name, "accounts": nonNil(res.Accounts), "calls": res.Calls, "failed": res.Failed})
	case stateCancelled:
		ls.feed.fail(ls.id, CodeScanCancelled, "", true)
	default:
		if err == nil {
			err = errors.New("nothing was collected")
		}
		ls.feed.fail(ls.id, CodeScanFailed, err.Error(), false)
	}
}

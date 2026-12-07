package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r3oof-900/darb/internal/export"
)

// Synthetic documents (111122223333 is the fixtures' account).
const (
	broadDoc  = `{"Statement":[{"Action":["s3:GetObject","s3:PutObject"],"Effect":"Allow","Resource":["*"]}],"Version":"2012-10-17"}`
	narrowDoc = `{"Statement":[{"Action":["s3:GetObject"],"Effect":"Allow","Resource":["arn:aws:s3:::reports-bucket/*"]}],"Version":"2012-10-17"}`
)

// fakeExporter is a fixer and an exporter: fix i replaces the inline
// policy "app-<i>" of a role; live, revoke (the policy deleted), huge (a
// document over 5 MiB) and err change it.
type fakeExporter struct {
	fakeFixer
	live, revoke, huge bool
	err                error
	mu                 sync.Mutex
	exports            int
}

func (x *fakeExporter) ExportInput(_ context.Context, fp string, i int) (*export.Input, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.exports++
	if x.err != nil {
		return nil, x.err
	}
	before := broadDoc
	if x.huge {
		before = `{"Statement":[],"Pad":"` + strings.Repeat("x", previewBytes) + `"}`
	}
	p := export.Policy{OwnerKind: "role", OwnerName: "ci-runner", Account: "111122223333", Name: "app-" + strconv.Itoa(i), Before: before, After: narrowDoc}
	kind := "narrow"
	if x.revoke {
		p.After, kind = "", "revoke"
	}
	return &export.Input{
		Finding: export.Finding{Rule: "PATH-001", Title: "t", Fingerprint: fp, Severity: "high"},
		Fix: export.Fix{
			Strategy: "root-cause", VerifiedInMemory: true, VerifiedOnFiles: !x.live,
			Changes: []export.Change{{Edge: "e", Side: "identity", Kind: kind}}, Policies: []export.Policy{p},
		},
		Source: export.Source{
			Live: x.live, Label: "snapshot", Collected: time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC),
			CollectedNote: "the modification time of manifest.json",
		},
	}, nil
}

// exportFixture: a server with the test report, exp as its fixer, and
// --out a new directory (out); post sends a request with the session.
func exportFixture(t *testing.T, exp *fakeExporter, withOut bool) (f *fixture, out string, post func(path, body string) (int, []byte)) {
	t.Helper()
	f, _ = reportFixture(t, testReport())
	f.s.load(testReport(), exp)
	if withOut {
		out = t.TempDir()
		root, err := os.OpenRoot(out)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		f.s.out, f.s.outPath = root, out
	}
	cookie, header := f.login2()
	post = func(path, body string) (int, []byte) {
		w := f.do(http.MethodPost, path, body, func(r *http.Request) { r.AddCookie(cookie); r.Header.Set(sessionHeader, header) })
		return w.Code, w.Body.Bytes()
	}
	return f, out, post
}

// login2: a second session (reportFixture used the launch token).
func (f *fixture) login2() (cookie *http.Cookie, header string) {
	f.t.Helper()
	tok, err := f.s.sessions.newLaunch()
	if err != nil {
		f.t.Fatal(err)
	}
	f.token = tok
	return f.login()
}

const previewPath = "/api/v1/fixes/fp-medium/export/preview"

func previewOf(t *testing.T, post func(string, string) (int, []byte), body string) previewBody {
	t.Helper()
	code, raw := post(previewPath, body)
	var p previewBody
	if code != http.StatusOK || json.Unmarshal(raw, &p) != nil {
		t.Fatalf("preview: %d %s", code, raw)
	}
	return p
}

func TestExportsAreOffWithoutOut(t *testing.T) {
	t.Parallel()
	f, _, post := exportFixture(t, &fakeExporter{}, false)
	if code, _ := post(previewPath, `{"fix":0}`); code != http.StatusConflict {
		t.Errorf("preview without --out: %d, want 409", code)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"x","ack_data":true}`); code != http.StatusConflict {
		t.Errorf("write without --out: %d, want 409", code)
	}
	var st statusBody
	if err := json.Unmarshal(f.status(f.login2()).Body.Bytes(), &st); err != nil || st.ExportDir != nil {
		t.Errorf("status export_dir: %v (%v), want null", st.ExportDir, err)
	}
}

// A preview shows every file whole, the steps with commands and by hand,
// and the data's time; written once, with the confirmation, into a new
// directory of --out: 0700, files 0600, exactly the preview's bytes.
func TestPreviewThenWriteOnce(t *testing.T) {
	t.Parallel()
	f, out, post := exportFixture(t, &fakeExporter{}, true)
	p := previewOf(t, post, `{"fix":0}`)
	if p.Hash == "" || !p.Scripted || len(p.Commands) != 1 || len(p.Manual) != 0 || p.ModelOnly || p.Revokes || p.NeedsRevoke ||
		p.Source.CollectedAt == nil || *p.Source.CollectedAt != "2026-11-30T09:00:00Z" || p.OutDir != out || p.ExpiresAt != "2026-12-06T10:10:00Z" {
		t.Fatalf("preview: %+v", p)
	}
	paths := map[string]string{}
	for _, file := range p.Files {
		paths[file.Path] = file.Content
	}
	if len(paths) != 4 || !strings.HasPrefix(paths["aws.sh"], "#!/usr/bin/env bash\n") || paths["plan.md"] == "" {
		t.Fatalf("files: %v", p.Files)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+p.Hash+`"}`); code != http.StatusBadRequest {
		t.Errorf("without the data confirmation: %d, want 400", code)
	}
	code, raw := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true}`)
	var w writeBody
	if code != http.StatusCreated || json.Unmarshal(raw, &w) != nil {
		t.Fatalf("write: %d %s", code, raw)
	}
	if want := filepath.Join(out, "darb-fix-fpmedium-20261206T100000Z"); w.Dir != want || len(w.Files) != 4 {
		t.Errorf("written to %s (%v), want %s", w.Dir, w.Files, want)
	}
	for p, content := range paths {
		got, err := os.ReadFile(filepath.Join(w.Dir, filepath.FromSlash(p)))
		if err != nil || string(got) != content {
			t.Errorf("%s: %v, not the preview's bytes", p, err)
		}
		if runtime.GOOS != "windows" {
			if fi, err := os.Stat(filepath.Join(w.Dir, filepath.FromSlash(p))); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s: mode %v, want 0600 (not executable)", p, fi.Mode())
			}
		}
	}
	if runtime.GOOS != "windows" {
		for _, d := range []string{"", "before", "policies"} {
			if fi, err := os.Stat(filepath.Join(w.Dir, d)); err != nil || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s/: mode %v, want 0700", d, fi.Mode())
			}
		}
	}
	entries, _ := os.ReadDir(out)
	if len(entries) != 1 {
		t.Errorf("--out holds %d entries, want the one export (no temporary left)", len(entries))
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true}`); code != http.StatusNotFound {
		t.Errorf("a preview is written once: %d, want 404", code)
	}
	var st statusBody
	if err := json.Unmarshal(f.status(f.login2()).Body.Bytes(), &st); err != nil || st.ExportDir == nil || *st.ExportDir != out {
		t.Errorf("status export_dir: %v, want %s", st.ExportDir, out)
	}
}

func TestPreviewExpiresAfterTenMinutes(t *testing.T) {
	t.Parallel()
	f, _, post := exportFixture(t, &fakeExporter{}, true)
	p := previewOf(t, post, `{"fix":0}`)
	f.clock.t = f.clock.t.Add(previewTTL)
	if code, _ := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true}`); code != http.StatusNotFound {
		t.Errorf("after 10 minutes: %d, want 404", code)
	}
}

// At most 20 previews: the 21st evicts the oldest.
func TestPreviewsAreCapped(t *testing.T) {
	t.Parallel()
	f, _, post := exportFixture(t, &fakeExporter{}, true)
	var hashes []string
	for i := range previewMax + 1 {
		hashes = append(hashes, previewOf(t, post, `{"fix":`+strconv.Itoa(i)+`}`).Hash)
	}
	if n := len(f.s.previews.list); n != previewMax {
		t.Errorf("%d previews kept, want %d", n, previewMax)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+hashes[0]+`","ack_data":true}`); code != http.StatusNotFound {
		t.Errorf("the oldest: %d, want 404 (evicted)", code)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+hashes[previewMax]+`","ack_data":true}`); code != http.StatusCreated {
		t.Errorf("the newest: %d, want 201", code)
	}
}

func TestPreviewOver5MiBIsRefused(t *testing.T) {
	t.Parallel()
	f, _, post := exportFixture(t, &fakeExporter{huge: true}, true)
	if code, _ := post(previewPath, `{"fix":0}`); code != http.StatusRequestEntityTooLarge {
		t.Errorf("a 5 MiB export: %d, want 413", code)
	}
	if n := len(f.s.previews.list); n != 0 {
		t.Errorf("%d previews kept, want none", n)
	}
}

// A fix that removes a grant: no files until the revoke is confirmed, and
// no write without its confirmation.
func TestRevokeNeedsItsOwnConfirmation(t *testing.T) {
	t.Parallel()
	_, _, post := exportFixture(t, &fakeExporter{revoke: true}, true)
	p := previewOf(t, post, `{"fix":0}`)
	if !p.NeedsRevoke || !p.Revokes || p.Hash != "" || len(p.Files) != 0 {
		t.Fatalf("without allow_revoke: %+v", p)
	}
	p = previewOf(t, post, `{"fix":0,"allow_revoke":true}`)
	if p.NeedsRevoke || p.Hash == "" || !strings.Contains(p.Files[1].Content, "delete-role-policy") {
		t.Fatalf("with allow_revoke: %+v", p)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true}`); code != http.StatusBadRequest {
		t.Errorf("without ack_revoke: %d, want 400", code)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true,"ack_revoke":true}`); code != http.StatusCreated {
		t.Errorf("with ack_revoke: %d, want 201", code)
	}
}

// A live scan's fix is verified in darb's model only: it needs that
// confirmation too.
func TestLiveNeedsTheModelOnlyConfirmation(t *testing.T) {
	t.Parallel()
	_, _, post := exportFixture(t, &fakeExporter{live: true}, true)
	p := previewOf(t, post, `{"fix":0}`)
	if !p.ModelOnly || !p.Source.Live || !p.Scripted {
		t.Fatalf("live: %+v", p)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true}`); code != http.StatusBadRequest {
		t.Errorf("without ack_model_only: %d, want 400", code)
	}
	if code, _ := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true,"ack_model_only":true}`); code != http.StatusCreated {
		t.Errorf("with ack_model_only: %d, want 201", code)
	}
}

// An export never replaces a directory: the name taken, it is name-2.
func TestWriteNeverOverwrites(t *testing.T) {
	t.Parallel()
	_, out, post := exportFixture(t, &fakeExporter{}, true)
	taken := filepath.Join(out, "darb-fix-fpmedium-20261206T100000Z")
	if err := os.Mkdir(taken, 0o700); err != nil {
		t.Fatal(err)
	}
	p := previewOf(t, post, `{"fix":0}`)
	code, raw := post("/api/v1/exports", `{"hash":"`+p.Hash+`","ack_data":true}`)
	var w writeBody
	if code != http.StatusCreated || json.Unmarshal(raw, &w) != nil || w.Dir != taken+"-2" {
		t.Errorf("%d %s, want %s-2", code, raw, taken)
	}
	if entries, _ := os.ReadDir(taken); len(entries) != 0 {
		t.Errorf("the existing directory was written into")
	}
}

// The page names no path: an unknown field is refused, and a hash is only
// ever looked up.
func TestWriteTakesNoPath(t *testing.T) {
	t.Parallel()
	_, out, post := exportFixture(t, &fakeExporter{}, true)
	for _, body := range []string{
		`{"hash":"x","ack_data":true,"dir":"/tmp"}`,
		`{"hash":"x","ack_data":true,"out":"../x"}`,
		`{"fix":0,"path":"/etc"}`,
	} {
		path := "/api/v1/exports"
		if strings.Contains(body, "fix") {
			path = previewPath
		}
		if code, _ := post(path, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, code)
		}
	}
	if code, _ := post("/api/v1/exports", `{"hash":"../../etc","ack_data":true}`); code != http.StatusNotFound {
		t.Errorf("a hash that is a path: %d, want 404", code)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("--out holds %d entries, want none", len(entries))
	}
}

// Only a path finding of the report: a posture finding, an unknown
// fingerprint or a prefix of one is 404, and the exporter is not called.
func TestExportOnlyOfAPathOfTheReport(t *testing.T) {
	t.Parallel()
	exp := &fakeExporter{}
	_, _, post := exportFixture(t, exp, true)
	for _, fp := range []string{"fp-posture", "fp-none", "fp-med"} {
		if code, _ := post("/api/v1/fixes/"+fp+"/export/preview", `{"fix":0}`); code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", fp, code)
		}
	}
	if exp.exports != 0 {
		t.Errorf("the exporter was called %d times", exp.exports)
	}
}

func TestExportErrorSaysNothingOfIt(t *testing.T) {
	t.Parallel()
	_, _, post := exportFixture(t, &fakeExporter{err: errors.New("internal detail /home/someone/secret")}, true)
	code, body := post(previewPath, `{"fix":0}`)
	if code != http.StatusInternalServerError || bytes.Contains(body, []byte("secret")) {
		t.Errorf("%d %s", code, body)
	}
	_, _, post = exportFixture(t, &fakeExporter{err: ErrNoFix}, true)
	if code, _ := post(previewPath, `{"fix":3}`); code != http.StatusNotFound {
		t.Errorf("ErrNoFix: %d, want 404", code)
	}
}

func TestExportNeedsASession(t *testing.T) {
	t.Parallel()
	f, _, _ := exportFixture(t, &fakeExporter{}, true)
	for _, p := range []string{previewPath, "/api/v1/exports"} {
		if w := f.do(http.MethodPost, p, `{}`, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a session: %d, want 401", p, w.Code)
		}
	}
}

func TestCheckExportDir(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	snap := filepath.Join(root, "snap")
	ok := filepath.Join(root, "out")
	file := filepath.Join(root, "file")
	for _, d := range []string{snap, filepath.Join(snap, "inner"), ok} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"missing": filepath.Join(root, "none"), "a file": file, "the snapshot": snap, "inside the snapshot": filepath.Join(snap, "inner"),
	} {
		if _, err := CheckExportDir(dir, snap); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := CheckExportDir(ok, snap)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := filepath.EvalSymlinks(ok); got != want {
		t.Errorf("resolved %s, want %s", got, want)
	}
	if runtime.GOOS == "windows" {
		return
	}
	for _, mode := range []os.FileMode{0o720, 0o702, 0o777} {
		if err := os.Chmod(ok, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckExportDir(ok, ""); err == nil {
			t.Errorf("mode %#o: accepted", mode)
		}
	}
}

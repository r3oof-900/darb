package serve

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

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

// --out must exist, be a directory, not be inside the snapshot, and (not
// on Windows) not be group- or other-writable; it is given resolved.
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

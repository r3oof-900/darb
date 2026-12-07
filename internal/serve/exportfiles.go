package serve

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/r3oof-900/darb/internal/export"
)

// CheckExportDir checks darb serve --out DIR at launch: DIR exists and is
// a directory, is not inside the snapshot served (nor is it), and, on
// Linux and macOS, no group or other may write to it (another user could
// otherwise change an export between the preview and your run). It
// returns DIR resolved (absolute, symbolic links followed).
func CheckExportDir(dir, snapshot string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("--out %s: %w", dir, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("--out %s must be an existing directory: %w", dir, err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("--out %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("--out %s is not a directory", dir)
	}
	if snapshot != "" {
		snap, serr := filepath.Abs(snapshot)
		if serr == nil {
			if s, lerr := filepath.EvalSymlinks(snap); lerr == nil {
				snap = s
			}
			if within(resolved, snap) {
				return "", fmt.Errorf("--out %s is inside the snapshot %s: choose a directory outside it", dir, snapshot)
			}
		}
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("--out %s can be written by its group or by others (mode %#o): chmod go-w it, or choose another", dir, fi.Mode().Perm())
	}
	return resolved, nil
}

// within reports whether p is dir or below it.
func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

// exportName: darb-fix-<fingerprint, 12 characters>-<UTC time>, letters
// and digits only besides.
func exportName(fp string, now time.Time) string {
	var b strings.Builder
	for _, r := range strings.ToLower(fp) {
		if b.Len() == 12 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return "darb-fix-" + b.String() + "-" + now.UTC().Format("20060102T150405Z")
}

// writeExport writes files under root (os.Root: nothing leaves it) into a
// new directory named name (or name-2, ...: never an existing one),
// atomically: into a hidden directory first, renamed when every file is
// written and synced. Directories 0700, files 0600, each created new.
func writeExport(root *os.Root, name string, files []export.File) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	tmp := ".darb-export-" + hex.EncodeToString(rnd[:])
	if err := root.Mkdir(tmp, 0o700); err != nil {
		return "", err
	}
	if err := writeFiles(root, tmp, files); err != nil {
		_ = root.RemoveAll(tmp)
		return "", err
	}
	for n := 1; n <= 100; n++ {
		cand := name
		if n > 1 {
			cand += "-" + strconv.Itoa(n)
		}
		if _, err := root.Lstat(cand); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := root.Rename(tmp, cand); err != nil {
			_ = root.RemoveAll(tmp)
			return "", err
		}
		return cand, nil
	}
	_ = root.RemoveAll(tmp)
	return "", fmt.Errorf("no free name for %s", name)
}

func writeFiles(root *os.Root, dir string, files []export.File) error {
	for _, f := range files {
		if !fs.ValidPath(f.Path) || strings.HasPrefix(path.Base(f.Path), ".") {
			return fmt.Errorf("export: %q is not a file of an export", f.Path)
		}
		p := path.Join(dir, f.Path)
		if d := path.Dir(f.Path); d != "." {
			if err := root.MkdirAll(path.Join(dir, d), 0o700); err != nil {
				return err
			}
		}
		h, err := root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, werr := h.Write(f.Data)
		serr := h.Sync()
		if err := errors.Join(werr, serr, h.Close()); err != nil {
			return err
		}
	}
	return nil
}

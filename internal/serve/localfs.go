package serve

import (
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Local files (Phase 10.1): a scan may read directories and files under
// the directories darb serve --allow-dir names (default: the directory it
// was started in), and nowhere else. The page names a root by its number
// and a path below it, slash-separated; the server resolves symbolic links
// (EvalSymlinks) and refuses anything that resolves outside the root, or
// is not what the input expects: a directory, a .json file, a .yaml file.
// Reading is darb scan's: the same readers, the same size limits.

// CheckAllowDirs resolves darb serve --allow-dir: each an existing
// directory, absolute, its symbolic links followed; none twice.
func CheckAllowDirs(dirs []string) ([]string, error) {
	var out []string
	for _, d := range dirs {
		abs, err := filepath.Abs(d)
		if err != nil {
			return nil, fmt.Errorf("--allow-dir %s: %w", d, err)
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, fmt.Errorf("--allow-dir %s must be an existing directory: %w", d, err)
		}
		fi, err := os.Stat(resolved)
		if err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("--allow-dir %s is not a directory", d)
		}
		if !slices.Contains(out, resolved) {
			out = append(out, resolved)
		}
	}
	return out, nil
}

// Kinds of a local input.
const (
	kindDir  = "dir"
	kindJSON = "json"
	kindYAML = "yaml"
)

// kindOf: what a directory entry is to the page ("" for anything else).
func kindOf(name string, dir bool) string {
	switch ext := strings.ToLower(path.Ext(name)); {
	case dir:
		return kindDir
	case ext == ".json":
		return kindJSON
	case ext == ".yaml" || ext == ".yml":
		return kindYAML
	}
	return ""
}

// errLocal: a local path the server refuses; its message names no
// absolute path.
type errLocal struct{ msg string }

func (e *errLocal) Error() string { return e.msg }

// resolveLocal resolves rel under root number n: the root and the path,
// symbolic links followed, and rel again as it resolves (slash-separated,
// relative to the resolved root). want is the kind expected.
func (s *Server) resolveLocal(n int, rel, want string) (root, resolvedRel string, err error) {
	if n < 0 || n >= len(s.allow) {
		return "", "", &errLocal{"root " + strconv.Itoa(n) + " is not one of darb serve's --allow-dir directories"}
	}
	root = s.allow[n]
	if rel == "" {
		rel = "."
	}
	// filepath.IsLocal as well: lexically below the root on this system
	// (no "..", not absolute, no reserved Windows name such as NUL).
	local := filepath.FromSlash(rel)
	if !relPath(rel) || !filepath.IsLocal(local) {
		return "", "", &errLocal{fmt.Sprintf("%q is not a path below the root (slash-separated, no \"..\", no \"=\")", rel)}
	}
	full, err := filepath.EvalSymlinks(filepath.Join(root, local))
	if err != nil {
		return "", "", &errLocal{rel + " does not exist"}
	}
	if !within(full, root) {
		return "", "", &errLocal{rel + " resolves outside the allowed directory"}
	}
	fi, err := os.Stat(full) //nolint:gosec // G703: resolved, and checked inside the allowed root just above.
	if err != nil {
		return "", "", &errLocal{rel + ": cannot be read"}
	}
	if !isKind(fi, want) {
		return "", "", &errLocal{fmt.Sprintf("%s is not a %s", rel, map[string]string{kindDir: "directory", kindJSON: ".json file", kindYAML: ".yaml file"}[want])}
	}
	r, err := filepath.Rel(root, full)
	if err != nil {
		return "", "", &errLocal{rel + ": cannot be read"}
	}
	return root, filepath.ToSlash(r), nil
}

// relPath: a slash-separated path below a root, with no "..", and no
// "=" (darb scan reads "=" in --k8s and --plan values).
func relPath(rel string) bool {
	return !strings.Contains(rel, "\\") && !path.IsAbs(rel) && !filepath.IsAbs(rel) && fs.ValidPath(rel) && !strings.Contains(rel, "=")
}

// isKind: fi is the kind of input want names.
func isKind(fi fs.FileInfo, want string) bool {
	if want == kindDir {
		return fi.IsDir()
	}
	return fi.Mode().IsRegular() && kindOf(fi.Name(), false) == want
}

// fsEntry is one name of GET /api/v1/fs.
type fsEntry struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// fsBody is GET /api/v1/fs: the roots (their base names, by number) and
// the entries of one directory below one: names and kinds only.
type fsBody struct {
	Roots   []string  `json:"roots"`
	Root    int       `json:"root"`
	Path    string    `json:"path"`
	Entries []fsEntry `json:"entries"`
	// Truncated: the directory has more entries than are listed.
	Truncated bool `json:"truncated"`
}

// maxEntries bounds one listing.
const maxEntries = 2000

// browse is GET /api/v1/fs?root=N&path=P: the directories, .json and
// .yaml files of P below root N, sorted, hidden ones left out; a symbolic
// link is listed only when it resolves inside the root.
func (s *Server) browse(w http.ResponseWriter, r *http.Request) {
	roots := make([]string, len(s.allow))
	for i, d := range s.allow {
		roots[i] = filepath.Base(d)
	}
	n := 0
	if q := r.URL.Query().Get("root"); q != "" {
		v, err := strconv.Atoi(q)
		if err != nil {
			fail(w, http.StatusBadRequest, "root is a number")
			return
		}
		n = v
	}
	if len(s.allow) == 0 {
		failCode(w, http.StatusNotFound, "fs_off", "no directory is allowed: darb serve --allow-dir DIR")
		return
	}
	root, rel, err := s.resolveLocal(n, r.URL.Query().Get("path"), kindDir)
	if err != nil {
		failCode(w, http.StatusBadRequest, "fs_refused", err.Error())
		return
	}
	entries, truncated, err := listDir(root, filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		failCode(w, http.StatusBadRequest, "fs_refused", rel+": cannot be read")
		return
	}
	writeJSON(w, http.StatusOK, fsBody{Roots: roots, Root: n, Path: rel, Entries: entries, Truncated: truncated})
}

// listDir: dir's entries the page may choose, directories first, then by
// name; at most maxEntries.
func listDir(root, dir string) (entries []fsEntry, truncated bool, err error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}
	entries = []fsEntry{}
	for _, de := range des {
		k := entryKind(root, dir, de)
		if k == "" {
			continue
		}
		if len(entries) == maxEntries {
			truncated = true
			break
		}
		entries = append(entries, fsEntry{Name: de.Name(), Kind: k})
	}
	slices.SortFunc(entries, func(a, b fsEntry) int {
		if (a.Kind == kindDir) != (b.Kind == kindDir) {
			if a.Kind == kindDir {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return entries, truncated, nil
}

// entryKind: what de is to the page; "" for a hidden name, another kind
// of file, or a symbolic link that resolves outside the root.
func entryKind(root, dir string, de fs.DirEntry) string {
	name := de.Name()
	if strings.HasPrefix(name, ".") {
		return ""
	}
	isDir := de.IsDir()
	if de.Type()&fs.ModeSymlink != 0 {
		target, lerr := filepath.EvalSymlinks(filepath.Join(dir, name))
		if lerr != nil || !within(target, root) {
			return ""
		}
		fi, serr := os.Stat(target) //nolint:gosec // G703: checked inside the allowed root just above.
		if serr != nil {
			return ""
		}
		isDir = fi.IsDir()
	}
	return kindOf(name, isDir)
}

// LocalInputs are a scan's local files: paths below one allowed root,
// as darb scan --root ROOT takes them.
type LocalInputs struct {
	Root      int      `json:"root"`
	Terraform []string `json:"terraform"`
	K8s       []string `json:"k8s"`
	Plans     []string `json:"plans"`
	Snapshots []string `json:"snapshots"`
	Config    string   `json:"config"`
	Baseline  string   `json:"baseline"`
	// Dir: the root, resolved; set by the server, never by the page.
	Dir string `json:"-"`
}

// Empty reports whether l has no input to scan (a config or a baseline alone scans nothing).
func (l *LocalInputs) Empty() bool {
	return l == nil || len(l.Terraform)+len(l.K8s)+len(l.Plans)+len(l.Snapshots) == 0
}

// checkLocal resolves every path of l in place (resolveLocal) and checks
// that a plan is JSON text: a binary plan would need terraform, which the
// page never runs.
func (s *Server) checkLocal(l *LocalInputs) error {
	if l == nil {
		return nil
	}
	if l.Root < 0 || l.Root >= len(s.allow) {
		return &errLocal{"local.root is not one of darb serve's --allow-dir directories"}
	}
	if len(l.Terraform)+len(l.K8s)+len(l.Plans)+len(l.Snapshots) > maxNames {
		return &errLocal{"too many local inputs"}
	}
	each := func(ps []string, kind string) error {
		for i, p := range ps {
			root, rel, err := s.resolveLocal(l.Root, p, kind)
			if err != nil {
				return err
			}
			// A plan is read as resolved: the path checked is the path opened.
			if kind == kindJSON && !jsonText(filepath.Join(root, filepath.FromSlash(rel))) {
				return &errLocal{rel + " is not a plan in JSON (terraform show -json): a binary plan is not read from the page"}
			}
			l.Dir, ps[i] = root, rel
		}
		return nil
	}
	for _, e := range []error{each(l.Terraform, kindDir), each(l.K8s, kindDir), each(l.Snapshots, kindDir), each(l.Plans, kindJSON)} {
		if e != nil {
			return e
		}
	}
	one := func(p *string, kind string) error {
		if *p == "" {
			return nil
		}
		root, rel, err := s.resolveLocal(l.Root, *p, kind)
		l.Dir, *p = root, rel
		return err
	}
	if err := one(&l.Config, kindYAML); err != nil {
		return err
	}
	if err := one(&l.Baseline, kindJSON); err != nil {
		return err
	}
	l.Dir = s.allow[l.Root]
	return nil
}

// jsonText: the file's first byte that is not white space is "{".
func jsonText(p string) bool {
	f, err := os.Open(p) //nolint:gosec // G304: resolved inside an allowed directory.
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	for _, c := range buf[:n] {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{':
			return true
		}
		return false
	}
	return false
}

package serve

import (
	"fmt"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// launchPattern names the launch files (os.CreateTemp replaces the *).
const launchPattern = "darb-open-*.html"

// The launch file: the only thing darb serve writes to disk (docs/SERVE.md).
// The browser opens this file, which redirects to the link, so the token
// never appears on the opener's command line, which other users of the
// machine could read. It lives in the user's cache directory (<cache>/darb,
// 0700; the file 0600), not in /tmp, which a browser installed as a Snap
// cannot read. It is removed once the token is used and when the server
// stops; files left by a run that crashed are removed at the next start,
// and their token is dead anyway (used once, or ten minutes old).

// launchFile is the path of the current launch file, if any.
type launchFile struct {
	mu   sync.Mutex
	path string
}

func (l *launchFile) set(path string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.path = path
}

// remove deletes the launch file, once.
func (l *launchFile) remove() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path != "" {
		_ = os.Remove(l.path)
		l.path = ""
	}
}

// writeLaunch writes the launch file for link in <cache>/darb, after
// removing the launch files of earlier runs, and returns its path.
func writeLaunch(cacheDir func() (string, error), link string) (string, error) {
	base, err := cacheDir()
	if err != nil {
		return "", fmt.Errorf("serve: cache directory: %w", err)
	}
	dir := filepath.Join(base, "darb")
	if merr := os.MkdirAll(dir, 0o700); merr != nil {
		return "", fmt.Errorf("serve: %w", merr)
	}
	// An existing directory: the owner's only (a directory needs its x bit).
	if cerr := os.Chmod(dir, 0o700); cerr != nil { //nolint:gosec // G302: a directory, 0700
		return "", fmt.Errorf("serve: %w", cerr)
	}
	removeStale(dir)
	f, err := os.CreateTemp(dir, launchPattern) // mode 0600
	if err != nil {
		return "", fmt.Errorf("serve: %w", err)
	}
	_, werr := f.WriteString(launchHTML(link))
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(f.Name())
		return "", fmt.Errorf("serve: write the launch file: %w %w", werr, cerr)
	}
	return f.Name(), nil
}

// removeStale removes the launch files a crashed run left (regular files
// only: never a link someone put there).
func removeStale(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, launchPattern))
	for _, m := range matches {
		if fi, err := os.Lstat(m); err == nil && fi.Mode().Type() == fs.FileMode(0) {
			_ = os.Remove(m)
		}
	}
}

// launchHTML redirects to link with a meta refresh (no script), and links
// to it in case the refresh is blocked.
func launchHTML(link string) string {
	l := html.EscapeString(link)
	return "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\n" +
		"<meta http-equiv=\"refresh\" content=\"0; url=" + l + "\">\n" +
		"<title>darb</title></head>\n<body><p><a href=\"" + l + "\">Open darb</a></p></body></html>\n"
}

package serve

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// svgNamespace is the one URL the page's code may hold: the name
// createElementNS needs for SVG elements (never fetched).
const svgNamespace = "http://www.w3.org/2000/svg"

// textAssets: the embedded files the browser reads as code or markup.
func textAssets(t *testing.T) map[string]string {
	t.Helper()
	names, err := assets()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, n := range names {
		switch path.Ext(n) {
		case ".html", ".js", ".css":
			data, err := web.ReadFile("web/" + n)
			if err != nil {
				t.Fatal(err)
			}
			out[n] = string(data)
		}
	}
	if len(out) < 4 {
		t.Fatalf("text assets: %v", names)
	}
	return out
}

var (
	anyURL   = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://[^\s"'<>)]*|//cdn|fonts\.(?:googleapis|gstatic)`)
	cssURL   = regexp.MustCompile(`url\(\s*["']?([^"')]*)`)
	htmlRef  = regexp.MustCompile(`\s(?:src|href)="([^"]*)"`)
	scriptEl = regexp.MustCompile(`<script[^>]*>`)
)

// The page loads nothing from another server: no URL in its code but the
// SVG namespace, every CSS url() and every src or href of index.html on
// this server (or a view of this page: #/findings), and no @import. The one
// other url() is index.html's own #id: the logo's gradient, in the page. The binary works offline, and the CSP
// (default-src 'self') would block anything else.
func TestAssetsAreSelfContained(t *testing.T) {
	for name, s := range textAssets(t) {
		for _, u := range anyURL.FindAllString(s, -1) {
			if u != svgNamespace || name != "js/dom.js" {
				t.Errorf("%s holds the URL %q", name, u)
			}
		}
		if strings.Contains(s, "@import") {
			t.Errorf("%s has an @import", name)
		}
		for _, m := range cssURL.FindAllStringSubmatch(s, -1) {
			if name == "index.html" && strings.HasPrefix(m[1], "#") {
				continue // the logo's gradient: a part of this page, nothing loaded
			}
			if !strings.HasPrefix(m[1], "/fonts/") {
				t.Errorf("%s: url(%s) is not a font of this server", name, m[1])
			}
		}
		if name == "index.html" {
			for _, m := range htmlRef.FindAllStringSubmatch(s, -1) {
				if strings.HasPrefix(m[1], "#") {
					continue // a view of this page
				}
				if !strings.HasPrefix(m[1], "/") || strings.HasPrefix(m[1], "//") {
					t.Errorf("index.html refers to %q", m[1])
				}
			}
		}
	}
}

// index.html has no inline code and no inline style: no style attribute or
// element, no event handler attribute, and no script without src.
func TestPageHasNoInlineCodeOrStyle(t *testing.T) {
	s := textAssets(t)["index.html"]
	for _, bad := range []string{"style=", "<style", "javascript:"} {
		if strings.Contains(s, bad) {
			t.Errorf("index.html holds %q", bad)
		}
	}
	if m := regexp.MustCompile(`\son[a-z]+=`).FindString(s); m != "" {
		t.Errorf("index.html has an event handler attribute: %q", m)
	}
	scripts := scriptEl.FindAllString(s, -1)
	if len(scripts) == 0 {
		t.Fatal("index.html loads no script")
	}
	for _, sc := range scripts {
		if !strings.Contains(sc, ` src="/`) {
			t.Errorf("index.html has an inline script: %s", sc)
		}
	}
}

// The scripts build the page with the DOM: nothing is parsed as HTML, and
// no style is set but CSS custom properties through the CSSOM.
func TestScriptsBuildTheDOM(t *testing.T) {
	styleUse := regexp.MustCompile(`\.style\b\s*(?:\.\s*(\w+)|=|\[)`)
	for name, s := range textAssets(t) {
		if path.Ext(name) != ".js" {
			continue
		}
		for _, bad := range []string{
			"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment",
			"eval(", "new Function", `setAttribute("style"`, `setAttribute('style'`, "cssText",
		} {
			if strings.Contains(s, bad) {
				t.Errorf("%s holds %q", name, bad)
			}
		}
		for _, m := range styleUse.FindAllStringSubmatch(s, -1) {
			if m[1] != "setProperty" {
				t.Errorf("%s sets a style other than through setProperty: %q", name, m[0])
			}
		}
	}
}

// isFont: whether an embedded file is a font.
func isFont(name string) bool { return path.Ext(name) == ".woff2" || path.Ext(name) == ".ttf" }

// fontRow: a row of web/fonts/README.md's table: the file and its SHA-256.
var fontRow = regexp.MustCompile("(?m)^\\| `([^`]+\\.(?:woff2|ttf))` \\|.*\\| `([0-9a-f]{64})` \\|$")

// Each embedded font is the file web/fonts/README.md lists, byte for byte
// (its SHA-256); every one is listed; each family's licence is embedded
// beside it; and the stylesheet loads exactly these files.
func TestFontsAreAsListed(t *testing.T) {
	readme, err := os.ReadFile("web/fonts/README.md")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]string{}
	for _, m := range fontRow.FindAllStringSubmatch(string(readme), -1) {
		listed[m[1]] = m[2]
	}
	names, err := assets()
	if err != nil {
		t.Fatal(err)
	}
	var embedded []string
	for _, n := range names {
		if !isFont(n) {
			continue
		}
		rel := strings.TrimPrefix(n, "fonts/")
		embedded = append(embedded, rel)
		data, err := web.ReadFile("web/" + n)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if want, ok := listed[rel]; !ok {
			t.Errorf("%s is embedded but not listed in web/fonts/README.md", rel)
		} else if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s: SHA-256 %s, README says %s", rel, got, want)
		}
		if !slices.Contains(names, path.Dir(n)+"/OFL.txt") {
			t.Errorf("%s: no OFL.txt embedded beside it", n)
		}
	}
	if len(embedded) != len(listed) || len(listed) != 6 {
		t.Errorf("embedded %v, listed %v", embedded, listed)
	}
	if _, err := web.ReadFile("web/fonts/README.md"); err == nil {
		t.Error("the fonts' README is embedded")
	}
	var loaded []string
	for _, m := range cssURL.FindAllStringSubmatch(textAssets(t)["app.css"], -1) {
		loaded = append(loaded, strings.TrimPrefix(m[1], "/fonts/"))
	}
	slices.Sort(loaded)
	slices.Sort(embedded)
	if !slices.Equal(loaded, embedded) {
		t.Errorf("app.css loads %v; embedded %v", loaded, embedded)
	}
}

// Each asset is served with its type, and with the security headers; the
// fonts' README is not served.
func TestAssetsAreServedWithTheirTypes(t *testing.T) {
	f := newFixture(t)
	names, err := assets()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		url := "/" + n
		if n == "index.html" {
			url = "/"
		}
		w := f.do(http.MethodGet, url, "", nil)
		want := assetTypes()[path.Ext(n)]
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != want || w.Header().Get("Content-Security-Policy") != csp {
			t.Errorf("%s: %d %q", url, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if w := f.do(http.MethodGet, "/fonts/README.md", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("/fonts/README.md: %d", w.Code)
	}
	// The icon a browser asks for: nothing, and no 404 on its console.
	if w := f.do(http.MethodGet, "/favicon.ico", "", nil); w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Errorf("/favicon.ico: %d, %d bytes", w.Code, w.Body.Len())
	}
}

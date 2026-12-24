package ui_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/ui"
)

// fontSums pins the vendored IBM Plex files (npm @ibm/plex-sans 2.0.0 and
// @ibm/plex-mono 2.5.0, fonts/split/woff2). They are served as immutable,
// so a file whose bytes change must get a new name, and a new entry here.
var fontSums = map[string]string{
	"IBMPlexSans-Regular-Latin1.woff2":  "bdb53f2af84b15e0a742428f5e199dacc3e6fd60776f0aebd9f700e2c97c960f",
	"IBMPlexSans-Medium-Latin1.woff2":   "668a0d9eabbfac0925f431988f56222b8b989ad66a0a78e91bc5889f73fe274a",
	"IBMPlexSans-SemiBold-Latin1.woff2": "8251b7fc61b580c2f52550fa69b3c49fb94fc333815ad301ca6b1f6d15420f85",
	"IBMPlexMono-Regular-Latin1.woff2":  "e8993d946649b9d01abb1ed06d574b19d8ea3e66b5c3948602db335c44c18e56",
	"IBMPlexMono-Medium-Latin1.woff2":   "41201b658a328b9d00368215c2f1102770f80b15952ab82631e4006255e6365d",
}

var cssURL = regexp.MustCompile(`url\(\s*["']?([^"')]+)["']?\s*\)`)

// wantFontHeaders checks a font response: the UI security headers, except
// that it may be cached.
func wantFontHeaders(t *testing.T, what string, r reply) {
	t.Helper()
	for k, v := range map[string]string{
		"Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
		"Cache-Control":           "public, max-age=31536000, immutable",
	} {
		if got := r.header.Values(k); len(got) != 1 || got[0] != v {
			t.Errorf("%s: %s = %q, want %q", what, k, got, v)
		}
	}
}

// TestFonts checks the self-hosted fonts (ADR 0015, amended): the
// stylesheet names only files of this origin, each one is embedded, is the
// pinned upstream file and is served without sign-in as a cacheable WOFF2,
// and nothing is embedded that the stylesheet does not use.
func TestFonts(t *testing.T) {
	e := newEnv(t, true)

	css := e.get(t, ui.StylePath, nil)
	if css.code != http.StatusOK {
		t.Fatalf("stylesheet = %d", css.code)
	}
	if n := strings.Count(css.body, "@font-face"); n != len(fontSums) {
		t.Errorf("stylesheet has %d @font-face rules, want %d", n, len(fontSums))
	}
	if n := strings.Count(css.body, "font-display: swap"); n != len(fontSums) {
		t.Errorf("stylesheet has %d font-display: swap, want one per @font-face (%d)", n, len(fontSums))
	}
	for _, bad := range []string{"@import", "//", "local("} {
		if strings.Contains(css.body, bad) {
			t.Errorf("stylesheet contains %q: every asset must come from this origin", bad)
		}
	}

	used := map[string]bool{}
	for _, m := range cssURL.FindAllStringSubmatch(css.body, -1) {
		ref := m[1]
		if strings.Contains(ref, ":") || strings.HasPrefix(ref, "/") || strings.Contains(ref, "..") {
			t.Errorf("stylesheet url(%s) is not relative to the stylesheet", ref)
			continue
		}
		target := path.Join(path.Dir(ui.StylePath), ref)
		if path.Dir(target)+"/" != ui.FontsPath {
			t.Errorf("stylesheet url(%s) is not under %s", ref, ui.FontsPath)
			continue
		}
		name := path.Base(target)
		used[name] = true
		want, ok := fontSums[name]
		if !ok {
			t.Errorf("stylesheet names %s, which is not a pinned font", name)
			continue
		}
		r := e.get(t, target, nil)
		if r.code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200 without sign-in", target, r.code)
			continue
		}
		wantFontHeaders(t, name, r)
		if got := r.header.Get("Content-Type"); got != "font/woff2" {
			t.Errorf("%s: Content-Type %q, want font/woff2", name, got)
		}
		if !strings.HasPrefix(r.body, "wOF2") {
			t.Errorf("%s is not a WOFF2 file", name)
		}
		if sum := sha256.Sum256([]byte(r.body)); hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s: sha256 %x, want %s (a changed font needs a new file name)", name, sum, want)
		}
	}

	embedded, err := fs.ReadDir(ui.FontFS, "static/fonts")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range embedded {
		if name := f.Name(); name != "LICENSE.txt" && !used[name] {
			t.Errorf("%s is embedded but the stylesheet does not use it", name)
		}
	}
	if len(used) != len(fontSums) {
		t.Errorf("stylesheet uses %d font files, want %d", len(used), len(fontSums))
	}

	// The licence travels with the fonts.
	lic := e.get(t, ui.FontsPath+"LICENSE.txt", nil)
	if lic.code != http.StatusOK || !strings.HasPrefix(lic.header.Get("Content-Type"), "text/plain") ||
		!strings.Contains(lic.body, "SIL OPEN FONT LICENSE Version 1.1") || !strings.Contains(lic.body, `Reserved Font Name "Plex"`) {
		t.Errorf("font licence = %d %q", lic.code, lic.header.Get("Content-Type"))
	}

	// HEAD answers like GET, without the body.
	head := e.send(t, http.MethodHead, ui.FontsPath+"IBMPlexSans-Regular-Latin1.woff2", nil, nil)
	if head.code != http.StatusOK || head.body != "" || head.header.Get("Content-Length") != "21300" {
		t.Errorf("HEAD font = %d, %d bytes, Content-Length %q", head.code, len(head.body), head.header.Get("Content-Length"))
	}

	// Anything else under the fonts path is a 404 that is not cached.
	for _, p := range []string{"nope.woff2", "style.css", "LICENSE.txt.woff2", "..%2fstyle.css", "sub/IBMPlexSans-Regular-Latin1.woff2"} {
		r := e.get(t, ui.FontsPath+p, nil)
		if p == "sub/IBMPlexSans-Regular-Latin1.woff2" {
			// Not a font route: the catch-all sends an anonymous caller to sign-in.
			if r.code != http.StatusSeeOther {
				t.Errorf("GET %s%s = %d, want 303", ui.FontsPath, p, r.code)
			}
			continue
		}
		if r.code != http.StatusNotFound {
			t.Errorf("GET %s%s = %d, want 404", ui.FontsPath, p, r.code)
		}
		wantHeaders(t, "unknown font "+p, r)
	}
}

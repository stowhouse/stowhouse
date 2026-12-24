package composer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func bodyOf(b []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

// TestParsePath: names are folded, and nothing that leads elsewhere is a
// path.
func TestParsePath(t *testing.T) {
	id := strings.Repeat("0a", 20)
	for p, want := range map[string]ref{
		"packages.json":                          {kind: kindRoot},
		"api/security-advisories/":               {kind: kindAdvisories},
		"p2/Acme/Web.json":                       {kind: kindMetadata, name: "acme/web"},
		"p2/acme/web~dev.json":                   {kind: kindMetadata, name: "acme/web", dev: true},
		"dists/acme/web.zip":                     {kind: kindDist, name: "acme/web"},
		"dists/acme/web/v1.0.0.zip":              {kind: kindDist, name: "acme/web", version: "v1.0.0"},
		"dists/acme/web/1.0/" + id + ".zip":      {kind: kindDist, name: "acme/web", version: "1.0", id: id},
		"dists/acme/web/dev-a/b/h" + id + ".zip": {kind: kindDist, name: "acme/web", version: "dev-a/b", id: "h" + id},
		"p2/web.json":                            {},
		"p2/acme/web":                            {},
		"p2/acme/../web.json":                    {},
		"dists/acme/web/1.0.0/../x.zip":          {},
		"dists/acme/web/not a version.zip":       {},
		"dists/acme/web/1.0.0#x.zip":             {},
		"dists/acme/web/dev-a//b.zip":            {},
		"dists/acme/web/1.0.0.tar":               {},
		"":                                       {},
	} {
		if got := parsePath(p); got != want {
			t.Errorf("parsePath(%q) = %+v, want %+v", p, got, want)
		}
	}
}

// TestMinify: expanding undoes it, also when members come and go, and a
// small document cannot stand for one without bounds.
func TestMinify(t *testing.T) {
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	full := []members{{"version": raw(`"3"`), "a": raw(`1`), "b": raw(`{"x":1}`)}, {"version": raw(`"2"`), "a": raw(`1`)}, {"version": raw(`"1"`), "a": raw(`2`), "b": raw(`{}`)}}
	small := minify(full)
	if string(small[1]["b"]) != unset || small[1]["a"] != nil {
		t.Errorf("minify = %s", small)
	}
	got, err := expand(small)
	if err != nil || !reflect.DeepEqual(got, full) {
		t.Errorf("expand(minify) = %s %v, want %s", got, err, full)
	}
	big := members{}
	for i := range 1000 {
		big[fmt.Sprint(i)] = raw("1")
	}
	many := make([]members, maxMembers/1000+1)
	many[0] = big
	if _, err := expand(many); err == nil {
		t.Error("a document was expanded without a bound")
	}
}

// TestParseDocument: the wrong document is an error, not a package without
// versions.
func TestParseDocument(t *testing.T) {
	for doc, want := range map[string]string{
		`{"packages":{"acme/other":[]}}`:                       "of another package",
		`{"packages":{"acme/web":[]},"minified":"composer/9"}`: "minified as",
		`<html>`:                       "acme/web",
		`{"packages":{"Acme/Web":[]}}`: "",
	} {
		_, _, err := parseDocument(strings.NewReader(doc), "acme/web")
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", doc, err, want)
		}
	}
	got := checkAdvisories(json.RawMessage(`[{"advisoryId":"A","affectedVersions":"<2","link":"x"}]`))
	if string(got) != `[{"advisoryId":"A","affectedVersions":"\u003c2"}]` {
		t.Errorf("advisories %s", got)
	}
}

// TestLicences: a list is a choice, and Composer's operators are SPDX's.
func TestLicences(t *testing.T) {
	for in, want := range map[string]string{
		`"MIT"`: "MIT", `["MIT"]`: "MIT", `["MIT","GPL-2.0-only"]`: "MIT OR GPL-2.0-only", `"(MIT or GPL-3.0-or-later)"`: "(MIT OR GPL-3.0-or-later)",
		`["MIT and BSD-3-Clause","ISC"]`: "(MIT AND BSD-3-Clause) OR ISC", `[]`: "", `{}`: "", `[""]`: "", ``: "",
	} {
		if got := strings.Join(licences(json.RawMessage(in)), "|"); got != want {
			t.Errorf("licences(%s) = %q, want %q", in, got, want)
		}
	}
}

// TestPublished: the later of the two times counts, and without the
// repository's own, first sight does too.
func TestPublished(t *testing.T) {
	early, late := "2020-01-01T00:00:00+00:00", "2021-01-01T00:00:00+00:00"
	for _, c := range []struct {
		time, seen string
		want       string
		first      bool
	}{{early, late, late, false}, {late, early, late, false}, {early, "", early, true}, {"", late, late, false}, {"", "", "", true}, {"x", "y", "", true}} {
		got, first := published(members{"time": quoted(c.time), "published-time": quoted(c.seen)})
		want, _ := time.Parse(time.RFC3339, c.want)
		if !got.Equal(want) || first != c.first {
			t.Errorf("published(%q, %q) = %v %v, want %v %v", c.time, c.seen, got, first, want, c.first)
		}
	}
}

type entry struct {
	name, body string
	mode       os.FileMode
}

func zipped(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(e.mode | 0o644)
		w, err := zw.CreateHeader(h)
		if err == nil && e.body != "" {
			_, err = io.WriteString(w, e.body)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestReadZip: where the composer.json is found, and what is refused.
func TestReadZip(t *testing.T) {
	const ok = `{"name":"Acme/Web","version":"1.0","require":[],"license":"MIT","scripts":{"x":"y"},"repositories":[]}`
	for what, c := range map[string]struct {
		zip  []byte
		want string
	}{
		"at the root":     {zipped(t, entry{name: "composer.json", body: ok}, entry{name: "src/a.php", body: "x"}), ""},
		"one directory":   {zipped(t, entry{name: "web-1/"}, entry{name: "web-1/composer.json", body: ok}, entry{name: "web-1/a", body: "x"}), ""},
		"link inside":     {zipped(t, entry{name: "composer.json", body: ok}, entry{name: "bin/x", body: "../composer.json", mode: os.ModeSymlink}), ""},
		"two directories": {zipped(t, entry{name: "a/composer.json", body: ok}, entry{name: "b/x", body: "x"}), "no composer.json"},
		"too deep":        {zipped(t, entry{name: "a/b/composer.json", body: ok}), "no composer.json"},
		"none":            {zipped(t, entry{name: "readme", body: "x"}), "no composer.json"},
		"not a zip":       {[]byte("hello"), "zip"},
		"leads out":       {zipped(t, entry{name: "composer.json", body: ok}, entry{name: "../x", body: "x"}), "leads out"},
		"link out":        {zipped(t, entry{name: "composer.json", body: ok}, entry{name: "l", body: "../x", mode: os.ModeSymlink}), "leads out"},
		"absolute link":   {zipped(t, entry{name: "composer.json", body: ok}, entry{name: "l", body: "/etc/passwd", mode: os.ModeSymlink}), "leads out"},
		"twice":           {zipped(t, entry{name: "composer.json", body: ok}, entry{name: "./composer.json", body: ok}), "twice"},
		"a pipe":          {zipped(t, entry{name: "composer.json", body: ok}, entry{name: "p", mode: os.ModeNamedPipe}), "neither"},
		"no name":         {zipped(t, entry{name: "composer.json", body: `{}`}), "vendor/package"},
		"not JSON":        {zipped(t, entry{name: "composer.json", body: `{`}), "composer.json"},
		"bad links":       {zipped(t, entry{name: "composer.json", body: `{"name":"a/b","require":{"x":1}}`}), "require"},
		"metapackage":     {zipped(t, entry{name: "composer.json", body: `{"name":"a/b","type":"metapackage"}`}), "metapackage"},
		"large manifest":  {zipped(t, entry{name: "composer.json", body: strings.Repeat(" ", maxManifestBytes) + ok}), "larger than"},
	} {
		m, err := readZip(bytes.NewReader(c.zip), int64(len(c.zip)))
		if c.want != "" {
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", what, err, c.want)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if m.str("name") != "acme/web" || m["scripts"] != nil || m["repositories"] != nil || m["require"] != nil {
			t.Errorf("%s: kept %s", what, m)
		}
	}
}

func FuzzReadZip(f *testing.F) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create("composer.json")
	_, _ = io.WriteString(w, `{"name":"a/b"}`)
	_ = zw.Close()
	f.Add(b.Bytes())
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = readZip(bytes.NewReader(b), int64(len(b)))
		_, _ = zipComment(bytes.NewReader(b), int64(len(b)))
	})
}

func FuzzParseDocument(f *testing.F) {
	f.Add([]byte(`{"packages":{"acme/web":[{"version":"1.0.0","dist":{"type":"zip","url":"/x"}},{"version":"dev-x"}]},"minified":"composer/2.0"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		vs, _, err := parseDocument(bytes.NewReader(b), "acme/web")
		if err != nil {
			return
		}
		for _, rel := range readReleases("acme/web", vs, "https://up.example").releases {
			rel.setDist("acme/web", "https://stow.example")
			if rel.dist != nil && parsePath(distPath("acme/web", rel.version, rel.id)) != (ref{kind: kindDist, name: "acme/web", version: rel.version, id: rel.id}) {
				t.Errorf("the zip of %q has no path", rel.version)
			}
		}
	})
}

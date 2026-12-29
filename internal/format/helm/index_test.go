package helm

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// anyHost resolves references against https://up.example/repo/ and allows
// that host only.
func anyHost(ref string) (string, bool) {
	switch {
	case strings.HasPrefix(ref, "oci://"):
		return "", false
	case strings.Contains(ref, "://"):
		return ref, strings.HasPrefix(ref, "https://up.example/")
	}
	return "https://up.example/repo/" + ref, true
}

func parse(t testing.TB, doc string) (*index, *indexBuilder, error) {
	t.Helper()
	b := newIndexBuilder(anyHost)
	if err := parseIndex(strings.NewReader(doc), int64(len(doc)), b); err != nil {
		return nil, b, err
	}
	return b.finish("x"), b, nil
}

func listOf(x *index) string {
	var out []string
	for _, c := range x.charts {
		for _, r := range c.releases {
			out = append(out, c.name+"@"+r.version)
		}
	}
	return strings.Join(out, " ")
}

// renderIndex is x as a repository without policy serves it.
func renderIndex(t testing.TB, x *index) []byte {
	t.Helper()
	var lines []indexLine
	for _, c := range x.charts {
		raw := make([][]byte, len(c.releases))
		for i, r := range c.releases {
			raw[i] = r.line
		}
		lines = append(lines, newLine(c.name, raw))
	}
	body, err := render(lines, indexTail{Generated: x.generated})
	if err != nil {
		t.Fatal(err)
	}
	return unpack(t, body)
}

const sha1of = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func entry(name, vers, more string) string {
	return "  - name: " + name + "\n    version: " + vers + "\n    urls:\n    - " + name + "-" + vers + ".tgz\n" + more
}

func TestParseIndex(t *testing.T) {
	head := "apiVersion: v1\nentries:\n"
	for _, tc := range []struct {
		what, doc, want string
		dropped         int
	}{
		{"block style", head + "  web:\n" + entry("web", "1.0.0", "") + entry("web", "v1.10.0", "") + entry("web", "1.9.0", "") + "generated: \"2026-01-01T00:00:00Z\"\n",
			"web@v1.10.0 web@1.9.0 web@1.0.0", 0},
		{"deeper lists, comments, CRLF", strings.ReplaceAll("# made by hand\n---\napiVersion: v1 # yes\nentries: # all\n  'web':\n    - name: web\n      version: 1.0.0\n      urls: [web.tgz]\n\n  \"api\": # two\n    -\n      name: api\n      version: 2.0.0\n      urls: [api.tgz]\n", "\n", "\r\n"),
			"api@2.0.0 web@1.0.0", 0},
		{"entries first, no charts", "entries: {}\napiVersion: v1\n", "", 0},
		{"chart without versions", head + "  web: []\n  api:\n" + entry("api", "1.0.0", ""), "api@1.0.0", 0},
		{"other keys", "serverInfo:\n  contextPath: /x\n" + head + "  web:\n" + entry("web", "1.0.0", ""), "web@1.0.0", 0},
		{"flow style, through the tree", "{apiVersion: v1, entries: {web: [{name: web, version: 1.0.0, urls: [web.tgz]}]}}", "web@1.0.0", 0},
		{"entry in flow style", head + "  web:\n  - {name: web, version: 1.0.0, urls: [web.tgz]}\n", "web@1.0.0", 0},
		{"JSON", `{"apiVersion":"v1","entries":{"web":[{"name":"web","version":"1.0.0","urls":["web.tgz"]}],"none":null},"generated":"2026-01-01T00:00:00Z"}`, "web@1.0.0", 0},
		{"build metadata", head + "  web:\n" + entry("web", "1.0.0+b1", "") + entry("web", "1.0.0-rc.1", ""), "web@1.0.0+b1 web@1.0.0-rc.1", 0},
		{"the first of two equal versions", head + "  web:\n" + entry("web", "1.0.0", "    description: a\n") + entry("web", "1.0.0", "    description: b\n"), "web@1.0.0", 0},
		{"a block scalar that looks like an index", head + "  web:\n" + entry("web", "1.0.0", "    description: |\n      entries:\n        evil:\n        - name: evil\n"), "web@1.0.0", 0},

		{"not SemVer", head + "  web:\n" + entry("web", "1.0", "") + entry("web", "latest", "") + entry("web", "=1.0.0", "") + entry("web", "2.0.0", ""), "web@2.0.0", 3},
		{"another chart's name", head + "  web:\n" + entry("api", "1.0.0", "") + entry("web", "1.0.0", ""), "web@1.0.0", 1},
		{"a name that is a path", head + "  \"../web\":\n" + entry("\"../web\"", "1.0.0", ""), "", 1},
		{"a bad digest", head + "  web:\n" + entry("web", "1.0.0", "    digest: abc\n") + entry("web", "1.0.1", "    digest: "+sha1of+"\n") + entry("web", "1.0.2", "    digest: sha256:"+strings.ToUpper(sha1of)+"\n"),
			"web@1.0.2 web@1.0.1", 1},
		{"only an oci URL", head + "  web:\n  - name: web\n    version: 1.0.0\n    urls: [\"oci://reg.example/web:1.0.0\"]\n", "", 1},
		{"no URL", head + "  web:\n  - name: web\n    version: 1.0.0\n", "", 1},
		{"an alias", head + "  web:\n" + entry("web", "1.0.0", "    keywords: &k [a]\n    sources: *k\n") + entry("web", "2.0.0", ""), "web@2.0.0", 1},
		{"a field of the wrong type", head + "  web:\n" + entry("web", "1.0.0", "    keywords: {a: b}\n") + entry("web", "2.0.0", ""), "web@2.0.0", 1},
		{"an entry over the bound", head + "  web:\n" + entry("web", "1.0.0", strings.Repeat("    # "+strings.Repeat("x", 1000)+"\n", 1100)) + entry("web", "2.0.0", ""), "web@2.0.0", 1},
	} {
		t.Run(tc.what, func(t *testing.T) {
			x, b, err := parse(t, tc.doc)
			if err != nil {
				t.Fatal(err)
			}
			if got := listOf(x); got != tc.want || b.dropped != tc.dropped {
				t.Fatalf("got %q with %d dropped %q, want %q with %d", got, b.dropped, b.examples, tc.want, tc.dropped)
			}
			parseServed(t, renderIndex(t, x))
		})
	}
}

func TestParseIndexRefused(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\n"
	for c := 'b'; c < 'j'; c++ {
		bomb += fmt.Sprintf("%c: &%c [*%c,*%c,*%c,*%c,*%c,*%c,*%c,*%c,*%c]\n", c, c, c-1, c-1, c-1, c-1, c-1, c-1, c-1, c-1, c-1)
	}
	for what, doc := range map[string]string{
		"empty":                  "",
		"HTML":                   "<!DOCTYPE html>\n<html><body>Sign in</body></html>\n",
		"not YAML":               "entries: [\n",
		"alias bomb in the tree": "? x\n: y\n" + bomb + "entries: {}\n",
		"aliased entries":        "x: &x\n  web: []\nentries: *x\n",
		"entries is a list":      "entries:\n- web\n",
		"JSON cut short":         `{"entries":{"web":[{"name":"web"`,
		"JSON with more after":   `{"entries":{}} {}`,
		"a very long line":       "entries:\n  web: \"" + strings.Repeat("x", maxEntryBytes+1) + "\"\n",
	} {
		if x, _, err := parse(t, doc); !errors.Is(err, errMalformed) {
			t.Errorf("%s: got %v, %v; want errMalformed", what, x, err)
		}
	}
	// A bomb among keys nobody reads is never expanded.
	if x, _, err := parse(t, bomb+"entries:\n  web:\n"+entry("web", "1.0.0", "")); err != nil || listOf(x) != "web@1.0.0" {
		t.Errorf("index after an alias bomb: %v", err)
	}
}

// TestParseLargeIndex reads an index over the size a YAML tree is built
// for, in both syntaxes, and refuses an unknown layout of that size.
func TestParseLargeIndex(t *testing.T) {
	var b strings.Builder
	b.WriteString("apiVersion: v1\nentries:\n")
	n := 0
	for i := 0; b.Len() <= maxTreeBytes; i++ {
		name := fmt.Sprintf("chart-%05d", i)
		b.WriteString("  " + name + ":\n")
		for v := range 10 {
			b.WriteString(entry(name, fmt.Sprintf("1.%d.0", v), "    digest: "+sha1of+"\n    description: "+strings.Repeat("words ", 20)+"\n"))
			n++
		}
	}
	x, _, err := parse(t, b.String())
	if err != nil {
		t.Fatal(err)
	}
	count := func(x *index) (n int) {
		for _, c := range x.charts {
			n += len(c.releases)
		}
		return n
	}
	if count(x) != n {
		t.Fatalf("%d versions, want %d", count(x), n)
	}
	again, _, err := parse(t, string(renderIndex(t, x)))
	if err != nil || count(again) != n {
		t.Fatalf("the served index read again: %v", err)
	}
	if _, _, err := parse(t, "{\n"+strings.Repeat("# x\n", maxTreeBytes/4+1)+"entries: {}}"); !errors.Is(err, errMalformed) {
		t.Fatalf("a large index in flow style: %v, want errMalformed", err)
	}
}

func TestTooManyEntries(t *testing.T) {
	b := newIndexBuilder(nil)
	b.entries = maxEntries
	doc := "entries:\n  web:\n" + entry("web", "1.0.0", "")
	if err := parseIndex(strings.NewReader(doc), int64(len(doc)), b); !errors.Is(err, errMalformed) {
		t.Fatalf("got %v, want errMalformed", err)
	}
}

// TestServedIndex checks what an entry becomes: a URL of this server's
// own, the digest, only Helm's fields, and text both parsers read alike.
func TestServedIndex(t *testing.T) {
	odd := "\\u0085 \\u2028 \\ufeff \\x7f tab\\t 'q' \\\"dq\\\" <&> é \\U0001F600"
	x, _, err := parse(t, "apiVersion: v1\nentries:\n  web:\n"+
		"  - name: web\n    version: 1.0.0\n    urls: [\"https://cdn.example/web.tgz\", \"https://up.example/other/web.tgz\"]\n"+
		"    created: \"2026-01-02T03:04:05Z\"\n    digest: "+sha1of+"\n    appVersion: 1.0\n    evil: field\n    description: \""+odd+"\"\n"+
		"    annotations:\n      artifacthub.io/license: Apache-2.0\n      ? "+strings.Repeat("k", 2000)+"\n      : x\n"+
		"generated: \"2026-01-01T00:00:00Z\"\n")
	if err != nil {
		t.Fatal(err)
	}
	r := x.charts[0].releases[0]
	if r.url != "https://up.example/other/web.tgz" {
		t.Errorf("url = %q, want the first one on an allowed host", r.url)
	}
	if len(r.licences) != 1 || r.licences[0] != "Apache-2.0" {
		t.Errorf("licences = %q", r.licences)
	}
	doc := renderIndex(t, x)
	if bytes.Contains(doc, []byte("evil")) || bytes.Contains(doc, []byte("example")) {
		t.Errorf("the served index holds unknown fields or upstream URLs:\n%s", doc)
	}
	got := parseServed(t, doc)
	e := got.Entries["web"][0]
	if got.APIVersion != "v1" || got.Generated != "2026-01-01T00:00:00Z" || e.Created != "2026-01-02T03:04:05Z" ||
		len(e.URLs) != 1 || e.URLs[0] != "charts/web/web-1.0.0.tgz" || e.Digest != sha1of || e.AppVersion != "1.0" || e.APIVersion != "v1" {
		t.Errorf("entry = %+v", e)
	}
	if want := "\u0085 \u2028 \ufeff \x7f tab\t 'q' \"dq\" <&> é \U0001F600"; e.Description != want {
		t.Errorf("description = %q, want %q", e.Description, want)
	}
	if len(e.Annotations) != 1 {
		t.Errorf("annotations = %d, want the one a YAML key can hold", len(e.Annotations))
	}
	if again := renderIndex(t, x); !bytes.Equal(doc, again) {
		t.Error("two renderings differ")
	}
}

func TestNamesVersionsPaths(t *testing.T) {
	for _, p := range []string{"charts/web/web-1.0.0.tgz", "charts/web/web-v1.0.0-rc.1+b.2.tgz.prov", "charts/a-1.0.0/a-1.0.0-2.0.0.tgz", "charts/_x.Y/_x.Y-1.0.0.tgz"} {
		c, ok := parseChartPath(p)
		if !ok || c.path() != p || !HostedFilePath(c.name, c.version, p) || HostedFilePath(c.name, "9.9.9", p) {
			t.Errorf("parseChartPath(%q) = %+v, %v", p, c, ok)
		}
	}
	for _, p := range []string{"", "web-1.0.0.tgz", "charts/web/api-1.0.0.tgz", "charts/web/web-1.0.tgz", "charts/web/web-1.0.0", "charts/../web/web-1.0.0.tgz",
		"charts/.web/.web-1.0.0.tgz", "charts/-w/-w-1.0.0.tgz", "charts/web/x/web-1.0.0.tgz", "charts/web/web- 1.0.0.tgz", "charts/web/web-1.0.0.tgz.prov.prov",
		"charts/" + strings.Repeat("a", maxNameLen+1) + "/" + strings.Repeat("a", maxNameLen+1) + "-1.0.0.tgz"} {
		if c, ok := parseChartPath(p); ok {
			t.Errorf("parseChartPath(%q) = %+v, want a refusal", p, c)
		}
	}
	key := func(s string) string {
		v, ok := parseVersion(s)
		if !ok {
			t.Fatalf("parseVersion(%q) refused", s)
		}
		return precedenceKey(v)
	}
	if key("v1.0.0+a") != key("1.0.0+b") || key("1.0.0") == key("1.0.0-rc.1") {
		t.Error("precedenceKey does not follow SemVer precedence")
	}
	if c, ok := parseUploadName("my-chart-1.2.3-rc.1.tgz"); !ok || c.name != "my-chart" || c.version != "1.2.3-rc.1" {
		t.Errorf("parseUploadName = %+v, %v", c, ok)
	}
}

// TestParseUploadNameBounded: the longest name a chart can have is split,
// and a name of megabytes of '-', which a form may hold, is refused without
// a pass over it for each one.
func TestParseUploadNameBounded(t *testing.T) {
	name, vers := strings.Repeat("a", maxNameLen), "1.0.0-"+strings.Repeat("b", maxVersionLen-len("1.0.0-"))
	if c, ok := parseUploadName(name + "-" + vers + ".tgz" + ProvSuffix); !ok || c.name != name || c.version != vers || !c.prov {
		t.Errorf("the longest name = %+v, %v", c, ok)
	}
	long := strings.Repeat("-", 4<<20)
	if n := testing.AllocsPerRun(1, func() {
		if _, ok := parseUploadName(long); ok {
			t.Error("a name of 4 MiB of '-' was accepted")
		}
	}); n != 0 {
		t.Errorf("refusing it took %v allocations, want none", n)
	}
}

func TestAcceptsGzip(t *testing.T) {
	for v, want := range map[string]bool{"": false, "gzip": true, "br, GZIP;q=0.5": true, "gzip;q=0": false, "gzip; q=0.0": false, "identity": false} {
		if acceptsGzip([]string{v}) != want {
			t.Errorf("acceptsGzip(%q) = %v", v, !want)
		}
	}
}

func FuzzParseIndex(f *testing.F) {
	f.Add("apiVersion: v1\nentries:\n  web:\n" + entry("web", "1.0.0", "    digest: "+sha1of+"\n") + "generated: x\n")
	f.Add(`{"entries":{"web":[{"name":"web","version":"1.0.0","urls":["web.tgz"]}]}}`)
	f.Add("{entries: {web: [{name: web, version: 1.0.0, urls: [w]}]}}")
	f.Fuzz(func(t *testing.T, doc string) {
		x, _, err := parse(t, doc)
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("error of another kind: %v", err)
			}
			return
		}
		// Whatever is accepted is served as an index both parsers read
		// the same charts from, and which reads back as itself.
		out := renderIndex(t, x)
		if got := parseServed(t, out).list(); len(strings.Fields(got)) != len(strings.Fields(listOf(x))) {
			t.Fatalf("served %q, parsed %q", got, listOf(x))
		}
		again, _, err := parse(t, string(out))
		if err != nil || listOf(again) != listOf(x) {
			t.Fatalf("read back as %v, %v", again, err)
		}
	})
}

func FuzzReadChart(f *testing.F) {
	f.Add(fakeupstream.HelmChart(f, "web", "1.0.0", ""))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := readChart(bytes.NewReader(b))
		if err == nil && (!validName(m.Name) || m.APIVersion == "") {
			t.Fatalf("accepted %+v", m)
		}
		if err != nil && !errors.Is(err, errChart) {
			t.Fatalf("error of another kind: %v", err)
		}
	})
}

// zeros is n zero bytes.
func zeros(n int64) io.Reader { return io.LimitReader(zeroReader{}, n) }

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestRenderQuotesChartName(t *testing.T) {
	r, err := render([]indexLine{{name: `bad"name\here`, entries: []byte(`[]`)}}, indexTail{})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(r.gz))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("rendered index is not valid JSON: %v\n%s", err, raw)
	}
	if _, ok := doc.Entries[`bad"name\here`]; !ok {
		t.Fatalf("missing escaped chart key in %v", doc.Entries)
	}
}

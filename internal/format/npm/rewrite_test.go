package npm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testView(abbreviated bool, refused ...string) *view {
	v := &view{
		abbreviated: abbreviated,
		refused:     map[string]bool{},
		tarballURL:  func(ver string) string { return "https://stow.test/r/p/-/p-" + ver + ".tgz" },
	}
	for _, r := range refused {
		v.refused[r] = true
	}
	return v
}

// runRewrite scans doc, sets latest as the handler does, and rewrites it.
func runRewrite(t *testing.T, doc string, v *view) (string, *summary, error) {
	t.Helper()
	sum, err := scan(strings.NewReader(doc))
	if err != nil {
		return "", nil, err
	}
	if len(v.refused) > 0 {
		v.latest = pickLatest(sum.versions, v.refused)
	}
	if v.modified == "" {
		v.modified = sum.modified
	}
	var out bytes.Buffer
	if err := rewrite(strings.NewReader(doc), &out, v); err != nil {
		return "", sum, err
	}
	return strings.TrimSuffix(out.String(), "\n"), sum, nil
}

// TestRewriteFlagNotBoolean checks a manifest flag with an object or an array
// for its value: what is in the manifest after it must not be read as
// versions, which policy never judged.
func TestRewriteFlagNotBoolean(t *testing.T) {
	for _, flag := range []string{"hasInstallScript", "_hasShrinkwrap", "gypfile"} {
		for _, value := range []string{`{"x":1}`, `{}`, `[1]`, `["x",{"y":2}]`, `1`, `null`, `false`} {
			doc := `{"name":"p","versions":{"1.0.0":{"version":"1.0.0","` + flag + `":` + value + `,"dist":{"shasum":"aa"},` +
				`"8.8.8":{"version":"8.8.8","dist":{}}},"2.0.0":{"version":"2.0.0","dist":{}}}}`
			want := `{"name":"p","versions":{"1.0.0":{"version":"1.0.0","dist":{"shasum":"aa","tarball":"https://stow.test/r/p/-/p-1.0.0.tgz"}},` +
				`"2.0.0":{"version":"2.0.0","dist":{"tarball":"https://stow.test/r/p/-/p-2.0.0.tgz"}}}}`
			if got, _, err := runRewrite(t, doc, testView(true)); err != nil || got != want {
				t.Errorf("%s %s: %v\n got %s\nwant %s", flag, value, err, got, want)
			}
		}
	}
}

func TestRewrite(t *testing.T) {
	const timeAfter = `{"name":"p","dist-tags":{"latest":"1.2.0","next":"2.0.0-rc.1","old":"1.0.0"},` +
		`"versions":{"1.0.0":{"name":"p","version":"1.0.0","dist":{"tarball":"https://up/p-1.0.0.tgz","shasum":"aa"}},` +
		`"1.1.0":{"name":"p","version":"1.1.0","dist":{"tarball":"https://up/p-1.1.0.tgz"}},` +
		`"1.2.0":{"name":"p","version":"1.2.0","dist":{"tarball":"https://up/p-1.2.0.tgz"}},` +
		`"2.0.0-rc.1":{"name":"p","version":"2.0.0-rc.1","dist":{"tarball":"https://up/p-2.0.0-rc.1.tgz"}}},` +
		`"readme":"hello","time":{"created":"2020-01-01T00:00:00.000Z","modified":"2020-05-01T00:00:00.000Z",` +
		`"1.0.0":"2020-01-01T00:00:00.000Z","1.1.0":"2020-02-01T00:00:00.000Z","1.2.0":"2020-03-01T00:00:00.000Z",` +
		`"2.0.0-rc.1":"2020-04-01T00:00:00.000Z"}}`
	const timeBefore = `{"time":{"modified":"2021-01-01T00:00:00Z","1.0.0":"2020-01-01T00:00:00Z","2.0.0":"2021-01-01T00:00:00Z"},` +
		`"name":"q","versions":{"1.0.0":{"version":"1.0.0","dist":{"tarball":"t"}},"2.0.0":{"version":"2.0.0","dist":{"tarball":"t"}}},` +
		`"dist-tags":{"latest":"2.0.0"}}`
	cases := []struct {
		name        string
		doc         string
		abbreviated bool
		refused     []string
		want        string
	}{
		{
			name: "nothing refused rewrites tarballs only",
			doc:  timeAfter,
			want: `{"name":"p","dist-tags":{"latest":"1.2.0","next":"2.0.0-rc.1","old":"1.0.0"},` +
				`"versions":{"1.0.0":{"name":"p","version":"1.0.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.0.0.tgz","shasum":"aa"}},` +
				`"1.1.0":{"name":"p","version":"1.1.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.1.0.tgz"}},` +
				`"1.2.0":{"name":"p","version":"1.2.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.2.0.tgz"}},` +
				`"2.0.0-rc.1":{"name":"p","version":"2.0.0-rc.1","dist":{"tarball":"https://stow.test/r/p/-/p-2.0.0-rc.1.tgz"}}},` +
				`"readme":"hello","time":{"created":"2020-01-01T00:00:00.000Z","modified":"2020-05-01T00:00:00.000Z",` +
				`"1.0.0":"2020-01-01T00:00:00.000Z","1.1.0":"2020-02-01T00:00:00.000Z","1.2.0":"2020-03-01T00:00:00.000Z",` +
				`"2.0.0-rc.1":"2020-04-01T00:00:00.000Z"}}`,
		},
		{
			name:    "latest refused is repointed, other tags removed",
			doc:     timeAfter,
			refused: []string{"1.2.0", "2.0.0-rc.1", "1.0.0"},
			want: `{"name":"p","dist-tags":{"latest":"1.1.0"},` +
				`"versions":{"1.1.0":{"name":"p","version":"1.1.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.1.0.tgz"}}},` +
				`"readme":"hello","time":{"created":"2020-01-01T00:00:00.000Z","modified":"2020-05-01T00:00:00.000Z",` +
				`"1.1.0":"2020-02-01T00:00:00.000Z"}}`,
		},
		{
			name:        "abbreviated keeps corgi members and adds modified",
			doc:         timeAfter,
			abbreviated: true,
			refused:     []string{"1.2.0"},
			want: `{"name":"p","dist-tags":{"latest":"1.1.0","next":"2.0.0-rc.1","old":"1.0.0"},` +
				`"versions":{"1.0.0":{"name":"p","version":"1.0.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.0.0.tgz","shasum":"aa"}},` +
				`"1.1.0":{"name":"p","version":"1.1.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.1.0.tgz"}},` +
				`"2.0.0-rc.1":{"name":"p","version":"2.0.0-rc.1","dist":{"tarball":"https://stow.test/r/p/-/p-2.0.0-rc.1.tgz"}}},` +
				`"modified":"2020-05-01T00:00:00.000Z"}`,
		},
		{
			name:    "time before versions",
			doc:     timeBefore,
			refused: []string{"2.0.0"},
			want: `{"time":{"modified":"2021-01-01T00:00:00Z","1.0.0":"2020-01-01T00:00:00Z"},"name":"q",` +
				`"versions":{"1.0.0":{"version":"1.0.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.0.0.tgz"}}},` +
				`"dist-tags":{"latest":"1.0.0"}}`,
		},
		{
			name:    "only prereleases left: latest is the highest prerelease",
			doc:     `{"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{},"1.1.0-beta.2":{},"1.1.0-beta.10":{}}}`,
			refused: []string{"1.0.0"},
			want: `{"dist-tags":{"latest":"1.1.0-beta.10"},"versions":{` +
				`"1.1.0-beta.2":{"dist":{"tarball":"https://stow.test/r/p/-/p-1.1.0-beta.2.tgz"}},` +
				`"1.1.0-beta.10":{"dist":{"tarball":"https://stow.test/r/p/-/p-1.1.0-beta.10.tgz"}}}}`,
		},
		{
			name: "manifest whose version disagrees with its key is dropped",
			doc:  `{"versions":{"1.0.0":{"version":"1.0.0"},"1.0.1":{"version":"6.6.6"},"1.0.2":{"version":1}}}`,
			want: `{"versions":{"1.0.0":{"version":"1.0.0","dist":{"tarball":"https://stow.test/r/p/-/p-1.0.0.tgz"}}}}`,
		},
		{
			name:        "abbreviated derives hasInstallScript and drops false shrinkwrap",
			doc:         `{"versions":{"1.0.0":{"scripts":{"test":"x","postinstall":"y"},"_hasShrinkwrap":false,"readme":"r","dependencies":{}},"2.0.0":{"gypfile":true,"_hasShrinkwrap":true,"dependencies":{"a":"1"}}}}`,
			abbreviated: true,
			want: `{"versions":{"1.0.0":{"dist":{"tarball":"https://stow.test/r/p/-/p-1.0.0.tgz"},"hasInstallScript":true},` +
				`"2.0.0":{"_hasShrinkwrap":true,"dependencies":{"a":"1"},"dist":{"tarball":"https://stow.test/r/p/-/p-2.0.0.tgz"},"hasInstallScript":true}}}`,
		},
		{
			name: "null versions and odd dist-tags survive",
			doc:  `{"name":"z","versions":null,"dist-tags":{"latest":7,"beta":"9.9.9"}}`,
			want: `{"name":"z","versions":null,"dist-tags":{"beta":"9.9.9"}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := runRewrite(t, tc.doc, testView(tc.abbreviated, tc.refused...))
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestScan(t *testing.T) {
	doc := `{"versions":{"1.0.0":{"a":[1,2,{"b":null}]},"2.0.0":{}},"time":{"created":"2020-01-01T00:00:00Z",` +
		`"modified":"m","1.0.0":"2020-01-02T03:04:05.678Z","2.0.0":"not a time","unpublished":{"time":"t","versions":["0.1.0"]}}}`
	s, err := scan(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.versions, ",") != "1.0.0,2.0.0" || s.modified != "m" || s.unpublished == nil || s.unpublished.Time != "t" {
		t.Errorf("summary %+v", s)
	}
	if got := s.published["1.0.0"]; !got.Equal(time.Date(2020, 1, 2, 3, 4, 5, 678e6, time.UTC)) {
		t.Errorf("1.0.0 published %v", got)
	}
	if _, ok := s.published["2.0.0"]; ok {
		t.Error("unparseable time kept")
	}
}

func TestScanMalformed(t *testing.T) {
	for _, doc := range []string{
		``,
		`[]`,
		`{"versions":[]}`,
		`{"versions":{"1.0.0":"x"}}`,
		`{"time":"x"}`,
		`{"a":1}{"b":2}`,
		`{"a":1} x`,
		`{"a":1,"a":2}`,
		`{"versions":{"1.0.0":{},"1.0.0":{}}}`,
		`{"name":"` + "\xff" + `"}`,
		`{"versions":{"1.0.0":{}`,
		`{"time":{"unpublished":{"versions":"x"}}}`,
	} {
		if _, err := scan(strings.NewReader(doc)); !errors.Is(err, errMalformed) {
			t.Errorf("scan(%q) = %v, want errMalformed", doc, err)
		}
	}
}

func TestLookup(t *testing.T) {
	doc := readFixture(t, "upstream/is-number.json")
	f, err := lookup(bytes.NewReader(doc), "7.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !f.found || f.published.IsZero() || !strings.HasPrefix(f.dist.Integrity, "sha512-") ||
		f.dist.Tarball != "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz" || len(f.dist.Shasum) != 40 {
		t.Errorf("facts %+v", f)
	}
	f, err = lookup(bytes.NewReader(doc), "9.9.9")
	if err != nil || f.found {
		t.Errorf("missing version: %+v %v", f, err)
	}
}

func TestParseIntegrity(t *testing.T) {
	sha512b64 := strings.Repeat("A", 86) + "=="
	sha1b64 := strings.Repeat("A", 27) + "="
	for _, tc := range []struct {
		sri, shasum, want string
	}{
		{"sha512-" + sha512b64, "", "sha512"},
		{"sha1-" + sha1b64 + " sha512-" + sha512b64 + "?opt", "", "sha512"},
		{"sha1-" + sha1b64, "", "sha1"},
		{"", strings.Repeat("ab", 20), "sha1"},
		{"sha256-xyz", "zz", ""},
		{"sha512-short", "", ""},
	} {
		got := parseIntegrity(tc.sri, tc.shasum)
		name := ""
		if got != nil {
			name = got.Algorithm
		}
		if name != tc.want {
			t.Errorf("parseIntegrity(%q, %q) = %q, want %q", tc.sri, tc.shasum, name, tc.want)
		}
	}
}

// bigPackument streams a packument with n versions, each manifest padded to
// about pad bytes, with "time" after "versions" as the registry writes it.
func bigPackument(w io.Writer, n, pad int) error {
	buf := bufio.NewWriterSize(w, 32<<10)
	bw := &errWriter{w: buf}
	padding := strconv.Quote(strings.Repeat("x", pad))
	bw.printf(`{"name":"big","dist-tags":{"latest":"0.%d.0"},"versions":{`, n-1)
	for i := range n {
		if i > 0 {
			bw.printf(",")
		}
		bw.printf(`"0.%d.0":{"name":"big","version":"0.%d.0","description":%s,"dependencies":{"a":"^1.0.0"},"dist":{"tarball":"https://up/big-0.%d.0.tgz","integrity":"sha512-x"}}`, i, i, padding, i)
	}
	bw.printf(`},"time":{"created":"2020-01-01T00:00:00Z","modified":"2020-01-02T00:00:00Z"`)
	for i := range n {
		bw.printf(`,"0.%d.0":"2020-01-01T00:00:00Z"`, i)
	}
	bw.printf("}}")
	return errors.Join(bw.err, buf.Flush())
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, args...)
	}
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// TestRewriteStreamsLargePackument rewrites a 50,000-version packument of
// about 60 MB and checks the peak live heap stays far below the document
// size: memory follows the version count (a name and a time each), not the
// manifests. The document is this large on purpose: part of the growth does
// not depend on its size, and at 30,000 versions the peak came within a tenth
// of the limit and passed it on a busy runner.
func TestRewriteStreamsLargePackument(t *testing.T) {
	if testing.Short() {
		t.Skip("large packument")
	}
	const versions, pad = 50_000, 1200
	var size countingWriter
	if err := bigPackument(&size, versions, pad); err != nil {
		t.Fatal(err)
	}
	src := func() io.Reader {
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(bigPackument(pw, versions, pad)) }()
		return pr
	}
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)

	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
		}
	}()

	sum, err := scan(src())
	if err != nil {
		t.Fatal(err)
	}
	v := testView(false) // the full form: the most output to stream
	for i := 0; i < versions; i += 2 {
		v.refused[fmt.Sprintf("0.%d.0", i)] = true
	}
	v.latest = pickLatest(sum.versions, v.refused)
	var out countingWriter
	if err := rewrite(src(), &out, v); err != nil {
		t.Fatal(err)
	}
	close(stop)
	<-done

	var growth int64
	if p := peak.Load(); p > base.HeapAlloc {
		growth = int64(p - base.HeapAlloc) //nolint:gosec // A heap size fits in int64.
	}
	t.Logf("document %d bytes, output %d bytes, peak heap growth %d bytes", size.n, out.n, growth)
	if out.n == 0 || v.latest != fmt.Sprintf("0.%d.0", versions-1) {
		t.Fatalf("output %d bytes, latest %q", out.n, v.latest)
	}
	if limit := size.n / 4; growth > limit {
		t.Errorf("peak heap grew by %d bytes for a %d-byte document; want under %d", growth, size.n, limit)
	}
}

// FuzzRewrite checks scan and rewrite on arbitrary input: no panics, and
// for any document scan accepts, rewrite succeeds and produces valid JSON
// with no refused version left in versions, time or dist-tags.
func FuzzRewrite(f *testing.F) {
	f.Add(readFixture(f, "upstream/left-pad.json"), true)
	f.Add([]byte(`{"dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"version":"1.0.0","dist":{}}},"time":{"1.0.0":"2020-01-01T00:00:00Z"}}`), false)
	f.Add([]byte(`{"time":{"9.0.0":"x"},"versions":{"9.0.0":{"scripts":{"install":"x"}},"1.9.0":{}},"dist-tags":{"latest":"9.0.0","x":"1.9.0"}}`), true)
	f.Add([]byte(`{"versions":{"1.0.0":{"dist":"x"}},"dist-tags":[]}`), false)
	f.Fuzz(func(t *testing.T, doc []byte, abbreviated bool) {
		sum, err := scan(bytes.NewReader(doc))
		if err != nil {
			return
		}
		v := testView(abbreviated)
		for _, ver := range sum.versions {
			if strings.Contains(ver, "9") {
				v.refused[ver] = true
			}
		}
		v.latest = pickLatest(sum.versions, v.refused)
		var out bytes.Buffer
		if err := rewrite(bytes.NewReader(doc), &out, v); err != nil {
			t.Fatalf("rewrite of a scanned document failed: %v", err)
		}
		if !json.Valid(out.Bytes()) {
			t.Fatalf("invalid JSON output: %q", out.Bytes())
		}
		// Members are picked by exact name, as npm (JavaScript) reads
		// them: encoding/json's struct decoding would also match
		// "dist-tAgs", which neither rewrite nor npm treats as dist-tags.
		var top map[string]json.RawMessage
		_ = json.Unmarshal(out.Bytes(), &top)
		var got struct {
			Versions, Time, DistTags map[string]json.RawMessage
		}
		_ = json.Unmarshal(top["versions"], &got.Versions)
		_ = json.Unmarshal(top["time"], &got.Time)
		_ = json.Unmarshal(top["dist-tags"], &got.DistTags)
		for ver := range v.refused {
			if _, ok := got.Versions[ver]; ok {
				t.Fatalf("refused %q in versions", ver)
			}
			if _, ok := got.Time[ver]; ok {
				t.Fatalf("refused %q in time", ver)
			}
		}
		for tag, raw := range got.DistTags {
			var target string
			if json.Unmarshal(raw, &target) == nil && v.refused[target] {
				t.Fatalf("dist-tag %q points at refused %q", tag, target)
			}
		}
	})
}

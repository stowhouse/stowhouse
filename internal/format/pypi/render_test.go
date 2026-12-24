package pypi

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testView(media, project string, sum *summary, refused ...string) *view {
	v := &view{
		media: media, project: project, sum: sum, refused: map[string]bool{},
		fileURL: func(ver, file string) string { return "http://stow/repository/py" + filePath(project, ver, file) },
	}
	for _, r := range refused {
		v.refused[r] = true
	}
	return v
}

func runRender(t *testing.T, doc []byte, media, project string, refused ...string) (string, *summary) {
	t.Helper()
	sum, err := scan(bytes.NewReader(doc), project, "")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var out bytes.Buffer
	if err := render(bytes.NewReader(doc), &out, testView(media, project, sum, refused...)); err != nil {
		t.Fatalf("render: %v", err)
	}
	return out.String(), sum
}

func TestScan(t *testing.T) {
	sum, err := scan(bytes.NewReader(readFixture(t, "upstream/six.json")), "six", "six-1.16.0.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	wheel := time.Date(2021, 5, 5, 14, 18, 17, 237677000, time.UTC)
	if sum.name != "six" || len(sum.order) != 2 || !sum.releases["1.16.0"].published.Equal(wheel) {
		t.Errorf("summary %+v, 1.16.0 published %v", sum, sum.releases["1.16.0"].published)
	}
	if sum.target == nil || sum.targetKey != "1.16.0" || sum.target.metadata || sum.target.size == nil || *sum.target.size != 34041 {
		t.Errorf("target %+v key %q", sum.target, sum.targetKey)
	}
}

func TestScanMalformed(t *testing.T) {
	for _, doc := range []string{
		``, `[]`, `{"meta":{"api-version":"1.0"},"files":[]} {}`,
		`{"meta":{"api-version":"1.0"},"files":{}}`,
		`{"meta":{"api-version":"1.0"},"files":[1]}`,
		`{"meta":{"api-version":"1.0"},"files":[{"filename":"a-1.tar.gz"}]}`,
		`{"meta":{"api-version":"1.0"},"files":[{"filename":"a-1.tar.gz","url":"u","hashes":[]}]}`,
		`{"meta":{"api-version":"1.0"},"files":[{"filename":"a-1.tar.gz","url":"u","yanked":1}]}`,
		`{"meta":{"api-version":"1.0"},"files":[{"filename":"a-1.tar.gz","url":"u","core-metadata":"x"}]}`,
		`{"meta":{"api-version":"1.0"},"files":[{"filename":"a-1.tar.gz","url":"u","size":"1"}]}`,
		`{"meta":{"api-version":"1.0"},"versions":[1],"files":[]}`,
		`{"meta":{"api-version":"1.0"},"name":1,"files":[]}`,
		`{"meta":{"api-version":"1.0"},"meta":{"api-version":"1.0"},"files":[]}`,
		`{"meta":"1.0","files":[]}`,
		`{"meta":{"api-version":"1.0"},"files":[`,
	} {
		if _, err := scan(strings.NewReader(doc), "a", ""); !errors.Is(err, errMalformed) {
			t.Errorf("scan(%q) = %v, want errMalformed", doc, err)
		}
	}
}

func TestRenderRefused(t *testing.T) {
	doc := readFixture(t, "upstream/iniconfig.json")
	out, _ := runRender(t, doc, mediaJSON, "iniconfig", "2.0.0")
	var p pageDoc
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	for _, f := range p.filenames() {
		if strings.Contains(f, "2.0.0") {
			t.Errorf("refused file %s kept", f)
		}
	}
	if len(p.Files) != 4 || strings.Join(p.Versions, ",") != "1.1.1,2.1.0" {
		t.Errorf("files %v versions %v", p.filenames(), p.Versions)
	}
	html, _ := runRender(t, doc, mediaHTML, "iniconfig", "2.0.0")
	if strings.Contains(html, "2.0.0") || strings.Count(html, "<a ") != 4 {
		t.Errorf("html:\n%s", html)
	}
}

func TestRenderDropsUnattributableFiles(t *testing.T) {
	doc := []byte(`{"meta":{"api-version":"1.1"},"name":"foo","versions":["1.0","2.0","3.0"],"files":[` +
		`{"filename":"foo-1.0.tar.gz","url":"https://files.pythonhosted.org/foo-1.0.tar.gz","hashes":{"sha256":"AA"}},` +
		`{"filename":"foo-2.0.win32.exe","url":"https://files.pythonhosted.org/foo-2.0.win32.exe","hashes":{}},` +
		`{"filename":"bar-1.0.tar.gz","url":"https://files.pythonhosted.org/bar-1.0.tar.gz","hashes":{}}]}`)
	out, sum := runRender(t, doc, mediaJSON, "foo")
	p := decodePageString(t, out)
	if strings.Join(p.filenames(), ",") != "foo-1.0.tar.gz" || strings.Join(p.Versions, ",") != "1.0" {
		t.Errorf("files %v versions %v", p.filenames(), p.Versions)
	}
	if h, _ := p.Files[0]["hashes"].(map[string]any); h["sha256"] != "aa" {
		t.Errorf("hashes %v", p.Files[0]["hashes"])
	}
	if len(sum.order) != 1 || !sum.releases["1.0"].published.IsZero() {
		t.Errorf("summary %+v", sum)
	}
}

func decodePageString(t *testing.T, s string) pageDoc {
	t.Helper()
	return decodePage(t, []byte(s))
}

// bigPage streams a project page with n files (two per version), each
// carrying about pad bytes, with "files" before "versions" as PyPI writes
// it.
func bigPage(w io.Writer, n, pad int) error {
	buf := bufio.NewWriterSize(w, 32<<10)
	bw := &errWriter{w: buf}
	padding := strings.Repeat("x", pad)
	bw.printf(`{"files":[`)
	for i := range n {
		if i > 0 {
			bw.printf(",")
		}
		ext := ".tar.gz"
		if i%2 == 1 {
			ext = "-py3-none-any.whl"
		}
		bw.printf(`{"core-metadata":false,"filename":"big-0.%d.0%s","hashes":{"sha256":"%064x"},"provenance":null,`+
			`"requires-python":">=3.8 %s","size":1234,"upload-time":"2020-01-01T00:00:00.000000Z",`+
			`"url":"https://files.pythonhosted.org/packages/aa/bb/big-0.%d.0%s","yanked":false}`,
			i/2, ext, i, padding, i/2, ext)
	}
	bw.printf(`],"meta":{"_last-serial":1,"api-version":"1.4"},"name":"big","versions":[`)
	for i := range n / 2 {
		if i > 0 {
			bw.printf(",")
		}
		bw.printf(`"0.%d.0"`, i)
	}
	bw.printf("]}")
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

// heapProbe measures the peak live heap of a streaming pass. Every every
// bytes that pass through it, in either direction, it forces a complete
// garbage collection and then reads the heap, so a sample is the live heap
// at that point whatever the collector's pacing or the machine's load. (A
// sample taken between collections counts garbage as well.)
type heapProbe struct {
	every, next, n int64
	peak           uint64
}

func (p *heapProbe) tick(n int) {
	p.n += int64(n)
	if p.n < p.next {
		return
	}
	p.next = p.n + p.every
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	p.peak = max(p.peak, m.HeapAlloc)
}

type probedReader struct {
	r io.Reader
	p *heapProbe
}

func (r probedReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	r.p.tick(n)
	return n, err
}

type probedWriter struct {
	w io.Writer
	p *heapProbe
}

func (w probedWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	w.p.tick(n)
	return n, err
}

// TestRenderStreamsLargePage scans and renders a 10,000-file page of about
// 13 MB and checks the peak live heap stays far below the document size:
// memory follows the file and version count, not the file objects. The
// heap is sampled after a forced collection every megabyte read or
// written, in the goroutine doing the pass, so a pass that holds the
// document or its output shows it in the samples taken near its end.
func TestRenderStreamsLargePage(t *testing.T) {
	if testing.Short() {
		t.Skip("large page")
	}
	const files, pad = 10_000, 1000
	var size countingWriter
	if err := bigPage(&size, files, pad); err != nil {
		t.Fatal(err)
	}
	probe := &heapProbe{every: 1 << 20}
	src := func() io.Reader {
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(bigPage(pw, files, pad)) }()
		return probedReader{pr, probe}
	}
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)

	sum, err := scan(src(), "big", "")
	if err != nil {
		t.Fatal(err)
	}
	var refused []string
	for i := 0; i < files/2; i += 2 {
		refused = append(refused, fmt.Sprintf("0.%d.0", i))
	}
	var out countingWriter
	if err := render(src(), probedWriter{&out, probe}, testView(mediaJSON, "big", sum, refused...)); err != nil {
		t.Fatal(err)
	}
	var html countingWriter
	if err := render(src(), probedWriter{&html, probe}, testView(mediaHTML, "big", sum, refused...)); err != nil {
		t.Fatal(err)
	}

	var growth int64
	if probe.peak > base.HeapAlloc {
		growth = int64(probe.peak - base.HeapAlloc) //nolint:gosec // A heap size fits in int64.
	}
	t.Logf("document %d bytes, JSON %d bytes, HTML %d bytes, peak live heap growth %d bytes", size.n, out.n, html.n, growth)
	if len(sum.order) != files/2 || out.n == 0 || html.n == 0 {
		t.Fatalf("%d versions, outputs %d and %d bytes", len(sum.order), out.n, html.n)
	}
	if limit := size.n / 4; growth > limit {
		t.Errorf("peak live heap grew by %d bytes for a %d-byte document; want under %d", growth, size.n, limit)
	}
}

// FuzzRender checks scan and render on arbitrary input: no panics, and for
// any document scan accepts, render succeeds in every representation, the
// JSON is valid, and no file of a refused version is listed.
func FuzzRender(f *testing.F) {
	f.Add(readFixture(f, "upstream/six.json"), uint8(0))
	f.Add(readFixture(f, "upstream/certifi.json"), uint8(1))
	f.Add([]byte(`{"meta":{"api-version":"1.0"},"files":[{"filename":"a-9.0.tar.gz","url":"u","hashes":{"sha256":"ab"},"yanked":"r","core-metadata":{"sha256":"cd"}}]}`), uint8(2))
	f.Add([]byte(`{"meta":{"api-version":"1.4","_last-serial":3},"name":"a","project-status":{"status":"archived","reason":"<x>"},"versions":["1.0","9"],"files":[{"filename":"a-1.0-py3-none-any.whl","url":"../x","hashes":{},"gpg-sig":true,"size":1,"upload-time":"2020-01-01T00:00:00Z"}]}`), uint8(0))
	f.Fuzz(func(t *testing.T, doc []byte, mode uint8) {
		sum, err := scan(bytes.NewReader(doc), "a", "")
		if err != nil {
			return
		}
		var refused []string
		for _, k := range sum.order {
			if strings.Contains(k, "9") {
				refused = append(refused, k)
			}
		}
		media := []string{mediaJSON, mediaHTMLv1, mediaHTML}[int(mode)%3]
		var out bytes.Buffer
		if err := render(bytes.NewReader(doc), &out, testView(media, "a", sum, refused...)); err != nil {
			t.Fatalf("render of a scanned document failed: %v", err)
		}
		if media != mediaJSON {
			if strings.Contains(out.String(), "<script") {
				t.Fatalf("unescaped markup in %q", out.String())
			}
			return
		}
		var p struct {
			Versions []string `json:"versions"`
			Files    []struct {
				Filename string `json:"filename"`
			} `json:"files"`
		}
		if err := json.Unmarshal(out.Bytes(), &p); err != nil {
			t.Fatalf("invalid JSON output: %v: %q", err, out.Bytes())
		}
		for _, file := range p.Files {
			ver, ok := fileVersion("a", file.Filename)
			if !ok || strings.Contains(versionKey(ver), "9") {
				t.Fatalf("file %q listed", file.Filename)
			}
		}
		for _, v := range p.Versions {
			if strings.Contains(versionKey(v), "9") {
				t.Fatalf("refused version %q listed", v)
			}
		}
	})
}

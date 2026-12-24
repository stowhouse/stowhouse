package helm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const webYAML = "apiVersion: v2\nname: web\nversion: 1.0.0\n"

// tgz is an archive of the entries hdrs, whose bodies are the Linkname of
// a regular file.
func tgz(t *testing.T, hdrs ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, h := range hdrs {
		body := ""
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
			body, h.Linkname = h.Linkname, ""
			h.Size = int64(len(body))
		}
		h.Mode = 0o644
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, body); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

func TestReadChart(t *testing.T) {
	chartYAML := tar.Header{Name: "web/Chart.yaml", Linkname: webYAML}
	m, err := readChart(bytes.NewReader(tgz(t, tar.Header{Name: "web/", Typeflag: tar.TypeDir}, chartYAML,
		tar.Header{Name: "web/charts/db/Chart.yaml", Linkname: "name: db\n"}, tar.Header{Name: `web\templates\x.yaml`, Linkname: "x"})))
	if err != nil || m.Name != "web" || m.Version != "1.0.0" {
		t.Fatalf("readChart = %+v, %v", m, err)
	}
	whole := tgz(t, chartYAML)
	many := []tar.Header{chartYAML}
	for range maxChartFiles {
		many = append(many, tar.Header{Name: "web/x"})
	}
	for what, tc := range map[string]struct {
		b    []byte
		want string
	}{
		"not gzip":             {[]byte("hello"), "not gzip"},
		"not tar":              {gz(t, strings.NewReader(strings.Repeat("hello", 1000))), "not a tar"},
		"cut short":            {whole[:len(whole)-9], "not a chart archive"},
		"no Chart.yaml":        {tgz(t, tar.Header{Name: "web/values.yaml"}), "no <chart>/Chart.yaml"},
		"two Chart.yaml":       {tgz(t, chartYAML, tar.Header{Name: "web/./Chart.yaml", Linkname: webYAML}), "two Chart.yaml"},
		"traversal":            {tgz(t, chartYAML, tar.Header{Name: "web/../../etc/passwd"}), "not a path inside"},
		"windows traversal":    {tgz(t, chartYAML, tar.Header{Name: `web\..\..\x`}), "not a path inside"},
		"absolute":             {tgz(t, chartYAML, tar.Header{Name: "/etc/passwd"}), "not a path inside"},
		"drive":                {tgz(t, chartYAML, tar.Header{Name: `C:\x`}), "not a path inside"},
		"symlink":              {tgz(t, chartYAML, tar.Header{Name: "web/x", Typeflag: tar.TypeSymlink, Linkname: "/etc"}), "a link"},
		"hard link":            {tgz(t, chartYAML, tar.Header{Name: "web/x", Typeflag: tar.TypeLink, Linkname: "/etc"}), "a link"},
		"second directory":     {tgz(t, chartYAML, tar.Header{Name: "other/x"}), "outside the chart's directory"},
		"file at the top":      {tgz(t, chartYAML, tar.Header{Name: "web.txt"}), "outside the chart's directory"},
		"directory not chart":  {tgz(t, tar.Header{Name: "api/Chart.yaml", Linkname: webYAML}), "its directory is"},
		"bad name":             {tgz(t, tar.Header{Name: "web/Chart.yaml", Linkname: "apiVersion: v2\nname: ../web\nversion: 1.0.0\n"}), "Chart.yaml: name"},
		"bad version":          {tgz(t, tar.Header{Name: "web/Chart.yaml", Linkname: "apiVersion: v2\nname: web\nversion: \"1.0\"\n"}), "not SemVer 2"},
		"no apiVersion":        {tgz(t, tar.Header{Name: "web/Chart.yaml", Linkname: "name: web\nversion: 1.0.0\n"}), "no apiVersion"},
		"alias":                {tgz(t, tar.Header{Name: "web/Chart.yaml", Linkname: webYAML + "keywords: &k [a]\nsources: *k\n"}), "aliases"},
		"NUL":                  {tgz(t, tar.Header{Name: "web/Chart.yaml", Linkname: webYAML + "description: \"a\\0b\"\n"}), "NUL"},
		"large Chart.yaml":     {tgz(t, tar.Header{Name: "web/Chart.yaml", Linkname: webYAML + "#" + strings.Repeat("x", maxChartYAMLBytes)}), "larger than"},
		"long annotation name": {tgz(t, tar.Header{Name: "web/Chart.yaml", Linkname: webYAML + "annotations:\n  ? " + strings.Repeat("k", maxAnnotationKey+1) + "\n  : x\n"}), "annotation"},
		"too many files":       {tgz(t, many...), "more than"},
		"bomb after the end":   {gz(t, io.MultiReader(bytes.NewReader(gunzip(t, whole)), zeros(maxChartBytes+1))), "larger than 100 MiB"},
	} {
		t.Run(what, func(t *testing.T) {
			if m, err := readChart(bytes.NewReader(tc.b)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("readChart = %+v, %v; want an error with %q", m, err, tc.want)
			}
		})
	}
	if got := StoredLicences([]byte(`{"annotations":{"artifacthub.io/license":" MIT "}}`)); len(got) != 1 || got[0] != "MIT" {
		t.Errorf("StoredLicences = %q", got)
	}
	if got := StoredLicences([]byte(`[]`)); got != nil {
		t.Errorf("StoredLicences of no metadata = %q", got)
	}
	if _, err := readChart(bytes.NewReader(fakeupstream.HelmChart(t, "web", "v1.0.0+b", ""))); err != nil {
		t.Error(err)
	}
}

func gz(t *testing.T, r io.Reader) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := io.Copy(zw, r); err != nil {
		t.Fatal(err)
	}
	_ = zw.Close()
	return b.Bytes()
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

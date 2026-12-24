package helm

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Bounds on an uploaded chart archive. Helm itself refuses to load a chart
// of more than 100 MiB decompressed.
const (
	maxChartBytes     = 100 << 20
	maxChartFiles     = 20_000
	maxChartYAMLBytes = 1 << 20
)

// errChart is wrapped by errors for an archive that is not a chart.
var errChart = errors.New("not a chart archive")

// readChart reads a chart archive and returns its Chart.yaml. It checks
// what a client that unpacks the archive relies on: every entry is a file
// or directory below one directory named as the chart is, which holds the
// Chart.yaml, and the whole is within the bounds above. Links are refused:
// `helm package` writes none, and one that points outside is how an
// archive writes there.
func readChart(r io.Reader) (*chartMeta, error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{errChart}, args...)...)
	}
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, bad("not gzip: %w", err)
	}
	limited := &io.LimitedReader{R: zr, N: maxChartBytes + 1}
	tooLarge := bad("larger than %d MiB decompressed", maxChartBytes>>20)
	tr := tar.NewReader(limited)
	var m *chartMeta
	root := ""
	for files := 0; ; files++ {
		hdr, err := tr.Next()
		if limited.N <= 0 {
			return nil, tooLarge
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, bad("not a tar archive: %w", err)
		}
		if files >= maxChartFiles {
			return nil, bad("more than %d files", maxChartFiles)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		// Helm reads '\' as '/', as archives made on Windows need.
		name := strings.TrimSuffix(strings.ReplaceAll(hdr.Name, `\`, "/"), "/")
		if hdr.Typeflag == tar.TypeDir && name == "." {
			continue
		}
		clean := path.Clean(name)
		dir, rest, _ := strings.Cut(clean, "/")
		switch {
		case name == "" || path.IsAbs(name) || dir == ".." || strings.Contains("/"+name+"/", "/../") || strings.ContainsRune(name, 0) || strings.Contains(dir, ":"):
			return nil, bad("entry %.200q is not a path inside the chart", hdr.Name)
		case hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir:
			return nil, bad("entry %.200q is a link or a special file", hdr.Name)
		case root != "" && dir != root, rest == "" && hdr.Typeflag != tar.TypeDir:
			return nil, bad("entry %.200q is outside the chart's directory", hdr.Name)
		}
		root = dir
		if rest != "Chart.yaml" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if m != nil {
			return nil, bad("two Chart.yaml files")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxChartYAMLBytes+1))
		if limited.N <= 0 {
			return nil, tooLarge
		}
		if err != nil {
			return nil, bad("Chart.yaml: %w", err)
		}
		if len(b) > maxChartYAMLBytes {
			return nil, bad("Chart.yaml is larger than %d bytes", maxChartYAMLBytes)
		}
		m = &chartMeta{}
		if err := decodeYAML(b, m); err != nil {
			return nil, bad("Chart.yaml: %w", err)
		}
	}
	// The rest of the stream, where gzip checks its sum.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return nil, bad("%w", err)
	}
	switch {
	case limited.N <= 0:
		return nil, tooLarge
	case m == nil:
		return nil, bad("it has no <chart>/Chart.yaml")
	case !validName(m.Name):
		return nil, bad("Chart.yaml: name %.100q is not 1 to %d letters, digits, '.', '_' and '-', starting with a letter, digit or '_'", m.Name, maxNameLen)
	case m.Name != root:
		return nil, bad("its directory is %.100q, but the chart is %s", root, m.Name)
	case m.APIVersion == "":
		return nil, bad("Chart.yaml has no apiVersion")
	}
	if _, ok := parseVersion(m.Version); !ok {
		return nil, bad("Chart.yaml: version %.100q is not SemVer 2 (MAJOR.MINOR.PATCH, with an optional leading v)", m.Version)
	}
	for k := range m.Annotations {
		if len(k) > maxAnnotationKey {
			return nil, bad("Chart.yaml: an annotation's name is longer than %d bytes", maxAnnotationKey)
		}
	}
	if b, err := json.Marshal(m); err != nil || strings.Contains(string(b), `\u0000`) {
		return nil, bad("Chart.yaml holds a NUL character")
	}
	return m, nil
}

// StoredLicences returns the licence a hosted version's Chart.yaml
// declares in its annotations (meta.HostedVersion.Metadata), or nil: what
// its publish was judged by, and so what its promotion (internal/promote)
// is judged by.
func StoredLicences(metadata []byte) []string {
	var m chartMeta
	if json.Unmarshal(metadata, &m) != nil {
		return nil
	}
	return m.licences()
}

// Package fakeupstream runs offline stand-ins for the registries stowhouse
// proxies (an npm registry, a PyPI simple index, a Go module proxy with its
// checksum database, a Cargo sparse index, a Maven repository) and for the
// OSV bulk data bucket, for the format tests, the server integration test
// and the end-to-end exit test.
//
// Each fake serves the recorded fixtures under internal/format/npm/testdata,
// internal/format/pypi/testdata and internal/osv/testdata, so the bytes
// stowhouse parses are real registry output, plus synthetic packages a test
// adds. Synthetic packages exist because the recorded ones have no
// dependencies and old publish times: a test needs a dependency tree for a
// realistic install, a version published just now for the min-age rule, and
// a package it can mark malicious. Synthetic artifacts are built in memory
// with correct digests (npm integrity and shasum, PyPI sha256 and wheel
// RECORD), so the real clients accept them.
//
// It is imported only from tests.
package fakeupstream

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha1" //nolint:gosec // npm's dist.shasum is SHA-1 by definition.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// RepoRoot returns the module root directory, found from this source
// file's location, so fixtures resolve whichever package's test runs.
func RepoRoot(t testing.TB) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("fakeupstream: cannot locate source file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}

func readFile(p string) ([]byte, bool) {
	b, err := os.ReadFile(p) //nolint:gosec // Test fixture path.
	return b, err == nil
}

// requestLog records request paths for assertions.
type requestLog struct {
	mu   sync.Mutex
	reqs []string
}

func (l *requestLog) add(p string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, p)
}

// Requests returns the paths requested so far.
func (l *requestLog) Requests() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.reqs...)
}

// NPM is a fake npm registry.
type NPM struct {
	requestLog
	// URL is the registry's base URL, without a trailing slash.
	URL      string
	fixtures string

	mu   sync.Mutex
	pkgs map[string]*npmPackage
	// advisories are by package name, nil without an audit endpoint, and
	// audited the names it was asked about.
	advisories map[string][]map[string]any
	audited    []string
}

type npmPackage struct {
	versions map[string]npmVersion
	order    []string
}

type npmVersion struct {
	deps      map[string]string
	published time.Time
	tarball   []byte
}

// NewNPM starts a fake npm registry serving the recorded packuments and
// tarballs. Recorded packuments keep their registry.npmjs.org tarball URLs,
// which stowhouse replaces with the conventional path under its upstream.
func NewNPM(t testing.TB) *NPM {
	t.Helper()
	r := &NPM{
		fixtures: filepath.Join(RepoRoot(t), "internal", "format", "npm", "testdata"),
		pkgs:     map[string]*npmPackage{},
	}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(srv.Close)
	r.URL = srv.URL
	return r
}

// Add publishes a synthetic version of an unscoped package with the given
// dependencies (name -> semver range) at published. The last version added
// becomes dist-tags.latest.
func (r *NPM) Add(t testing.TB, name, version string, deps map[string]string, published time.Time) {
	t.Helper()
	pkgJSON, err := json.Marshal(map[string]any{
		"name": name, "version": version, "main": "index.js", "dependencies": deps,
	})
	if err != nil {
		t.Fatal(err)
	}
	tgz, err := tarGz(map[string][]byte{
		"package/package.json": pkgJSON,
		"package/index.js":     fmt.Appendf(nil, "module.exports = %q;\n", name+"@"+version),
	})
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pkgs[name]
	if p == nil {
		p = &npmPackage{versions: map[string]npmVersion{}}
		r.pkgs[name] = p
	}
	if _, ok := p.versions[version]; !ok {
		p.order = append(p.order, version)
	}
	p.versions[version] = npmVersion{deps: deps, published: published.UTC(), tarball: tgz}
}

// Advise gives the registry npm's bulk advisory endpoint, which answers a
// request about name with advisory whatever the version.
func (r *NPM) Advise(name string, advisory map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.advisories == nil {
		r.advisories = map[string][]map[string]any{}
	}
	r.advisories[name] = append(r.advisories[name], advisory)
}

// Audited returns the package names the advisory endpoint was asked about
// so far, sorted, each once.
func (r *NPM) Audited() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Compact(slices.Sorted(slices.Values(r.audited)))
}

func (r *NPM) audit(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var asked map[string][]string
	if r.advisories == nil || json.NewDecoder(req.Body).Decode(&asked) != nil {
		notFoundJSON(w)
		return
	}
	out := map[string]any{}
	for name := range asked {
		r.audited = append(r.audited, name)
		if a := r.advisories[name]; a != nil {
			out[name] = a
		}
	}
	b, _ := json.Marshal(out)
	writeBody(w, "application/json", b)
}

func (r *NPM) serve(w http.ResponseWriter, req *http.Request) {
	r.add(req.URL.EscapedPath())
	if req.Method == http.MethodPost && req.URL.Path == "/-/npm/v1/security/advisories/bulk" {
		r.audit(w, req)
		return
	}
	p := strings.TrimPrefix(req.URL.Path, "/")
	if name, file, ok := strings.Cut(p, "/-/"); ok {
		if b, ok := r.syntheticTarball(name, file); ok {
			writeBody(w, "application/octet-stream", b)
			return
		}
		if b, ok := readFile(filepath.Join(r.fixtures, "tarballs", path.Base(file))); ok {
			writeBody(w, "application/octet-stream", b)
			return
		}
		notFoundJSON(w)
		return
	}
	if b, ok := r.packument(p); ok {
		writeBody(w, "application/json", b)
		return
	}
	if b, ok := readFile(filepath.Join(r.fixtures, "upstream", strings.ReplaceAll(p, "/", "__")+".json")); ok {
		writeBody(w, "application/json", b)
		return
	}
	notFoundJSON(w)
}

func (r *NPM) syntheticTarball(name, file string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pkgs[name]
	if p == nil {
		return nil, false
	}
	for v, ver := range p.versions {
		if file == name+"-"+v+".tgz" {
			return ver.tarball, true
		}
	}
	return nil, false
}

func (r *NPM) packument(name string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pkgs[name]
	if p == nil {
		return nil, false
	}
	versions := map[string]any{}
	times := map[string]string{}
	var created, modified time.Time
	for _, v := range p.order {
		ver := p.versions[v]
		s512 := sha512.Sum512(ver.tarball)
		s1 := sha1.Sum(ver.tarball) //nolint:gosec // npm's dist.shasum.
		versions[v] = map[string]any{
			"name": name, "version": v, "dependencies": ver.deps,
			"dist": map[string]any{
				"tarball":   r.URL + "/" + name + "/-/" + name + "-" + v + ".tgz",
				"integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:]),
				"shasum":    hex.EncodeToString(s1[:]),
			},
		}
		times[v] = ver.published.Format(time.RFC3339Nano)
		if created.IsZero() || ver.published.Before(created) {
			created = ver.published
		}
		if ver.published.After(modified) {
			modified = ver.published
		}
	}
	times["created"] = created.Format(time.RFC3339Nano)
	times["modified"] = modified.Format(time.RFC3339Nano)
	b, err := json.Marshal(map[string]any{
		"name":      name,
		"dist-tags": map[string]string{"latest": p.order[len(p.order)-1]},
		"versions":  versions,
		"time":      times,
	})
	return b, err == nil
}

// PyPI is a fake PyPI simple index (PEP 691 JSON) that also serves the
// files it lists.
type PyPI struct {
	requestLog
	// URL is the index's base URL, without a trailing slash; project pages
	// are at URL/simple/<project>/.
	URL      string
	fixtures string

	mu       sync.Mutex
	projects map[string]*pypiProject
}

type pypiProject struct {
	files []pypiFile
}

type pypiFile struct {
	version  string
	filename string
	uploaded time.Time
	data     []byte
}

// NewPyPI starts a fake index serving the recorded project pages, with
// their files.pythonhosted.org URLs rewritten to the fake itself (the same
// origin as the upstream URL, which stowhouse fetches from without an
// artifact_hosts entry), and the recorded files.
func NewPyPI(t testing.TB) *PyPI {
	t.Helper()
	x := &PyPI{
		fixtures: filepath.Join(RepoRoot(t), "internal", "format", "pypi", "testdata"),
		projects: map[string]*pypiProject{},
	}
	srv := httptest.NewServer(http.HandlerFunc(x.serve))
	t.Cleanup(srv.Close)
	x.URL = srv.URL
	return x
}

var nonAlnum = regexp.MustCompile(`[-_.]+`)

// Normalize is PEP 503 name normalisation.
func Normalize(name string) string { return strings.ToLower(nonAlnum.ReplaceAllString(name, "-")) }

// Add publishes a synthetic pure-Python wheel of name at version, with the
// given Requires-Dist lines, uploaded at uploaded. It installs a module
// named after the project (with '-' replaced by '_').
func (x *PyPI) Add(t testing.TB, name, version string, requires []string, uploaded time.Time) {
	t.Helper()
	norm := Normalize(name)
	dist := strings.ReplaceAll(norm, "-", "_")
	filename := dist + "-" + version + "-py3-none-any.whl"
	whl, err := wheel(name, dist, version, requires)
	if err != nil {
		t.Fatal(err)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.projects[norm]
	if p == nil {
		p = &pypiProject{}
		x.projects[norm] = p
	}
	p.files = append(p.files, pypiFile{version: version, filename: filename, uploaded: uploaded.UTC(), data: whl})
}

func (x *PyPI) serve(w http.ResponseWriter, req *http.Request) {
	x.add(req.URL.EscapedPath())
	if project, ok := strings.CutPrefix(req.URL.Path, "/simple/"); ok {
		project = strings.TrimSuffix(project, "/")
		if b, ok := x.page(project); ok {
			writeBody(w, "application/vnd.pypi.simple.v1+json", b)
			return
		}
		if b, ok := readFile(filepath.Join(x.fixtures, "upstream", project+".json")); ok {
			b = bytes.ReplaceAll(b, []byte("https://files.pythonhosted.org"), []byte(x.URL))
			writeBody(w, "application/vnd.pypi.simple.v1+json", b)
			return
		}
		http.NotFound(w, req)
		return
	}
	base := path.Base(req.URL.Path)
	if b, ok := x.file(base); ok {
		writeBody(w, "application/octet-stream", b)
		return
	}
	if b, ok := readFile(filepath.Join(x.fixtures, "files", base)); ok {
		writeBody(w, "application/octet-stream", b)
		return
	}
	http.NotFound(w, req)
}

func (x *PyPI) file(name string) ([]byte, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, p := range x.projects {
		for _, f := range p.files {
			if f.filename == name {
				return f.data, true
			}
		}
	}
	return nil, false
}

func (x *PyPI) page(project string) ([]byte, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	p := x.projects[project]
	if p == nil {
		return nil, false
	}
	var versions []string
	files := make([]map[string]any, 0, len(p.files))
	for _, f := range p.files {
		if !contains(versions, f.version) {
			versions = append(versions, f.version)
		}
		sum := sha256.Sum256(f.data)
		files = append(files, map[string]any{
			"filename":                f.filename,
			"url":                     x.URL + "/packages/" + project + "/" + f.filename,
			"hashes":                  map[string]string{"sha256": hex.EncodeToString(sum[:])},
			"requires-python":         ">=3.8",
			"size":                    len(f.data),
			"upload-time":             f.uploaded.Format("2006-01-02T15:04:05.000000Z"),
			"yanked":                  false,
			"core-metadata":           false,
			"data-dist-info-metadata": false,
			"provenance":              nil,
		})
	}
	b, err := json.Marshal(map[string]any{
		"meta":     map[string]any{"api-version": "1.1", "_last-serial": 1},
		"name":     project,
		"versions": versions,
		"files":    files,
	})
	return b, err == nil
}

func contains(s []string, v string) bool {
	for _, e := range s {
		if e == v {
			return true
		}
	}
	return false
}

// OSV is a fake OSV bulk data bucket serving <URL>/<ecosystem>/all.zip.
type OSV struct {
	requestLog
	// URL is the bucket's base URL.
	URL string

	mu   sync.Mutex
	zips map[string][]byte
}

// NewOSV starts a fake bucket with no ecosystems; Set adds them.
func NewOSV(t testing.TB) *OSV {
	t.Helper()
	o := &OSV{zips: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(o.serve))
	t.Cleanup(srv.Close)
	o.URL = srv.URL
	return o
}

// Set serves records (OSV JSON documents) as ecosystem's all.zip.
func (o *OSV) Set(t testing.TB, ecosystem string, records ...[]byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, rec := range records {
		var id struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec, &id); err != nil || id.ID == "" {
			t.Fatalf("fakeupstream: OSV record %d has no id: %v", i, err)
		}
		f, err := zw.Create(id.ID + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.zips[ecosystem] = buf.Bytes()
}

func (o *OSV) serve(w http.ResponseWriter, req *http.Request) {
	o.add(req.URL.EscapedPath())
	eco, ok := strings.CutSuffix(strings.TrimPrefix(req.URL.Path, "/"), "/all.zip")
	o.mu.Lock()
	b, found := o.zips[eco]
	o.mu.Unlock()
	if !ok || !found {
		http.NotFound(w, req)
		return
	}
	sum := sha256.Sum256(b)
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
	writeBody(w, "application/zip", b)
}

// RecordedOSV returns the recorded OSV documents for ecosystem ("npm" or
// "PyPI") under internal/osv/testdata/recorded, in name order: a mix of
// MAL- and other advisories, as in the real export.
func RecordedOSV(t testing.TB, ecosystem string) [][]byte {
	t.Helper()
	dir := filepath.Join(RepoRoot(t), "internal", "osv", "testdata", "recorded", ecosystem)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	out := make([][]byte, 0, len(names))
	for _, n := range names {
		b, ok := readFile(filepath.Join(dir, n))
		if !ok {
			t.Fatalf("fakeupstream: read %s", n)
		}
		out = append(out, b)
	}
	return out
}

// VulnRecord returns a synthetic OSV vulnerability record of name in
// ecosystem with one alias, for every version below fixed, rated as GitHub
// rates its advisories ("CRITICAL"); without severity it has no rating.
func VulnRecord(t testing.TB, id, alias, severity, ecosystem, name, fixed string) []byte {
	t.Helper()
	typ := "SEMVER"
	if ecosystem == "PyPI" || ecosystem == "Maven" {
		typ = "ECOSYSTEM"
	}
	rec := map[string]any{
		"schema_version": "1.7.3",
		"id":             id,
		"aliases":        []string{alias},
		"modified":       "2026-11-01T00:00:00Z",
		"published":      "2026-11-01T00:00:00Z",
		"summary":        "A vulnerability of " + name,
		"affected": []map[string]any{{
			"package": map[string]string{"name": name, "ecosystem": ecosystem},
			"ranges":  []map[string]any{{"type": typ, "events": []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}},
		}},
	}
	if severity != "" {
		rec["database_specific"] = map[string]string{"severity": severity}
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// MALRecord returns a synthetic OSV malicious-package advisory with the
// given ID (which must start "MAL-") marking the listed versions of name in
// ecosystem as malicious.
func MALRecord(t testing.TB, id, ecosystem, name string, versions ...string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"schema_version": "1.7.3",
		"id":             id,
		"modified":       "2026-11-01T00:00:00Z",
		"published":      "2026-11-01T00:00:00Z",
		"summary":        "Malicious code in " + name + " (" + ecosystem + ")",
		"affected": []map[string]any{{
			"package":  map[string]string{"name": name, "ecosystem": ecosystem},
			"versions": versions,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeBody(w http.ResponseWriter, contentType string, b []byte) {
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(b) //nolint:gosec // Test fixture server; the bytes are fixtures.
}

func notFoundJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"error":"Not found"}`))
}

func tarGz(files map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if err := writeTar(gz, files); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeTar writes files as a tar archive, ordered by name.
func writeTar(w io.Writer, files map[string][]byte) error {
	tw := tar.NewWriter(w)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	mtime := time.Date(1985, 10, 26, 8, 15, 0, 0, time.UTC)
	for _, n := range names {
		hdr := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), ModTime: mtime, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return err
		}
	}
	return tw.Close()
}

// wheel builds a minimal valid pure-Python wheel (PEP 427) with a RECORD
// whose digests match, which installers verify.
func wheel(name, dist, version string, requires []string) ([]byte, error) {
	distInfo := dist + "-" + version + ".dist-info"
	var md strings.Builder
	fmt.Fprintf(&md, "Metadata-Version: 2.1\nName: %s\nVersion: %s\n", name, version)
	for _, r := range requires {
		fmt.Fprintf(&md, "Requires-Dist: %s\n", r)
	}
	files := []struct {
		name string
		data []byte
	}{
		{dist + "/__init__.py", fmt.Appendf(nil, "__version__ = %q\n", version)},
		{distInfo + "/METADATA", []byte(md.String())},
		{distInfo + "/WHEEL", []byte("Wheel-Version: 1.0\nGenerator: stowhouse-fakeupstream\nRoot-Is-Purelib: true\nTag: py3-none-any\n")},
	}
	var record strings.Builder
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mtime := time.Date(1985, 10, 26, 8, 15, 0, 0, time.UTC)
	add := func(n string, b []byte) error {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate, Modified: mtime})
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		return err
	}
	for _, f := range files {
		if err := add(f.name, f.data); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(f.data)
		fmt.Fprintf(&record, "%s,sha256=%s,%d\n", f.name, base64.RawURLEncoding.EncodeToString(sum[:]), len(f.data))
	}
	fmt.Fprintf(&record, "%s/RECORD,,\n", distInfo)
	if err := add(distInfo+"/RECORD", []byte(record.String())); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

package fakeupstream

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/md5" //nolint:gosec // The MD5sum field of a CRAN index.
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

// CRAN is a fake CRAN mirror: directories with PACKAGES, PACKAGES.gz and
// package files, and src/contrib/Archive.
type CRAN struct {
	*httptest.Server

	mu    sync.Mutex
	dirs  map[string]map[string]string // directory → package → index entry
	files map[string][]byte            // path → content
	raw   map[string][]byte            // path → what is served instead
	down  bool
	noGz  bool
	hits  map[string]int
}

// NewCRAN starts a fake mirror that is closed with the test.
func NewCRAN(t testing.TB) *CRAN {
	t.Helper()
	c := &CRAN{dirs: map[string]map[string]string{}, files: map[string][]byte{}, raw: map[string][]byte{}, hits: map[string]int{}}
	c.Server = httptest.NewServer(c)
	t.Cleanup(c.Close)
	return c
}

// CRANDescription is the DESCRIPTION of a package as R CMD build writes
// it. fields are added, or replace those written; built makes it a binary
// package's.
func CRANDescription(name, version string, fields map[string]string, built bool) string {
	d := map[string]string{
		"Package": name, "Version": version, "Type": "Package", "Title": "What " + name + " Does",
		"Description": "A package for tests,\n    over two lines.", "License": "MIT + file LICENSE",
		"Depends": "R (>= 3.5.0)", "NeedsCompilation": "no", "Packaged": "2026-01-02 10:00:00 UTC; builder",
		"Author": "A. Tester [aut, cre]", "Maintainer": "A. Tester <tester@example.org>",
	}
	if built {
		d["Built"] = "R 4.4.1; ; 2026-01-03 10:00:00 UTC; unix"
	}
	for k, v := range fields {
		if v == "" {
			delete(d, k)
		} else {
			d[k] = v
		}
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		if k != "Package" && k != "Version" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range append([]string{"Package", "Version"}, keys...) {
		if d[k] != "" {
			fmt.Fprintf(&b, "%s: %s\n", k, d[k])
		}
	}
	return b.String()
}

// CRANSource builds the source package R CMD build writes:
// <name>_<version>.tar.gz with <name>/DESCRIPTION.
func CRANSource(t testing.TB, name, version string, fields map[string]string) []byte {
	t.Helper()
	return CRANTar(t, map[string]string{
		name + "/DESCRIPTION": CRANDescription(name, version, fields, false),
		name + "/NAMESPACE":   "export(hello)\n",
		name + "/R/hello.R":   "hello <- function() \"" + name + " " + version + "\"\n",
		name + "/LICENSE":     "YEAR: 2026\nCOPYRIGHT HOLDER: A. Tester\n",
	}, name+"/DESCRIPTION")
}

// CRANMacBinary builds a macOS binary package, <name>_<version>.tgz.
func CRANMacBinary(t testing.TB, name, version string, fields map[string]string) []byte {
	t.Helper()
	return CRANTar(t, map[string]string{
		name + "/DESCRIPTION": CRANDescription(name, version, fields, true),
		name + "/R/" + name:   "binary",
	}, name+"/DESCRIPTION")
}

// CRANTar builds a gzip-compressed tar of files, first first and the
// others in the order of their names.
func CRANTar(t testing.TB, files map[string]string, first string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		if n != first {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if _, ok := files[first]; ok {
		names = append([]string{first}, names...)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// CRANWindowsBinary builds a Windows binary package,
// <name>_<version>.zip.
func CRANWindowsBinary(t testing.TB, name, version string, fields map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range [][2]string{{name + "/DESCRIPTION", CRANDescription(name, version, fields, true)}, {name + "/R/" + name, "binary"}} {
		w, err := zw.Create(f[0])
		if err == nil {
			_, err = w.Write([]byte(f[1]))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// CRANMD5 is the MD5sum of a package file.
func CRANMD5(b []byte) string {
	sum := md5.Sum(b) //nolint:gosec // See the import.
	return hex.EncodeToString(sum[:])
}

// Add puts a package into the directory dir ("src/contrib",
// "bin/windows/contrib/4.4", ...) and its index, in place of another
// version of it, and returns the file: a source package, or the binary of
// the directory. extra are more lines of the index entry.
func (c *CRAN) Add(t testing.TB, dir, name, version string, fields map[string]string, extra ...string) []byte {
	t.Helper()
	var b []byte
	ext := ".tar.gz"
	switch {
	case strings.HasPrefix(dir, "bin/windows/"):
		b, ext = CRANWindowsBinary(t, name, version, fields), ".zip"
	case strings.HasPrefix(dir, "bin/macosx/"):
		b, ext = CRANMacBinary(t, name, version, fields), ".tgz"
	default:
		b = CRANSource(t, name, version, fields)
	}
	licence := "MIT + file LICENSE"
	if l, ok := fields["License"]; ok {
		licence = l
	}
	depends := "R (>= 3.5.0)"
	if d, ok := fields["Depends"]; ok {
		depends = d
	}
	entry := fmt.Sprintf("Package: %s\nVersion: %s\nDepends: %s\nImports: methods, stats,\n        utils\nLicense: %s\nMD5sum: %s\nNeedsCompilation: no\n", name, version, depends, licence, CRANMD5(b))
	for _, l := range extra {
		entry += l + "\n"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dirs[dir] == nil {
		c.dirs[dir] = map[string]string{}
	}
	c.dirs[dir][name] = entry
	c.files[dir+"/"+name+"_"+version+ext] = b
	return b
}

// Archive puts a source package below src/contrib/Archive only.
func (c *CRAN) Archive(t testing.TB, name, version string) []byte {
	t.Helper()
	b := CRANSource(t, name, version, nil)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.files["src/contrib/Archive/"+name+"/"+name+"_"+version+".tar.gz"] = b
	return b
}

// SetEntry replaces a package's index entry, or removes it for "".
func (c *CRAN) SetEntry(dir, name, entry string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dirs[dir] == nil {
		c.dirs[dir] = map[string]string{}
	}
	if entry == "" {
		delete(c.dirs[dir], name)
		return
	}
	c.dirs[dir][name] = entry
}

// SetFile replaces what is served at path: a package file, or an index
// with all that is in it.
func (c *CRAN) SetFile(path string, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.raw[path] = b
}

// SetDown makes every request fail with 503.
func (c *CRAN) SetDown(down bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = down
}

// SetNoGzip makes the mirror one without PACKAGES.gz.
func (c *CRAN) SetNoGzip(no bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noGz = no
}

// Hits is how often path was asked for.
func (c *CRAN) Hits(path string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits[path]
}

// Index is the PACKAGES of dir, sorted by package.
func (c *CRAN) Index(dir string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.index(dir)
}

func (c *CRAN) index(dir string) string {
	names := make([]string, 0, len(c.dirs[dir]))
	for n := range c.dirs[dir] {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(c.dirs[dir][n])
		b.WriteString("\n")
	}
	return b.String()
}

func (c *CRAN) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := strings.TrimPrefix(req.URL.Path, "/")
	c.hits[p]++
	if c.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if b, ok := c.raw[p]; ok {
		_, _ = w.Write(b)
		return
	}
	if b, ok := c.files[p]; ok {
		w.Header().Set("Content-Type", "application/x-gzip")
		_, _ = w.Write(b)
		return
	}
	i := strings.LastIndexByte(p, '/')
	if i < 0 || c.dirs[p[:i]] == nil {
		http.NotFound(w, req)
		return
	}
	switch plain := c.index(p[:i]); p[i+1:] {
	case "PACKAGES":
		_, _ = w.Write([]byte(plain))
	case "PACKAGES.gz":
		if c.noGz {
			http.NotFound(w, req)
			return
		}
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte(plain))
		_ = zw.Close()
	case "PACKAGES.rds":
		_, _ = w.Write([]byte("not really an rds"))
	default:
		http.NotFound(w, req)
	}
}

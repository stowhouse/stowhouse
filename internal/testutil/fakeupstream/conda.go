package fakeupstream

import (
	"archive/zip"
	"bytes"
	"crypto/md5" //nolint:gosec // Channels state it beside the SHA-256.
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// Conda is a fake conda channel: a repodata.json and a repodata.json.zst
// for each subdir, and the packages they list.
type Conda struct {
	requestLog
	// URL is the channel's URL, without a trailing slash.
	URL string

	mu sync.Mutex
	// NoZst serves only repodata.json, as old channels do. Set it before
	// the first request.
	NoZst    bool
	records  map[string]map[string]map[string]any // by subdir and file
	removed  map[string][]string
	repodata map[string][]byte // raw override, by subdir
	files    map[string][]byte // by path below URL
}

// CondaPackage is one build of a package.
type CondaPackage struct {
	Name, Version, Build, Subdir string
	// Index are further members of its info/index.json, or others in
	// place of what the fields above say.
	Index map[string]any
	// Record are further members of its repodata record alone: a channel
	// patches what its packages say.
	Record map[string]any
}

// Stem is the package's file name without its extension.
func (p CondaPackage) Stem() string { return p.Name + "-" + p.Version + "-" + p.Build }

// index returns the package's info/index.json.
func (p CondaPackage) index() map[string]any {
	x := map[string]any{
		"name": p.Name, "version": p.Version, "build": p.Build, "build_number": 0, "depends": []string{},
		"license": "BSD-3-Clause", "subdir": p.Subdir, "timestamp": int64(1600000000000),
	}
	if p.Subdir == "noarch" {
		x["noarch"] = "generic"
	}
	maps.Copy(x, p.Index)
	return x
}

// OldCondaPackage is a .tar.bz2 package, old-tool 1.0 build 0 for noarch,
// which has the file share/old-tool.txt.
//
//go:embed testdata/old-tool-1.0-0.tar.bz2
var OldCondaPackage []byte

// CondaFile returns the .conda file of p. It installs share/<name>.txt,
// which holds "<name> <version> <build>".
func CondaFile(t testing.TB, p CondaPackage) []byte {
	t.Helper()
	body := fmt.Appendf(nil, "%s %s %s\n", p.Name, p.Version, p.Build)
	file := "share/" + p.Name + ".txt"
	sum := sha256.Sum256(body)
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	info := map[string][]byte{
		"info/index.json": encode(p.index()),
		"info/about.json": encode(map[string]any{"summary": "The " + p.Name + " package", "keywords": []string{"test"}}),
		"info/files":      []byte(file + "\n"),
		"info/paths.json": encode(map[string]any{"paths_version": 1, "paths": []any{map[string]any{
			"_path": file, "path_type": "hardlink", "sha256": hex.EncodeToString(sum[:]), "size_in_bytes": len(body),
		}}}),
	}
	return CondaZip(t, p.Stem(), info, map[string][]byte{file: body})
}

// CondaZip returns a .conda file named stem with the given files in its
// two archives.
func CondaZip(t testing.TB, stem string, info, pkg map[string][]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	add := func(name string, b []byte) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err == nil {
			_, err = w.Write(b)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	tarZst := func(files map[string][]byte) []byte {
		var tb bytes.Buffer
		if err := writeTar(&tb, files); err != nil {
			t.Fatal(err)
		}
		return Zstd(t, tb.Bytes())
	}
	add("metadata.json", []byte(`{"conda_pkg_format_version": 2}`))
	add("pkg-"+stem+".tar.zst", tarZst(pkg))
	add("info-"+stem+".tar.zst", tarZst(info))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Zstd returns b compressed.
func Zstd(t testing.TB, b []byte) []byte {
	t.Helper()
	w, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	return w.EncodeAll(b, nil)
}

// NewConda starts a fake channel.
func NewConda(t testing.TB) *Conda {
	t.Helper()
	c := &Conda{records: map[string]map[string]map[string]any{}, removed: map[string][]string{}, repodata: map[string][]byte{}, files: map[string][]byte{}}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	c.URL = srv.URL
	return c
}

// Add publishes p as a .conda file and returns it.
func (c *Conda) Add(t testing.TB, p CondaPackage) []byte {
	t.Helper()
	b := CondaFile(t, p)
	rec := p.index()
	maps.Copy(rec, p.Record)
	c.AddFile(p.Subdir, p.Stem()+".conda", b, rec)
	return b
}

// AddOld publishes OldCondaPackage, with more members in its record.
func (c *Conda) AddOld(record map[string]any) {
	rec := map[string]any{
		"name": "old-tool", "version": "1.0", "build": "0", "build_number": 0, "depends": []string{}, "license": "MIT",
		"subdir": "noarch", "noarch": "generic", "timestamp": int64(1500000000000),
	}
	maps.Copy(rec, record)
	c.AddFile("noarch", "old-tool-1.0-0.tar.bz2", OldCondaPackage, rec)
}

// AddFile publishes b as file of subdir with the record rec, to which its
// digests and size are added unless it has them. A nil member is taken
// out.
func (c *Conda) AddFile(subdir, file string, b []byte, rec map[string]any) {
	sum, old := sha256.Sum256(b), md5.Sum(b) //nolint:gosec // As above.
	for k, v := range map[string]any{"sha256": hex.EncodeToString(sum[:]), "md5": hex.EncodeToString(old[:]), "size": len(b)} {
		if _, ok := rec[k]; !ok {
			rec[k] = v
		}
	}
	maps.DeleteFunc(rec, func(_ string, v any) bool { return v == nil })
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.records[subdir] == nil {
		c.records[subdir] = map[string]map[string]any{}
	}
	c.records[subdir][file] = rec
	c.files["/"+subdir+"/"+file] = b
}

// Remove takes file out of the index, as a channel does with a broken
// package: its file stays.
func (c *Conda) Remove(subdir, file string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.records[subdir], file)
	c.removed[subdir] = append(c.removed[subdir], file)
}

// SetFile serves b at path, which starts with '/'.
func (c *Conda) SetFile(path string, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.files[path] = b
}

// SetRepodata replaces the repodata.json of subdir.
func (c *Conda) SetRepodata(subdir string, b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.repodata[subdir] = b
}

// Repodata returns the repodata.json of subdir, nil when it has none.
func (c *Conda) Repodata(subdir string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b := c.repodata[subdir]; b != nil {
		return b
	}
	if c.records[subdir] == nil {
		return nil
	}
	old, conda := map[string]any{}, map[string]any{}
	for file, rec := range c.records[subdir] {
		if strings.HasSuffix(file, ".conda") {
			conda[file] = rec
		} else {
			old[file] = rec
		}
	}
	removed := append([]string{}, c.removed[subdir]...)
	b, err := json.Marshal(map[string]any{
		"info": map[string]any{"subdir": subdir}, "packages": old, "packages.conda": conda, "removed": removed, "repodata_version": 1,
	})
	if err != nil {
		panic(err)
	}
	return b
}

// ServeHTTP implements http.Handler.
func (c *Conda) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.add(r.URL.Path)
	c.mu.Lock()
	b, ok := c.files[r.URL.Path]
	c.mu.Unlock()
	if ok {
		_, _ = w.Write(b)
		return
	}
	subdir, zst := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/repodata.json.zst")
	if !zst {
		subdir, ok = strings.CutSuffix(subdir, "/repodata.json")
	}
	if b = c.Repodata(subdir); b == nil || !zst && !ok || zst && c.NoZst {
		http.NotFound(w, r)
		return
	}
	if zst {
		zw, err := zstd.NewWriter(w)
		if err != nil {
			panic(err)
		}
		_, _ = io.Copy(zw, bytes.NewReader(b))
		_ = zw.Close()
		return
	}
	_, _ = w.Write(b)
}

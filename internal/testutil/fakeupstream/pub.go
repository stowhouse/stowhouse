package fakeupstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Pub is a fake pub repository in the manner of pub.dev: the document of a
// package at /api/packages/<name>, its advisories beside it, and archives at
// /api/archives/<name>-<version>.tar.gz.
type Pub struct {
	requestLog
	// URL is the repository's URL, without a trailing slash.
	URL string

	mu         sync.Mutex
	versions   map[string][]map[string]any // by package, in order
	archives   map[string][]byte           // by file name
	top        map[string]map[string]any   // by package: further members of its document
	advisories map[string][]any
}

// NewPub starts a fake repository.
func NewPub(t testing.TB) *Pub {
	t.Helper()
	r := &Pub{versions: map[string][]map[string]any{}, archives: map[string][]byte{}, top: map[string]map[string]any{}, advisories: map[string][]any{}}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	r.URL = srv.URL
	return r
}

// PubArchive returns the archive of a package as `dart pub publish` makes
// it: a gzipped tar with pubspec.yaml and the package's files at its root.
// pubspec is the pubspec.yaml, and files are further files by path.
func PubArchive(t testing.TB, pubspec string, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	add := func(name, body string) {
		err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		if err == nil {
			_, err = tw.Write([]byte(body))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	add("pubspec.yaml", pubspec)
	for name, body := range files {
		add(name, body)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// PubPackage returns the archive of version of name, a package with one
// library that says which version it is, and its pubspec as the API lists
// it. deps are its dependencies, name to constraint.
func PubPackage(t testing.TB, name, version string, deps map[string]string) (archive []byte, pubspec map[string]any) {
	t.Helper()
	pubspec = map[string]any{"name": name, "version": version, "description": "The " + name + " package.", "environment": map[string]any{"sdk": ">=3.0.0 <4.0.0"}}
	yaml := "name: " + name + "\nversion: " + version + "\ndescription: The " + name + " package.\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\n"
	if len(deps) > 0 {
		d := map[string]any{}
		yaml += "dependencies:\n"
		for dep, constraint := range deps {
			d[dep] = constraint
			yaml += "  " + dep + ": '" + constraint + "'\n"
		}
		pubspec["dependencies"] = d
	}
	archive = PubArchive(t, yaml, map[string]string{
		"lib/" + name + ".dart": "const String version = '" + name + " " + version + "';\n",
		"LICENSE":               "No licence.\n",
	})
	return archive, pubspec
}

// Add publishes a version of name and returns its archive. with are further
// members of the version's entry (retracted, archive_sha256, published); one
// that is nil is left out.
func (r *Pub) Add(t testing.TB, name, version string, with map[string]any) []byte {
	t.Helper()
	archive, pubspec := PubPackage(t, name, version, nil)
	if deps, ok := with["dependencies"].(map[string]string); ok {
		archive, pubspec = PubPackage(t, name, version, deps)
		delete(with, "dependencies")
	}
	sum := sha256.Sum256(archive)
	file := name + "-" + version + ".tar.gz"
	v := map[string]any{
		"version": version, "pubspec": pubspec, "archive_url": r.URL + "/api/archives/" + file,
		"archive_sha256": hex.EncodeToString(sum[:]), "published": time.Now().UTC().Add(-240 * time.Hour).Format(time.RFC3339Nano),
	}
	for k, x := range with {
		if x == nil {
			delete(v, k)
		} else {
			v[k] = x
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.versions[name] = append(r.versions[name], v)
	r.archives[file] = archive
	return archive
}

// Set sets further members of the document of name: isDiscontinued,
// replacedBy, advisoriesUpdated.
func (r *Pub) Set(name string, with map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.top[name] = with
}

// Advise adds a security advisory of name.
func (r *Pub) Advise(name string, advisory map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advisories[name] = append(r.advisories[name], advisory)
}

// Replace puts other bytes where the archive of a version is.
func (r *Pub) Replace(name, version string, archive []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.archives[name+"-"+version+".tar.gz"] = archive
}

// ServeHTTP implements http.Handler.
func (r *Pub) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.add(req.URL.Path)
	r.mu.Lock()
	defer r.mu.Unlock()
	p := strings.TrimPrefix(req.URL.Path, "/")
	if file, ok := strings.CutPrefix(p, "api/archives/"); ok {
		b, ok := r.archives[file]
		if !ok {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
		return
	}
	name, ok := strings.CutPrefix(p, "api/packages/")
	if !ok {
		http.NotFound(w, req)
		return
	}
	var doc any
	if n, ok := strings.CutSuffix(name, "/advisories"); ok {
		if r.versions[n] == nil {
			http.NotFound(w, req)
			return
		}
		list := r.advisories[n]
		if list == nil {
			list = []any{}
		}
		doc = map[string]any{"advisories": list, "advisoriesUpdated": r.top[n]["advisoriesUpdated"]}
	} else {
		vs := r.versions[name]
		if vs == nil || strings.Contains(name, "/") {
			http.NotFound(w, req)
			return
		}
		d := map[string]any{"name": name, "latest": vs[len(vs)-1], "versions": vs}
		for k, x := range r.top[name] {
			d[k] = x
		}
		doc = d
	}
	w.Header().Set("Content-Type", "application/vnd.pub.v2+json")
	_ = json.NewEncoder(w).Encode(doc)
}

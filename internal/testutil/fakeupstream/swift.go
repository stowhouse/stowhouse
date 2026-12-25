package fakeupstream

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Swift is a fake Swift package registry: the releases of a package at
// /<scope>/<name>, the document of one at /<scope>/<name>/<version>, its
// source archive at that path with ".zip", and lookups at /identifiers.
type Swift struct {
	requestLog
	// URL is the registry's URL, without a trailing slash.
	URL string

	mu       sync.Mutex
	releases map[string]map[string]map[string]any // by "<scope>/<name>", by version
	archives map[string][]byte                    // by "<scope>/<name>/<version>.zip"
	accepts  map[string]string                    // the Accept header of the last request, by path
}

// NewSwift starts a fake registry.
func NewSwift(t testing.TB) *Swift {
	t.Helper()
	r := &Swift{releases: map[string]map[string]map[string]any{}, archives: map[string][]byte{}, accepts: map[string]string{}}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	r.URL = srv.URL
	return r
}

// SwiftArchive returns a source archive with the files, each below the
// directory top, or at the root for "".
func SwiftArchive(t testing.TB, top string, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	if top != "" {
		top += "/"
	}
	for _, name := range names {
		w, err := zw.Create(top + name)
		if err == nil {
			_, err = w.Write([]byte(files[name]))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// SwiftManifest is the Package.swift of a library named name that says
// which version it is, with the dependencies deps, lines of Swift.
func SwiftManifest(name, version string, deps ...string) string {
	return "// swift-tools-version:5.7\n// " + name + " " + version + "\nimport PackageDescription\n\nlet package = Package(\n    name: \"" + name +
		"\",\n    products: [.library(name: \"" + name + "\", targets: [\"" + name + "\"])],\n    dependencies: [" + strings.Join(deps, ", ") +
		"],\n    targets: [.target(name: \"" + name + "\")]\n)\n"
}

// SwiftPackage returns the source archive of version of a library named
// name, as `swift package archive-source` makes it: its files in one
// directory.
func SwiftPackage(t testing.TB, name, version string) []byte {
	t.Helper()
	return SwiftArchive(t, name+"-"+version, map[string]string{
		"Package.swift": SwiftManifest(name, version),
		"Sources/" + name + "/" + name + ".swift": "public let version = \"" + version + "\"\n",
	})
}

// Add publishes a release of <scope>.<name> and returns its source archive.
// with are further members of the release's document (publishedAt,
// metadata, resources); one that is nil is left out.
func (r *Swift) Add(t testing.TB, scope, name, version string, with map[string]any) []byte {
	t.Helper()
	return r.AddArchive(scope, name, version, SwiftPackage(t, name, version), with)
}

// AddArchive is Add with the source archive given.
func (r *Swift) AddArchive(scope, name, version string, archive []byte, with map[string]any) []byte {
	sum := sha256.Sum256(archive)
	doc := map[string]any{
		"id": scope + "." + name, "version": version, "metadata": map[string]any{"description": "The " + name + " package."},
		"publishedAt": time.Now().UTC().Add(-240 * time.Hour).Format(time.RFC3339),
		"resources":   []any{map[string]any{"name": "source-archive", "type": "application/zip", "checksum": hex.EncodeToString(sum[:])}},
	}
	for k, x := range with {
		if x == nil {
			delete(doc, k)
		} else {
			doc[k] = x
		}
	}
	key := strings.ToLower(scope + "/" + name)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.releases[key] == nil {
		r.releases[key] = map[string]map[string]any{}
	}
	r.releases[key][version] = doc
	r.archives[key+"/"+version+".zip"] = archive
	return archive
}

// Replace puts other bytes where the source archive of a release is.
func (r *Swift) Replace(scope, name, version string, archive []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.archives[strings.ToLower(scope+"/"+name)+"/"+version+".zip"] = archive
}

// Accept returns the Accept header of the last request for path.
func (r *Swift) Accept(path string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.accepts[path]
}

// ServeHTTP implements http.Handler.
func (r *Swift) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.add(req.URL.Path)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepts[req.URL.Path] = req.Header.Get("Accept")
	w.Header().Set("Content-Version", "1")
	p := strings.ToLower(strings.Trim(req.URL.Path, "/"))
	answer := func(doc any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}
	if p == "identifiers" {
		var ids []string
		for key, releases := range r.releases {
			for _, doc := range releases {
				md, _ := doc["metadata"].(map[string]any)
				urls, _ := md["repositoryURLs"].([]string)
				for _, u := range urls {
					if u == req.URL.Query().Get("url") {
						ids = append(ids, strings.Replace(key, "/", ".", 1))
					}
				}
			}
		}
		if len(ids) == 0 {
			http.NotFound(w, req)
			return
		}
		sort.Strings(ids)
		answer(map[string]any{"identifiers": ids})
		return
	}
	if b, ok := r.archives[p]; ok {
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(b)
		return
	}
	seg := strings.Split(p, "/")
	if len(seg) < 2 || len(seg) > 3 || r.releases[seg[0]+"/"+seg[1]] == nil {
		http.NotFound(w, req)
		return
	}
	releases := r.releases[seg[0]+"/"+seg[1]]
	if len(seg) == 2 {
		list := map[string]any{}
		for v, doc := range releases {
			entry := map[string]any{"url": r.URL + "/" + p + "/" + v}
			if problem, ok := doc["problem"]; ok {
				entry["problem"] = problem
			}
			list[v] = entry
		}
		answer(map[string]any{"releases": list})
		return
	}
	// A version's case is kept: only scopes and names are compared without.
	doc, ok := releases[strings.Trim(req.URL.Path, "/")[len(seg[0])+len(seg[1])+2:]]
	if !ok {
		http.NotFound(w, req)
		return
	}
	out := map[string]any{}
	for k, x := range doc {
		if k != "problem" {
			out[k] = x
		}
	}
	answer(out)
}

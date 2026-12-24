package fakeupstream

import (
	"archive/zip"
	"bytes"
	"crypto/sha1" //nolint:gosec // Commits are named by it.
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Composer is a fake Composer 2 repository in the manner of Packagist:
// packages.json, minified metadata below /p2/, a zip of a commit for each
// version below /zips/, and security advisories.
type Composer struct {
	requestLog
	// URL is the repository's URL, without a trailing slash.
	URL string

	mu         sync.Mutex
	versions   map[string][]map[string]any // by package, in order
	zips       map[string][]byte           // by path
	root       func(map[string]any)
	advisories map[string][]any
	asked      [][]string
	down       bool
	noDev      bool
}

// NewComposer starts a fake repository.
func NewComposer(t testing.TB) *Composer {
	t.Helper()
	r := &Composer{versions: map[string][]map[string]any{}, zips: map[string][]byte{}, advisories: map[string][]any{}}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	r.URL = srv.URL
	return r
}

// ComposerCommit is the commit that Add says version of name is of.
func ComposerCommit(name, version string) string {
	sum := sha1.Sum([]byte(name + "@" + version)) //nolint:gosec // As git does.
	return hex.EncodeToString(sum[:])
}

// ComposerZip returns the zip of a package as a git host makes it: in one
// directory, with the commit as its comment unless that is "". manifest is
// the composer.json.
func ComposerZip(t testing.TB, commit string, manifest map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range [][2]string{{"package-1/composer.json", string(b)}, {"package-1/src/value.php", "<?php\nreturn " + fmt.Sprintf("'%v %s'", manifest["name"], commit) + ";\n"}} {
		w, err := zw.Create(f[0])
		if err == nil {
			_, err = io.WriteString(w, f[1])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.SetComment(commit); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Add publishes a version of name, in place of one it has, and returns its
// zip. with are further members of its metadata; one that is nil is left
// out.
func (r *Composer) Add(t testing.TB, name, version string, with map[string]any) []byte {
	t.Helper()
	commit := ComposerCommit(name, version)
	if d, ok := with["dist"].(map[string]any); ok && d["reference"] != nil {
		commit = fmt.Sprint(d["reference"])
	}
	b := ComposerZip(t, commit, map[string]any{"name": name})
	path := "/zips/" + name + "/" + commit + ".zip"
	m := map[string]any{
		"name": name, "version": version, "type": "library", "description": "The package " + name, "license": []any{"MIT"},
		"time": "2020-01-02T03:04:05+00:00", "published-time": "2020-01-02T04:00:00+00:00",
		"source":           map[string]any{"type": "git", "url": "https://git.example/" + name + ".git", "reference": commit},
		"dist":             map[string]any{"type": "zip", "url": r.URL + path, "reference": commit, "shasum": ""},
		"notification-url": r.URL + "/downloads/", "autoload": map[string]any{"files": []any{"src/value.php"}},
	}
	for k, v := range with {
		d, isMap := v.(map[string]any)
		switch base, ok := m[k].(map[string]any); {
		case v == nil:
			delete(m, k)
		case ok && isMap && k == "dist":
			for k, v := range d {
				base[k] = v
			}
		default:
			m[k] = v
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zips[path] = b
	if i := slices.IndexFunc(r.versions[name], func(m map[string]any) bool { return m["version"] == version }); i >= 0 {
		r.versions[name][i] = m
	} else {
		r.versions[name] = append(r.versions[name], m)
	}
	return b
}

// SetZip replaces the zip of the commit of name.
func (r *Composer) SetZip(name, commit string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zips["/zips/"+name+"/"+commit+".zip"] = b
}

// SetDown makes every answer a 503, or no longer.
func (r *Composer) SetDown(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = down
}

// NoDev makes the metadata of branches a 404, as a repository of releases
// alone may answer it.
func (r *Composer) NoDev() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.noDev = true
}

// EditRoot changes packages.json before it is sent.
func (r *Composer) EditRoot(edit func(map[string]any)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.root = edit
}

// Advise adds a security advisory about the versions affected of name.
func (r *Composer) Advise(name, id, affected string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advisories[name] = append(r.advisories[name], map[string]any{
		"advisoryId": id, "packageName": name, "affectedVersions": affected, "title": "Bad " + id, "cve": nil, "link": "https://advisories.example/" + id,
		"reportedAt": "2024-01-01 00:00:00", "sources": []any{map[string]any{"name": "GitHub", "remoteId": id}}, "severity": "high",
	})
}

// Asked are the names of each request for advisories, sorted.
func (r *Composer) Asked() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.asked)
}

func isBranch(version any) bool {
	v := fmt.Sprint(version)
	return strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev")
}

// ServeHTTP implements http.Handler.
func (r *Composer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.add(req.URL.Path)
	r.mu.Lock()
	defer r.mu.Unlock()
	path := req.URL.Path
	if r.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if b, ok := r.zips[path]; ok {
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(b)
		return
	}
	answer := func(doc any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}
	switch rest, p2 := strings.CutPrefix(path, "/p2/"); {
	case path == "/packages.json":
		doc := map[string]any{"packages": []any{}, "metadata-url": "/p2/%package%.json", "notify-batch": r.URL + "/downloads/",
			"security-advisories": map[string]any{"metadata": true, "api-url": r.URL + "/api/security-advisories/"}}
		if r.root != nil {
			r.root(doc)
		}
		answer(doc)
		return
	case path == "/api/security-advisories/" && req.Method == http.MethodPost:
		b, _ := io.ReadAll(req.Body)
		form, _ := url.ParseQuery(string(b))
		out := map[string]any{}
		var names []string
		for k, vs := range form {
			if strings.HasPrefix(k, "packages[") {
				names = append(names, vs...)
			}
		}
		slices.Sort(names)
		r.asked = append(r.asked, names)
		for _, n := range names {
			if len(r.advisories[n]) > 0 {
				out[n] = r.advisories[n]
			}
		}
		if len(out) == 0 {
			answer(map[string]any{"advisories": []any{}}) // As PHP writes it.
			return
		}
		answer(map[string]any{"advisories": out})
		return
	case p2:
		name, dev := strings.CutSuffix(strings.TrimSuffix(rest, ".json"), "~dev")
		all := r.versions[name]
		if len(all) == 0 || dev && r.noDev {
			break
		}
		doc := map[string]any{"packages": map[string]any{name: minified(all, dev)}, "minified": "composer/2.0"}
		if a := r.advisories[name]; len(a) > 0 {
			doc["security-advisories"] = a
		}
		answer(doc)
		return
	}
	http.NotFound(w, req)
}

// minified lists the versions of all that are branches, or are not, each
// with what differs from the one before.
func minified(all []map[string]any, dev bool) []any {
	out := []any{}
	last := map[string]any{}
	for _, m := range all {
		if isBranch(m["version"]) != dev {
			continue
		}
		d := map[string]any{}
		for k, v := range m {
			a, _ := json.Marshal(v)
			b, _ := json.Marshal(last[k])
			if _, ok := last[k]; !ok || !bytes.Equal(a, b) {
				d[k] = v
			}
		}
		for k := range last {
			if _, ok := m[k]; !ok {
				d[k] = "__unset"
			}
		}
		out, last = append(out, d), m
	}
	return out
}

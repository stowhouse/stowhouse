package fakeupstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5" //nolint:gosec // What Conan's manifests are made of.
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Conan is a fake Conan remote in the manner of conan_server: the v2 API
// with revisions, as far as a client reads it.
type Conan struct {
	requestLog
	// URL is the remote's URL, without a trailing slash.
	URL string

	mu sync.Mutex
	// files are by path, and times by the directory of a revision.
	files map[string][]byte
	times map[string]string
}

// NewConan starts a fake remote.
func NewConan(t testing.TB) *Conan {
	t.Helper()
	r := &Conan{files: map[string][]byte{}, times: map[string]string{}}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	r.URL = srv.URL
	return r
}

// ConanFiles are the files of a revision of a recipe or a binary, as a
// client uploads them.
type ConanFiles struct {
	// Revision is the MD5 of what the manifest lists.
	Revision string
	Files    map[string][]byte
}

// ConanRecipe returns the revision of a recipe: its conanfile.py, the files
// it exports, and the sources it exports.
func ConanRecipe(t testing.TB, conanfile string, exports, sources map[string]string) ConanFiles {
	t.Helper()
	list := map[string]string{"conanfile.py": conanfile}
	out := ConanFiles{Files: map[string][]byte{"conanfile.py": []byte(conanfile)}}
	for n, b := range exports {
		list[n] = b
	}
	for n, b := range sources {
		list["export_source/"+n] = b
	}
	if len(exports) > 0 {
		out.Files["conan_export.tgz"] = ConanArchive(t, exports)
	}
	if len(sources) > 0 {
		out.Files["conan_sources.tgz"] = ConanArchive(t, sources)
	}
	out.manifest(list)
	return out
}

// ConanBinary returns the revision of a binary with these files.
func ConanBinary(t testing.TB, info string, files map[string]string) ConanFiles {
	t.Helper()
	list := maps.Clone(files)
	if list == nil {
		list = map[string]string{}
	}
	list["conaninfo.txt"] = info
	out := ConanFiles{Files: map[string][]byte{"conaninfo.txt": []byte(info), "conan_package.tgz": ConanArchive(t, files)}}
	out.manifest(list)
	return out
}

func (f *ConanFiles) manifest(files map[string]string) {
	sum := func(s string) string {
		h := md5.Sum([]byte(s)) //nolint:gosec // As above.
		return hex.EncodeToString(h[:])
	}
	var b strings.Builder
	for _, n := range slices.Sorted(maps.Keys(files)) {
		b.WriteString(n + ": " + sum(files[n]) + "\n")
	}
	f.Revision = sum(b.String())
	f.Files["conanmanifest.txt"] = []byte("1577934245\n" + b.String())
}

// ConanArchive returns a .tgz of files.
func ConanArchive(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	for _, n := range slices.Sorted(maps.Keys(files)) {
		err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n]))})
		if err == nil {
			_, err = io.WriteString(tw, files[n])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// ConanDir is the path of a recipe, "name/version" or
// "name/version@user/channel".
func ConanDir(ref string) string {
	ref, at, ok := strings.Cut(ref, "@")
	if !ok {
		at = "_/_"
	}
	return "v2/conans/" + ref + "/" + at
}

// conanTime is when what is added without a time was uploaded.
const conanTime = "2020-01-02T03:04:05.123456+00:00"

// Add publishes a recipe revision, uploaded at the time at ("": in 2020),
// and returns its path.
func (r *Conan) Add(ref string, f ConanFiles, at string) string {
	return r.add(ConanDir(ref)+"/revisions/"+f.Revision, f, at)
}

// AddBinary publishes a revision of the binary id of the recipe revision at
// dir, which Add returned, and returns its path.
func (r *Conan) AddBinary(dir, id string, f ConanFiles, at string) string {
	return r.add(dir+"/packages/"+id+"/revisions/"+f.Revision, f, at)
}

func (r *Conan) add(dir string, f ConanFiles, at string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at == "" {
		at = conanTime
	}
	r.times[dir] = at
	for n, b := range f.Files {
		r.files[dir+"/files/"+n] = b
	}
	return dir
}

// Release publishes a small recipe and returns its revision.
func (r *Conan) Release(t testing.TB, ref, at string) string {
	t.Helper()
	name, _, _ := strings.Cut(ref, "/")
	f := ConanRecipe(t, "from conan import ConanFile\n\nclass Recipe(ConanFile):\n    name = \""+name+"\"\n    license = \"MIT\"\n    # "+ref+" "+at+"\n", nil, nil)
	r.Add(ref, f, at)
	return f.Revision
}

// Set replaces the file at a path; nil removes it.
func (r *Conan) Set(p string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.files[p] = b; b == nil {
		delete(r.files, p)
	}
}

// SetTime changes when the revision at dir was uploaded, as the remote
// writes it.
func (r *Conan) SetTime(dir, at string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.times[dir] = at
}

// Remove removes everything below dir.
func (r *Conan) Remove(dir string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	below := func(p string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
	maps.DeleteFunc(r.files, func(p string, _ []byte) bool { return below(p) })
	maps.DeleteFunc(r.times, func(p, _ string) bool { return below(p) })
}

type conanRevision struct {
	Revision string `json:"revision"`
	Time     string `json:"time"`
}

// revisions are those directly below dir, newest first.
func (r *Conan) revisions(dir string) []conanRevision {
	var out []conanRevision
	for d, at := range r.times {
		if path.Dir(d) == dir {
			out = append(out, conanRevision{path.Base(d), at})
		}
	}
	slices.SortFunc(out, func(a, b conanRevision) int { return strings.Compare(b.Time+b.Revision, a.Time+a.Revision) })
	return out
}

// ServeHTTP implements http.Handler.
func (r *Conan) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := strings.TrimPrefix(req.URL.Path, "/")
	r.requestLog.add(req.URL.RequestURI())
	answer := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	dir, last := path.Dir(p), path.Base(p)
	switch {
	case p == "v1/ping":
		w.Header().Set("X-Conan-Server-Capabilities", "revisions")
		return
	case p == "v2/conans/search":
		answer(map[string]any{"results": r.search(req.URL.Query().Get("q"))})
		return
	case r.files[p] != nil:
		_, _ = w.Write(r.files[p])
		return
	case last == "revisions" || last == "latest":
		if revs := r.revisions(dir + "/revisions"); len(revs) > 0 && last == "latest" {
			answer(revs[0])
			return
		} else if len(revs) > 0 {
			answer(map[string]any{"revisions": revs})
			return
		}
	case last == "files" && r.times[dir] != "":
		names := map[string]any{}
		for f := range r.files {
			if n, ok := strings.CutPrefix(f, p+"/"); ok {
				names[n] = map[string]any{}
			}
		}
		answer(map[string]any{"files": names})
		return
	case last == "search" && r.times[dir] != "":
		out := map[string]any{}
		for d := range r.times {
			if rest, ok := strings.CutPrefix(d, dir+"/packages/"); ok {
				out[strings.SplitN(rest, "/", 2)[0]] = map[string]any{"content": string(r.files[d+"/files/conaninfo.txt"])}
			}
		}
		answer(out)
		return
	}
	http.Error(w, "404: Not Found", http.StatusNotFound)
}

// search finds the recipes whose reference matches a pattern, in which '*'
// stands for anything.
func (r *Conan) search(pattern string) []string {
	found := map[string]bool{}
	match := regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$").MatchString
	for d := range r.times {
		seg := strings.Split(d, "/")
		if len(seg) != 8 {
			continue
		}
		ref := seg[2] + "/" + seg[3]
		if seg[4] != "_" {
			ref += "@" + seg[4] + "/" + seg[5]
		}
		if match(ref) || match(seg[2]) || match(seg[2]+"/"+seg[3]) {
			found[ref] = true
		}
	}
	return slices.Sorted(maps.Keys(found))
}

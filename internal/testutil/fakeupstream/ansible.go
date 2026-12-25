package fakeupstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Galaxy is a fake Ansible Galaxy server in the manner of
// galaxy.ansible.com: an API root at /api/ that names v3, the v3
// collection API at /api/v3/collections/, which redirects to the paths
// below /api/v3/plugin/ansible/content/published/ where the documents
// are, pages of versions with links that are paths, and tarballs.
type Galaxy struct {
	requestLog
	// URL is the server's URL, without a trailing slash.
	URL string

	mu       sync.Mutex
	versions map[string][]*galaxyVersion // by "namespace/name", in the order added
	tars     map[string][]byte           // by file name
	down     bool
	pageSize int
	root     map[string]any
}

type galaxyVersion struct {
	version string
	created string
	doc     map[string]any
}

// galaxyIndex is where the real server keeps the collection documents.
const galaxyIndex = "/api/v3/plugin/ansible/content/published/collections/index/"

// galaxyArtifacts is where the real server says tarballs are.
const galaxyArtifacts = "/api/v3/plugin/ansible/content/published/collections/artifacts/"

// NewGalaxy starts a fake server.
func NewGalaxy(t testing.TB) *Galaxy {
	t.Helper()
	g := &Galaxy{versions: map[string][]*galaxyVersion{}, tars: map[string][]byte{}}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	g.URL = srv.URL
	return g
}

// AnsibleCollection returns the tarball of a collection as ansible-galaxy
// collection build writes it: MANIFEST.json and FILES.json at the root,
// meta/runtime.yml and a README. info are further members of its
// collection_info, or replace those it has; "requires_ansible" is the one
// of meta/runtime.yml (default ">=2.15.0").
func AnsibleCollection(t testing.TB, namespace, name, version string, info map[string]any) []byte {
	t.Helper()
	ci := map[string]any{
		"namespace": namespace, "name": name, "version": version, "authors": []any{"Test <test@example.com>"}, "readme": "README.md",
		"tags": []any{"tools"}, "description": "The collection " + namespace + "." + name, "license": []any{"MIT"}, "license_file": nil,
		"dependencies": map[string]any{}, "repository": "https://git.example/" + namespace + "/" + name, "documentation": nil, "homepage": nil, "issues": nil,
	}
	requires := ">=2.15.0"
	for k, v := range info {
		if k == "requires_ansible" {
			requires = fmt.Sprint(v)
			continue
		}
		ci[k] = v
	}
	readme := []byte("# " + namespace + "." + name + " " + version + "\n")
	runtime := []byte("---\nrequires_ansible: '" + requires + "'\n")
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	files, err := json.MarshalIndent(map[string]any{"format": 1, "files": []any{
		map[string]any{"name": ".", "ftype": "dir", "chksum_type": nil, "chksum_sha256": nil, "format": 1},
		map[string]any{"name": "README.md", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sum(readme), "format": 1},
		map[string]any{"name": "meta", "ftype": "dir", "chksum_type": nil, "chksum_sha256": nil, "format": 1},
		map[string]any{"name": "meta/runtime.yml", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sum(runtime), "format": 1},
	}}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := json.MarshalIndent(map[string]any{"collection_info": ci, "format": 1,
		"file_manifest_file": map[string]any{"name": "FILES.json", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sum(files), "format": 1}}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Name: "meta/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		name string
		body []byte
	}{{"MANIFEST.json", manifest}, {"FILES.json", files}, {"README.md", readme}, {"meta/runtime.yml", runtime}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.body); err != nil {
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

// Add publishes a version of namespace.name, in place of one it has, and
// returns its tarball. info is as for AnsibleCollection; "created_at" is
// when it was published (default 2020-01-02T03:04:05.000000Z).
func (g *Galaxy) Add(t testing.TB, namespace, name, version string, info map[string]any) []byte {
	t.Helper()
	created := "2020-01-02T03:04:05.000000Z"
	manifestInfo := map[string]any{}
	for k, v := range info {
		if k == "created_at" {
			created = fmt.Sprint(v)
			continue
		}
		manifestInfo[k] = v
	}
	b := AnsibleCollection(t, namespace, name, version, manifestInfo)
	file := namespace + "-" + name + "-" + version + ".tar.gz"
	sum := sha256.Sum256(b)
	requires := ">=2.15.0"
	if v, ok := info["requires_ansible"]; ok {
		requires = fmt.Sprint(v)
	}
	md := map[string]any{
		"authors": []any{"Test <test@example.com>"}, "contents": []any{}, "dependencies": map[string]any{}, "description": "The collection " + namespace + "." + name,
		"documentation": "", "homepage": "", "issues": "", "license": []any{"MIT"}, "repository": "https://git.example/" + namespace + "/" + name, "tags": []any{"tools"},
	}
	for _, k := range []string{"dependencies", "license", "description", "tags"} {
		if v, ok := info[k]; ok {
			md[k] = v
		}
	}
	index := galaxyIndex + namespace + "/" + name + "/"
	doc := map[string]any{
		"version": version, "href": index + "versions/" + version + "/", "created_at": created, "updated_at": created, "requires_ansible": requires, "marks": []any{},
		"artifact":     map[string]any{"filename": file, "sha256": hex.EncodeToString(sum[:]), "size": len(b)},
		"collection":   map[string]any{"id": "0", "name": name, "href": index},
		"download_url": g.URL + galaxyArtifacts + file, "name": name, "namespace": map[string]any{"name": namespace, "metadata_sha256": nil},
		"signatures": []any{}, "metadata": md, "git_url": nil, "git_commit_sha": nil, "manifest": map[string]any{}, "files": map[string]any{},
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tars[file] = b
	v := &galaxyVersion{version: version, created: created, doc: doc}
	key := namespace + "/" + name
	if i := slices.IndexFunc(g.versions[key], func(o *galaxyVersion) bool { return o.version == version }); i >= 0 {
		g.versions[key][i] = v
	} else {
		g.versions[key] = append(g.versions[key], v)
	}
	return b
}

// Edit changes the document of a version before it is next sent.
func (g *Galaxy) Edit(namespace, name, version string, edit func(doc map[string]any)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, v := range g.versions[namespace+"/"+name] {
		if v.version == version {
			edit(v.doc)
		}
	}
}

// SetTarball replaces the tarball of a file name, without changing what
// the version's document says of it.
func (g *Galaxy) SetTarball(file string, b []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tars[file] = b
}

// SetDown makes every answer a 503, or no longer.
func (g *Galaxy) SetDown(down bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.down = down
}

// SetPageSize bounds the versions of one page, whatever limit is asked.
func (g *Galaxy) SetPageSize(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pageSize = n
}

// SetRoot replaces the API root document.
func (g *Galaxy) SetRoot(root map[string]any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.root = root
}

// ServeHTTP implements http.Handler.
func (g *Galaxy) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	g.add(req.URL.Path)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	path := req.URL.Path
	answer := func(doc any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}
	missing := func() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"status":"404","code":"not_found","title":"Not found."}]}`))
	}
	if path == "/api/" {
		root := g.root
		if root == nil {
			root = map[string]any{"available_versions": map[string]any{"v1": "v1/", "v3": "v3/", "pulp-v3": "pulp/api/v3/"}, "server_version": "4.10.0dev"}
		}
		answer(root)
		return
	}
	if rest, ok := strings.CutPrefix(path, "/api/v3/collections/"); ok {
		// As the real server: the documents are elsewhere.
		to := galaxyIndex + rest
		if req.URL.RawQuery != "" {
			to += "?" + req.URL.RawQuery
		}
		http.Redirect(w, req, to, http.StatusFound) //nolint:gosec // A test server; the path is the request's own.
		return
	}
	if file, ok := strings.CutPrefix(path, galaxyArtifacts); ok {
		b, ok := g.tars[file]
		if !ok {
			missing()
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(b)
		return
	}
	rest, ok := strings.CutPrefix(path, galaxyIndex)
	seg := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if !ok || len(seg) < 2 {
		missing()
		return
	}
	vs := g.versions[seg[0]+"/"+seg[1]]
	if len(vs) == 0 {
		missing()
		return
	}
	index := galaxyIndex + seg[0] + "/" + seg[1] + "/"
	switch {
	case len(seg) == 2:
		last := vs[len(vs)-1]
		answer(map[string]any{"href": index, "namespace": seg[0], "name": seg[1], "deprecated": false, "versions_url": index + "versions/",
			"highest_version": map[string]any{"href": index + "versions/" + last.version + "/", "version": last.version},
			"created_at":      vs[0].created, "updated_at": last.created, "download_count": 7})
	case len(seg) == 3 && seg[2] == "versions":
		limit, _ := strconv.Atoi(req.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(req.URL.Query().Get("offset"))
		if limit <= 0 {
			limit = 10
		}
		if g.pageSize > 0 && limit > g.pageSize {
			limit = g.pageSize
		}
		// Newest first, as the real server lists them.
		all := slices.Clone(vs)
		slices.Reverse(all)
		lo, hi := min(offset, len(all)), min(offset+limit, len(all))
		data := []any{}
		for _, v := range all[lo:hi] {
			data = append(data, map[string]any{"version": v.version, "href": index + "versions/" + v.version + "/", "created_at": v.created, "updated_at": v.created,
				"requires_ansible": v.doc["requires_ansible"], "marks": []any{}})
		}
		at := func(o int) string { return fmt.Sprintf("%sversions/?limit=%d&offset=%d", index, limit, o) }
		links := map[string]any{"first": at(0), "previous": nil, "next": nil, "last": at(max(len(all)-1, 0) / limit * limit)}
		if hi < len(all) {
			links["next"] = at(hi)
		}
		if lo > 0 {
			links["previous"] = at(max(lo-limit, 0))
		}
		answer(map[string]any{"meta": map[string]any{"count": len(all)}, "links": links, "data": data})
	case len(seg) == 4 && seg[2] == "versions":
		for _, v := range vs {
			if v.version == seg[3] {
				answer(v.doc)
				return
			}
		}
		missing()
	default:
		missing()
	}
}

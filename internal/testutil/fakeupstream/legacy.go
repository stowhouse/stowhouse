package fakeupstream

import (
	"cmp"
	"crypto/md5"  //nolint:gosec // The servers state it.
	"crypto/sha1" //nolint:gosec // The servers state it.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Legacy is a fake Nexus Repository 3 (NewNexus) or Artifactory
// (NewArtifactory): the parts of their REST APIs, and of the clients'
// paths beside them, that a migration reads (ADR 0074). The shapes are
// those of the vendors' documentation; no real server was recorded.
type Legacy struct {
	requestLog
	// URL is the server's base URL, for Artifactory with its /artifactory.
	URL string

	artifactory bool

	mu    sync.Mutex
	repos []*legacyRepo
	// user and pass are required of every request when user is not "".
	user, pass string
	// limited: the account is no administrator.
	limited bool
	// noAQL: queries are refused, as by an edition without them.
	noAQL    bool
	pageSize int
	api      map[string]any
	faults   map[string][]LegacyFault
	moved    map[string]string
	served   map[string][]byte
}

// LegacyFault is an answer given instead of the real one, once.
type LegacyFault struct {
	Status     int
	RetryAfter string
	// Cut sends that many bytes of the real answer and drops the
	// connection.
	Cut int
}

// LegacyFile is a stored file.
type LegacyFile struct {
	Path        string
	Body        []byte
	ContentType string
	Modified    time.Time
	By          string
	// Group, Name and Version are the component's (Nexus).
	Group, Name, Version string
	// OnlyMD5 leaves the stronger checksums out of the listing.
	OnlyMD5 bool
}

type legacyRepo struct {
	name, format, kind string
	settings           map[string]any
	files              []LegacyFile
	// docs are generated documents, by the path clients ask for.
	docs     map[string][]byte
	registry *OCI
}

// LegacyPageSize is how many components a page of the fake Nexus has.
const LegacyPageSize = 3

// NewNexus starts a fake Nexus Repository 3.
func NewNexus(t testing.TB) *Legacy { return newLegacy(t, false) }

// NewArtifactory starts a fake Artifactory.
func NewArtifactory(t testing.TB) *Legacy { return newLegacy(t, true) }

func newLegacy(t testing.TB, artifactory bool) *Legacy {
	t.Helper()
	l := &Legacy{artifactory: artifactory, pageSize: LegacyPageSize, api: map[string]any{}, faults: map[string][]LegacyFault{},
		moved: map[string]string{}, served: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(l.serve))
	t.Cleanup(srv.Close)
	l.URL = srv.URL
	if artifactory {
		l.URL += "/artifactory"
	}
	return l
}

// AddRepo defines a repository. kind is the server's word ("hosted",
// "local"); settings are merged into its settings' JSON.
func (l *Legacy) AddRepo(name, format, kind string, settings map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.repos = append(l.repos, &legacyRepo{name: name, format: format, kind: kind, settings: settings, docs: map[string][]byte{}})
}

// Put stores files in repo, replacing those of the same path.
func (l *Legacy) Put(t testing.TB, repo string, files ...LegacyFile) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.repo(repo)
	if r == nil {
		t.Fatalf("fake server has no repository %q", repo)
	}
	for _, f := range files {
		i := slices.IndexFunc(r.files, func(h LegacyFile) bool { return h.Path == f.Path })
		if i < 0 {
			r.files = append(r.files, f)
			continue
		}
		r.files[i] = f
	}
}

// SetDoc serves body as a document the server generates in repo: an npm
// packument by package name, a crate's index file by its path.
func (l *Legacy) SetDoc(repo, path string, body []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.repo(repo).docs[path] = body
}

// PutNPM stores the packages of up in repo.
func (l *Legacy) PutNPM(t testing.TB, repo string, up *NPM) {
	t.Helper()
	up.mu.Lock()
	names := slices.Sorted(maps.Keys(up.pkgs))
	up.mu.Unlock()
	for _, name := range names {
		l.SetDoc(repo, name, fetch(t, up.URL+"/"+name))
		up.mu.Lock()
		p := *up.pkgs[name]
		up.mu.Unlock()
		for _, v := range p.order {
			l.Put(t, repo, LegacyFile{Path: name + "/-/" + name + "-" + v + ".tgz", Body: p.versions[v].tarball, ContentType: "application/x-compressed",
				Modified: p.versions[v].published.Add(time.Hour), By: "ci", Name: name, Version: v})
		}
	}
}

// PutPyPI stores the files of up in repo.
func (l *Legacy) PutPyPI(t testing.TB, repo string, up *PyPI) {
	t.Helper()
	up.mu.Lock()
	defer up.mu.Unlock()
	for _, name := range slices.Sorted(maps.Keys(up.projects)) {
		for _, f := range up.projects[name].files {
			p := "packages/" + name + "/" + f.version + "/" + f.filename
			if l.artifactory {
				p = name + "/" + f.version + "/" + f.filename
			}
			l.Put(t, repo, LegacyFile{Path: p, Body: f.data, Modified: f.uploaded, By: "ci", Name: name, Version: f.version})
		}
	}
}

// PutCargo stores the crates of up in repo.
func (l *Legacy) PutCargo(t testing.TB, repo string, up *Cargo) {
	t.Helper()
	up.mu.Lock()
	names := slices.Sorted(maps.Keys(up.crates))
	up.mu.Unlock()
	for _, name := range names {
		index := legacyIndexPath(name)
		l.SetDoc(repo, index, fetch(t, up.URL+"/"+index))
		up.mu.Lock()
		versions := slices.Clone(up.crates[name].versions)
		up.mu.Unlock()
		for _, v := range versions {
			p := "crates/" + v.name + "/" + v.vers + "/download"
			if l.artifactory {
				p = "crates/" + v.name + "/" + v.name + "-" + v.vers + ".crate"
			}
			l.Put(t, repo, LegacyFile{Path: p, Body: v.crate, Modified: v.published.Add(time.Hour), By: "ci", Name: v.name, Version: v.vers})
		}
	}
}

// legacyIndexPath is the sparse index path of a crate name of four or more
// letters, or shorter.
func legacyIndexPath(name string) string {
	switch len(name) {
	case 1, 2:
		return strconv.Itoa(len(name)) + "/" + name
	case 3:
		return "3/" + name[:1] + "/" + name
	}
	return name[:2] + "/" + name[2:4] + "/" + name
}

// PutGo stores the modules of up in repo. Their paths have no uppercase
// letter.
func (l *Legacy) PutGo(t testing.TB, repo string, up *Go) {
	t.Helper()
	up.mu.Lock()
	defer up.mu.Unlock()
	for _, mod := range slices.Sorted(maps.Keys(up.mods)) {
		for _, v := range up.mods[mod].order {
			g := up.mods[mod].versions[v]
			var info struct{ Time time.Time }
			if err := json.Unmarshal(g.info, &info); err != nil {
				t.Fatal(err)
			}
			for ext, b := range map[string][]byte{".info": g.info, ".mod": g.mod, ".zip": g.zip} {
				l.Put(t, repo, LegacyFile{Path: mod + "/@v/" + v + ext, Body: b, Modified: info.Time, By: "ci", Name: mod, Version: v})
			}
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Map order is random: the versions' files belong together.
	r := l.repo(repo)
	slices.SortFunc(r.files, func(a, b LegacyFile) int { return strings.Compare(a.Path, b.Path) })
}

// PutOCI stores the images of up in repo, and serves them from it.
func (l *Legacy) PutOCI(t testing.TB, repo string, up *OCI) {
	t.Helper()
	at := time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC)
	up.mu.Lock()
	defer up.mu.Unlock()
	for _, k := range slices.Sorted(maps.Keys(up.manifests)) {
		o := up.manifests[k]
		name, ref, _ := strings.Cut(k, "@")
		p := "v2/" + name + "/manifests/" + ref
		if l.artifactory {
			file := "manifest.json"
			if o.mediaType == OCIIndex {
				file = "list.manifest.json"
			}
			p = name + "/" + strings.Replace(ref, ":", "__", 1) + "/" + file
		}
		l.Put(t, repo, LegacyFile{Path: p, Body: o.body, ContentType: o.mediaType, Modified: at, By: "ci", Name: name, Version: ref})
	}
	for _, d := range slices.Sorted(maps.Keys(up.blobs)) {
		p := "v2/-/blobs/" + d
		if l.artifactory {
			p = "layers/" + strings.Replace(d, ":", "__", 1)
		}
		l.Put(t, repo, LegacyFile{Path: p, Body: up.blobs[d], Modified: at})
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.repo(repo).registry = up
}

func fetch(t testing.TB, u string) []byte {
	t.Helper()
	resp, err := http.Get(u) //nolint:gosec,noctx // A fake of this package.
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %v", u, resp.StatusCode, err)
	}
	return b
}

// RequireAuth makes every request need basic credentials. limited: the
// account may read repositories but no settings, users or permissions.
func (l *Legacy) RequireAuth(user, pass string, limited bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.user, l.pass, l.limited = user, pass, limited
}

// DisableAQL makes the fake Artifactory refuse queries.
func (l *Legacy) DisableAQL() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.noAQL = true
}

// SetAPI serves v as JSON at path below the base URL, to an administrator.
func (l *Legacy) SetAPI(path string, v any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.api[path] = v
}

// Fault answers the next requests of path, below the base URL, with fs,
// one each.
func (l *Legacy) Fault(path string, fs ...LegacyFault) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.faults[path] = append(l.faults[path], fs...)
}

// Redirect answers requests of path with a redirect to location.
func (l *Legacy) Redirect(path, location string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.moved[path] = location
}

// Tamper serves b at path, below the base URL, while the listing states
// the real file.
func (l *Legacy) Tamper(path string, b []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.served[path] = b
}

// repo returns the repository; the caller holds l.mu.
func (l *Legacy) repo(name string) *legacyRepo {
	for _, r := range l.repos {
		if r.name == name {
			return r
		}
	}
	return nil
}

func (l *Legacy) serve(w http.ResponseWriter, req *http.Request) {
	p := strings.TrimPrefix(req.URL.Path, "/")
	if l.artifactory {
		p = strings.TrimPrefix(p, "artifactory/")
	}
	l.add(req.Method + " " + p)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.user != "" {
		if u, pw, ok := req.BasicAuth(); !ok || u != l.user || pw != l.pass {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	if fs := l.faults[p]; len(fs) > 0 {
		l.faults[p] = fs[1:]
		if fs[0].Status != 0 {
			if fs[0].RetryAfter != "" {
				w.Header().Set("Retry-After", fs[0].RetryAfter)
			}
			http.Error(w, "fault", fs[0].Status)
			return
		}
		if fs[0].Cut > 0 {
			rec := httptest.NewRecorder()
			l.answer(rec, req, p)
			w.Header().Set("Content-Length", strconv.Itoa(rec.Body.Len()))
			_, _ = w.Write(rec.Body.Bytes()[:fs[0].Cut])
			panic(http.ErrAbortHandler)
		}
	}
	if to := l.moved[p]; to != "" {
		http.Redirect(w, req, to, http.StatusFound)
		return
	}
	if b, ok := l.served[p]; ok {
		writeBody(w, "application/octet-stream", b)
		return
	}
	l.answer(w, req, p)
}

func (l *Legacy) answer(w http.ResponseWriter, req *http.Request, p string) {
	if v, ok := l.api[p]; ok {
		if l.limited {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		legacyJSON(w, v)
		return
	}
	if l.artifactory {
		l.answerArtifactory(w, req, p)
		return
	}
	l.answerNexus(w, req, p)
}

func legacyJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeBody(w, "application/json", b)
}

func (f LegacyFile) sums() map[string]string {
	m5 := md5.Sum(f.Body) //nolint:gosec // See the import.
	out := map[string]string{"md5": hex.EncodeToString(m5[:])}
	if !f.OnlyMD5 {
		s1, s2 := sha1.Sum(f.Body), sha256.Sum256(f.Body) //nolint:gosec // See the import.
		out["sha1"], out["sha256"] = hex.EncodeToString(s1[:]), hex.EncodeToString(s2[:])
	}
	return out
}

func (l *Legacy) answerNexus(w http.ResponseWriter, req *http.Request, p string) {
	rest, isREST := strings.CutPrefix(p, "service/rest/v1/")
	switch {
	case rest == "status" && isREST:
		w.Header().Set("Server", "Nexus/3.70.1-02 (OSS)")
		w.WriteHeader(http.StatusOK)
	case rest == "repositorySettings" && isREST:
		if l.limited {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		out := []map[string]any{}
		for _, r := range l.repos {
			m := map[string]any{"name": r.name, "format": r.format, "type": r.kind, "url": l.URL + "/repository/" + r.name, "online": true}
			maps.Copy(m, r.settings)
			out = append(out, m)
		}
		legacyJSON(w, out)
	case rest == "repositories" && isREST:
		out := []map[string]any{}
		for _, r := range l.repos {
			attrs := map[string]any{}
			if px, ok := r.settings["proxy"].(map[string]any); ok {
				attrs["proxy"] = map[string]any{"remoteUrl": px["remoteUrl"]}
			}
			out = append(out, map[string]any{"name": r.name, "format": r.format, "type": r.kind, "url": l.URL + "/repository/" + r.name, "attributes": attrs})
		}
		legacyJSON(w, out)
	case rest == "components" && isREST:
		l.components(w, req.URL.Query())
	default:
		rest, ok := strings.CutPrefix(p, "repository/")
		name, path, _ := strings.Cut(rest, "/")
		if r := l.repo(name); ok && r != nil {
			r.content(w, req, path, path, "/"+strings.TrimPrefix(path, "/"))
			return
		}
		http.NotFound(w, req)
	}
}

// components answers a page of components, consecutive files of one name
// and version being one.
func (l *Legacy) components(w http.ResponseWriter, q url.Values) {
	r := l.repo(q.Get("repository"))
	if r == nil {
		http.Error(w, "no such repository", http.StatusNotFound)
		return
	}
	var items []map[string]any
	last := ""
	for i, f := range r.files {
		sum := map[string]string{}
		maps.Copy(sum, f.sums())
		if !f.OnlyMD5 {
			s := sha512.Sum512(f.Body)
			sum["sha512"] = hex.EncodeToString(s[:])
		}
		asset := map[string]any{"path": f.Path, "id": strconv.Itoa(i), "repository": r.name, "format": r.format, "checksum": sum,
			"downloadUrl": l.URL + "/repository/" + r.name + "/" + f.Path, "contentType": f.ContentType, "uploader": f.By, "fileSize": len(f.Body)}
		if !f.Modified.IsZero() {
			// Nexus writes an offset without a colon in some versions.
			asset["lastModified"] = f.Modified.UTC().Format("2006-01-02T15:04:05.000-0700")
		}
		key := f.Group + "\x00" + f.Name + "\x00" + f.Version
		if f.Name == "" {
			key += f.Path
		}
		if key == last {
			c := items[len(items)-1]
			c["assets"] = append(c["assets"].([]map[string]any), asset)
			continue
		}
		last = key
		items = append(items, map[string]any{"id": strconv.Itoa(i), "repository": r.name, "format": r.format, "group": f.Group, "name": f.Name,
			"version": f.Version, "assets": []map[string]any{asset}})
	}
	start := 0
	if tok := q.Get("continuationToken"); tok != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(tok, "page-"))
		if err != nil || n > len(items) {
			http.Error(w, "bad token", http.StatusNotAcceptable)
			return
		}
		start = n
	}
	end := min(start+l.pageSize, len(items))
	page := map[string]any{"items": append([]map[string]any{}, items[start:end]...), "continuationToken": nil}
	if end < len(items) {
		page["continuationToken"] = "page-" + strconv.Itoa(end)
	}
	legacyJSON(w, page)
}

// content serves a file of the repository, a generated document or, below
// v2/, its registry.
func (r *legacyRepo) content(w http.ResponseWriter, req *http.Request, path, doc, registry string) {
	if r.registry != nil && strings.HasPrefix(registry, "/v2/") {
		r.registry.serveLegacy(w, req, strings.TrimPrefix(registry, "/v2/"))
		return
	}
	for _, f := range r.files {
		if f.Path == path {
			writeBody(w, cmp.Or(f.ContentType, "application/octet-stream"), f.Body)
			return
		}
	}
	if b, ok := r.docs[doc]; ok {
		writeBody(w, "application/json", b)
		return
	}
	http.NotFound(w, req)
}

// serveLegacy answers a manifest or blob of the registry API without the
// token realm or the redirects of the registry itself.
func (o *OCI) serveLegacy(w http.ResponseWriter, req *http.Request, p string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if i := strings.LastIndex(p, "/blobs/"); i >= 0 {
		d := p[i+len("/blobs/"):]
		b, ok := o.blobs[d]
		if t := o.tampered[d]; t != nil {
			b = t
		}
		if !ok {
			http.NotFound(w, req)
			return
		}
		writeBody(w, "application/octet-stream", b)
		return
	}
	i := strings.LastIndex(p, "/manifests/")
	if i < 0 {
		http.NotFound(w, req)
		return
	}
	m, ok := o.manifests[p[:i]+"@"+p[i+len("/manifests/"):]]
	if !ok || !strings.Contains(req.Header.Get("Accept"), m.mediaType) {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Docker-Content-Digest", ociDigest(m.body))
	writeBody(w, m.mediaType, m.body)
}

func (l *Legacy) answerArtifactory(w http.ResponseWriter, req *http.Request, p string) {
	rest, isAPI := strings.CutPrefix(p, "api/")
	if !isAPI {
		name, path, _ := strings.Cut(p, "/")
		if r := l.repo(name); r != nil {
			r.content(w, req, path, "", "")
			return
		}
		http.NotFound(w, req)
		return
	}
	switch {
	case rest == "system/version":
		legacyJSON(w, map[string]any{"version": "7.90.8", "revision": "79008900", "license": "x"})
	case rest == "repositories":
		out := []map[string]any{}
		for _, r := range l.repos {
			m := map[string]any{"key": r.name, "type": strings.ToUpper(r.kind), "packageType": strings.ToUpper(r.format[:1]) + r.format[1:], "url": l.URL + "/" + r.name}
			if r.kind == "remote" {
				m["url"] = r.settings["url"]
			}
			out = append(out, m)
		}
		legacyJSON(w, out)
	case strings.HasPrefix(rest, "repositories/"):
		r := l.repo(strings.TrimPrefix(rest, "repositories/"))
		if r == nil || l.limited {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		m := map[string]any{"key": r.name, "rclass": r.kind, "packageType": r.format, "includesPattern": "**/*", "excludesPattern": ""}
		maps.Copy(m, r.settings)
		legacyJSON(w, m)
	case rest == "search/aql" && req.Method == http.MethodPost:
		l.aql(w, req)
	case strings.HasPrefix(rest, "storage/"):
		l.storage(w, req, strings.TrimPrefix(rest, "storage/"))
	default:
		kind, rest, _ := strings.Cut(rest, "/")
		name, path, _ := strings.Cut(rest, "/")
		r := l.repo(name)
		if r == nil {
			http.NotFound(w, req)
			return
		}
		switch kind {
		case "npm":
			r.content(w, req, "", path, "")
		case "cargo":
			r.content(w, req, "", strings.TrimPrefix(path, "index/"), "")
		case "docker":
			r.content(w, req, "", "", "/"+path)
		default:
			http.NotFound(w, req)
		}
	}
}

func legacyDir(p string) (dir, name string) {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return ".", p
	}
	return p[:i], p[i+1:]
}

// aql answers the one query a migration sends: the files of a repository
// after a path and name, in their order.
func (l *Legacy) aql(w http.ResponseWriter, req *http.Request) {
	if l.noAQL {
		http.Error(w, "not available", http.StatusForbidden)
		return
	}
	body, _ := io.ReadAll(req.Body)
	q, ok := strings.CutPrefix(string(body), "items.find(")
	var find struct {
		Repo string           `json:"repo"`
		Or   []map[string]any `json:"$or"`
	}
	dec := json.NewDecoder(strings.NewReader(q))
	if err := dec.Decode(&find); !ok || err != nil {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	tail := q[dec.InputOffset():]
	_, lim, ok := strings.Cut(tail, ".limit(")
	limit, err := strconv.Atoi(strings.TrimSuffix(lim, ")"))
	if !ok || err != nil || !strings.Contains(tail, `.sort({"$asc":["path","name"]})`) || l.repo(find.Repo) == nil {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	var afterDir, afterName string
	if len(find.Or) == 2 {
		and := find.Or[1]["$and"].([]any)
		afterDir = and[0].(map[string]any)["path"].(string)
		afterName = and[1].(map[string]any)["name"].(map[string]any)["$gt"].(string)
	}
	files := slices.Clone(l.repo(find.Repo).files)
	slices.SortFunc(files, func(a, b LegacyFile) int {
		ad, an := legacyDir(a.Path)
		bd, bn := legacyDir(b.Path)
		return slices.Compare([]string{ad, an}, []string{bd, bn})
	})
	results := []map[string]any{}
	for _, f := range files {
		d, n := legacyDir(f.Path)
		if find.Or != nil && (d < afterDir || d == afterDir && n <= afterName) {
			continue
		}
		if len(results) == limit {
			break
		}
		s := f.sums()
		m := map[string]any{"repo": find.Repo, "path": d, "name": n, "size": len(f.Body), "created": f.Modified.Format(time.RFC3339Nano),
			"modified": f.Modified.Format("2006-01-02T15:04:05.000Z07:00"), "modified_by": f.By, "created_by": f.By, "actual_md5": s["md5"]}
		if !f.OnlyMD5 {
			m["actual_sha1"], m["sha256"] = s["sha1"], s["sha256"]
		}
		results = append(results, m)
	}
	legacyJSON(w, map[string]any{"results": results, "range": map[string]any{"start_pos": 0, "end_pos": len(results), "total": len(results), "limit": limit}})
}

func (l *Legacy) storage(w http.ResponseWriter, req *http.Request, p string) {
	name, path, _ := strings.Cut(p, "/")
	r := l.repo(name)
	if r == nil {
		http.NotFound(w, req)
		return
	}
	children := map[string]bool{}
	for _, f := range r.files {
		if f.Path == path {
			s := f.sums()
			if f.OnlyMD5 {
				s = map[string]string{"md5": s["md5"]}
			}
			legacyJSON(w, map[string]any{"repo": name, "path": "/" + path, "created": f.Modified, "createdBy": f.By, "lastModified": f.Modified,
				"modifiedBy": f.By, "mimeType": f.ContentType, "size": fmt.Sprint(len(f.Body)), "checksums": s})
			return
		}
		rest := f.Path
		if path != "" {
			var ok bool
			if rest, ok = strings.CutPrefix(f.Path, path+"/"); !ok {
				continue
			}
		}
		child, _, folder := strings.Cut(rest, "/")
		children[child] = folder
	}
	if len(children) == 0 && path != "" {
		http.NotFound(w, req)
		return
	}
	out := []map[string]any{}
	for _, c := range slices.Sorted(maps.Keys(children)) {
		out = append(out, map[string]any{"uri": "/" + c, "folder": children[c]})
	}
	legacyJSON(w, map[string]any{"repo": name, "path": "/" + path, "children": out})
}

package fakeupstream

import (
	"crypto/sha1" //nolint:gosec // git object ids are SHA-1
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// HuggingFace is a fake Hugging Face Hub: the parts of its API that the
// huggingface proxy reads (a repository's description at a revision, its
// commit list, and its files below resolve/).
type HuggingFace struct {
	requestLog
	// URL is the Hub's base URL, without a trailing slash.
	URL string
	// CDN, when set, is the base URL a file in LFS is redirected to, as the
	// Hub redirects to its CDN; the fake serves that too, at /lfs/<sha256>.
	CDN string
	// Token, when set, is the bearer token a private repository needs.
	Token string

	mu    sync.Mutex
	repos map[string]*hfRepo // by "<kind>/<repo>"
}

type hfRepo struct {
	private, gated bool
	branches       map[string]string // branch to commit
	commits        map[string]*hfCommit
	order          []string // commits, oldest first
}

type hfCommit struct {
	date    time.Time
	licence string
	files   map[string]HFFile
}

// HFFile is a file of a commit.
type HFFile struct {
	Data []byte
	// LFS says the Hub keeps the file in LFS: its description then states
	// the SHA-256, and resolve redirects to the CDN.
	LFS bool
	// Serve, when set, is sent instead of Data, which the description is
	// still of: a Hub or CDN that sends other bytes than it lists.
	Serve []byte
}

// NewHuggingFace starts a fake Hub.
func NewHuggingFace(t testing.TB) *HuggingFace {
	t.Helper()
	h := &HuggingFace{repos: map[string]*hfRepo{}}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	h.URL = srv.URL
	return h
}

// NewHuggingFaceHandler returns a fake Hub that is not listening: a test
// serves it through a transport of its own, at base.
func NewHuggingFaceHandler(base string) *HuggingFace {
	return &HuggingFace{URL: base, repos: map[string]*hfRepo{}}
}

// GitBlobID is the id git gives a blob of data.
func GitBlobID(data []byte) string {
	h := sha1.New() //nolint:gosec // git object ids are SHA-1
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(data))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// Commit adds a commit of files to branch of the repository repo ("name"
// or "org/name") of kind ("models" or "datasets"), made at date under
// licence ("" for a card that states none), and returns its id.
func (h *HuggingFace) Commit(kind, repo, branch string, date time.Time, licence string, files map[string]HFFile) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.repos[kind+"/"+repo]
	if r == nil {
		r = &hfRepo{branches: map[string]string{}, commits: map[string]*hfCommit{}}
		h.repos[kind+"/"+repo] = r
	}
	sum := sha1.New() //nolint:gosec // a commit id
	_, _ = fmt.Fprintf(sum, "%s/%s %s %d %s", kind, repo, date.UTC().Format(time.RFC3339), len(r.order), licence)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		_, _ = fmt.Fprintf(sum, "\n%s %x", name, sha256.Sum256(files[name].Data))
	}
	id := hex.EncodeToString(sum.Sum(nil))
	r.commits[id] = &hfCommit{date: date, licence: licence, files: files}
	r.order = append(r.order, id)
	r.branches[branch] = id
	return id
}

// Restrict makes a repository private (readable with Token only) or gated
// (403 without Token).
func (h *HuggingFace) Restrict(kind, repo string, private, gated bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r := h.repos[kind+"/"+repo]; r != nil {
		r.private, r.gated = private, gated
	}
}

func hfError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("X-Error-Code", code)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, code)
}

// ServeHTTP implements http.Handler.
func (h *HuggingFace) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.add(r.Method + " " + r.URL.RequestURI())
	h.mu.Lock()
	defer h.mu.Unlock()
	raw := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	segs := make([]string, len(raw))
	for i, s := range raw {
		segs[i], _ = url.PathUnescape(s)
	}
	if segs[0] == "lfs" && len(segs) == 2 {
		h.serveLFS(w, r, segs[1])
		return
	}
	kind := "models"
	api := segs[0] == "api"
	switch {
	case api && len(segs) > 2:
		kind, segs = segs[1], segs[2:]
	case segs[0] == "datasets":
		kind, segs = "datasets", segs[1:]
	}
	// The repository id is the longest prefix of one or two segments that
	// names a repository.
	var repo *hfRepo
	var id string
	for n := min(2, len(segs)); n >= 1; n-- {
		if repo = h.repos[kind+"/"+strings.Join(segs[:n], "/")]; repo != nil {
			id, segs = strings.Join(segs[:n], "/"), segs[n:]
			break
		}
	}
	authorized := h.Token != "" && r.Header.Get("Authorization") == "Bearer "+h.Token
	switch {
	case repo == nil, repo.private && !authorized:
		hfError(w, http.StatusUnauthorized, "RepoNotFound")
		return
	case repo.gated && !authorized:
		hfError(w, http.StatusForbidden, "GatedRepo")
		return
	}
	rev := "main"
	if len(segs) >= 2 {
		rev = segs[1]
	}
	commit := rev
	if c, ok := repo.branches[rev]; ok {
		commit = c
	}
	c := repo.commits[commit]
	if c == nil {
		hfError(w, http.StatusNotFound, "RevisionNotFound")
		return
	}
	w.Header().Set("X-Repo-Commit", commit)
	switch {
	case api && (len(segs) == 0 || len(segs) == 2 && segs[0] == "revision"):
		h.serveInfo(w, r, kind, id, commit, c)
	case api && len(segs) == 2 && segs[0] == "commits":
		var out []map[string]any
		for i := len(repo.order) - 1; i >= 0; i-- {
			if len(out) > 0 || repo.order[i] == commit {
				out = append(out, map[string]any{"id": repo.order[i], "title": "commit", "message": "", "authors": []any{},
					"date": repo.commits[repo.order[i]].date.UTC().Format("2006-01-02T15:04:05.000Z")})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	case !api && len(segs) >= 3 && segs[0] == "resolve":
		h.serveFile(w, r, c, strings.Join(segs[2:], "/"))
	default:
		http.NotFound(w, r)
	}
}

func (h *HuggingFace) serveInfo(w http.ResponseWriter, r *http.Request, kind, id, commit string, c *hfCommit) {
	names := make([]string, 0, len(c.files))
	for name := range c.files {
		names = append(names, name)
	}
	sort.Strings(names)
	blobs := r.URL.Query().Get("blobs") == "true"
	siblings := []map[string]any{}
	for _, name := range names {
		f := c.files[name]
		s := map[string]any{"rfilename": name}
		if blobs {
			s["size"] = len(f.Data)
			s["blobId"] = GitBlobID(f.Data)
			if f.LFS {
				sum := sha256.Sum256(f.Data)
				// The blob is then the pointer file.
				s["blobId"] = GitBlobID([]byte("pointer " + hex.EncodeToString(sum[:])))
				s["lfs"] = map[string]any{"sha256": hex.EncodeToString(sum[:]), "size": len(f.Data), "pointerSize": 134}
			}
		}
		siblings = append(siblings, s)
	}
	out := map[string]any{"_id": "0123456789abcdef01234567", "id": id, "sha": commit, "private": false, "gated": false, "disabled": false,
		"lastModified": c.date.UTC().Format("2006-01-02T15:04:05.000Z"), "createdAt": "2022-03-02T23:29:04.000Z",
		"downloads": 7, "likes": 1, "tags": []string{}, "siblings": siblings}
	if kind == "models" {
		out["modelId"] = id
	}
	if c.licence != "" {
		out["cardData"] = map[string]any{"license": c.licence}
		out["tags"] = []string{"license:" + c.licence}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(out)
}

func (h *HuggingFace) serveFile(w http.ResponseWriter, r *http.Request, c *hfCommit, path string) {
	f, ok := c.files[path]
	if !ok {
		hfError(w, http.StatusNotFound, "EntryNotFound")
		return
	}
	body := f.Data
	if f.Serve != nil {
		body = f.Serve
	}
	if !f.LFS {
		w.Header().Set("ETag", `"`+GitBlobID(f.Data)+`"`)
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(string(body)))
		return
	}
	sum := sha256.Sum256(f.Data)
	hexSum := hex.EncodeToString(sum[:])
	if h.CDN == "" {
		w.Header().Set("ETag", `"`+hexSum+`"`)
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(string(body)))
		return
	}
	w.Header().Set("X-Linked-Etag", `"`+hexSum+`"`)
	w.Header().Set("X-Linked-Size", fmt.Sprint(len(f.Data)))
	w.Header().Set("Location", h.CDN+"/lfs/"+hexSum+"?X-Amz-Signature=secret")
	w.WriteHeader(http.StatusFound)
}

// serveLFS is the CDN: a file in LFS by the SHA-256 the Hub lists. A
// request that carries the Hub's credential is refused, as a signed URL
// refuses one.
func (h *HuggingFace) serveLFS(w http.ResponseWriter, r *http.Request, sum string) {
	if r.Header.Get("Authorization") != "" {
		http.Error(w, "a signed URL takes no Authorization", http.StatusBadRequest)
		return
	}
	for _, repo := range h.repos {
		for _, c := range repo.commits {
			for _, f := range c.files {
				if s := sha256.Sum256(f.Data); f.LFS && hex.EncodeToString(s[:]) == sum {
					body := f.Data
					if f.Serve != nil {
						body = f.Serve
					}
					http.ServeContent(w, r, "", time.Time{}, strings.NewReader(string(body)))
					return
				}
			}
		}
	}
	http.NotFound(w, r)
}

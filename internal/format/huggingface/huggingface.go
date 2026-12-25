// Package huggingface serves Hugging Face Hub repositories of models and
// datasets, as the huggingface_hub Python client and the hf command read
// them with HF_ENDPOINT=<base>/repository/<name> (ADR 0147).
//
// Under /repository/<name>/, where <repo> is "name" or "org/name" and a
// dataset's paths have "datasets/" where a model's have nothing:
//
//   - GET api/models/<repo>, api/models/<repo>/revision/<rev> and the same
//     below api/datasets/: the repository's description at a revision
//     (default "main"): its commit ("sha"), its files ("siblings") and its
//     card data.
//   - GET api/models/<repo>/tree/<rev>[/<dir>] (?recursive=1): the files
//     and directories of a directory.
//   - GET or HEAD <repo>/resolve/<rev>/<path> and
//     datasets/<repo>/resolve/<rev>/<path>: a file, with X-Repo-Commit (the
//     commit <rev> names now), an ETag the client names its cached blob by,
//     X-Linked-Etag and X-Linked-Size for a file the Hub keeps in LFS, and
//     one byte range. The file is answered here, never by a redirect.
//
// A version is a commit: the coordinates of a file are the format, the
// name ("org/name", or "datasets/org/name") and the 40 hex digits of the
// commit, so a branch name is resolved again after upstream.metadata_ttl
// while what a commit holds is cached for good.
//
// Errors are JSON {"error": "..."} with the X-Error-Code and
// X-Error-Message headers huggingface_hub turns into its exceptions
// (RepoNotFound, RevisionNotFound, EntryNotFound, GatedRepo).
package huggingface

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
)

// DefaultRevision is the branch a request without a revision reads.
const DefaultRevision = "main"

// Error codes of X-Error-Code, as the Hub sends them.
const (
	codeRepo     = "RepoNotFound"
	codeRevision = "RevisionNotFound"
	codeEntry    = "EntryNotFound"
	// codeGated is also the code of a refusal by this repository's policy,
	// upstream patterns or refuse_files: of the codes the client knows it
	// is the only one of a 403, and the only one with which the client
	// shows the server's reason instead of reporting a lost connection.
	codeGated = "GatedRepo"
)

// Limits of what a request may name.
const (
	maxRepoSegment = 96
	maxRevisionLen = 255
	// MaxPathLen bounds a file's path within a repository.
	MaxPathLen = 1024
)

// Format is the huggingface format. Its zero value is ready to use.
type Format struct{}

var (
	_ format.HostedFormat = Format{}
	_ format.GroupFormat  = Format{}
)

// Name implements format.Format.
func (Format) Name() string { return config.FormatHuggingFace }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewProxy(repo, deps)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

func formatError(repo config.Repository) error {
	return fmt.Errorf("huggingface: repository %s has format %s, not %s", repo.Name, repo.Format, config.FormatHuggingFace)
}

// Operations a request names.
const (
	opInfo    = "info"
	opTree    = "tree"
	opResolve = "resolve"
)

// ref is what a request path names.
type ref struct {
	// dataset is set for a dataset, unset for a model.
	dataset bool
	// repo is the repository id: "name" or "org/name".
	repo string
	op   string
	// rev is the revision, DefaultRevision when the path has none.
	rev string
	// path is the file of opResolve (never empty) or the directory of
	// opTree ("" for the root).
	path string
}

// api is the segment of the Hub's API paths for the repository's kind.
func (rf ref) api() string {
	if rf.dataset {
		return "datasets"
	}
	return "models"
}

// name is the repository's package name: its id, after "datasets/" for a
// dataset.
func (rf ref) name() string { return Name(rf.dataset, rf.repo) }

// Name returns the package name of the model or dataset repo.
func Name(dataset bool, repo string) string {
	if dataset {
		return "datasets/" + repo
	}
	return repo
}

// SplitName is the reverse of Name.
func SplitName(name string) (dataset bool, repo string) {
	if rest, ok := strings.CutPrefix(name, "datasets/"); ok {
		return true, rest
	}
	return false, name
}

// prefix is what precedes the repository id in a resolve path.
func (rf ref) prefix() string {
	if rf.dataset {
		return "datasets/"
	}
	return ""
}

func coords(name, commit string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatHuggingFace, Name: name, Version: commit}
}

var errPath = errors.New("not a path of the Hugging Face Hub that this repository serves")

// parseRef reads rest, the escaped request path below the mount.
func parseRef(rest string) (ref, error) {
	raw := strings.Split(rest, "/")
	segs := make([]string, len(raw))
	for i, s := range raw {
		u, err := url.PathUnescape(s)
		if err != nil || u == "" {
			return ref{}, errPath
		}
		segs[i] = u
	}
	var rf ref
	if segs[0] == "api" {
		if len(segs) < 3 || segs[1] != "models" && segs[1] != "datasets" {
			return ref{}, errPath
		}
		rf.dataset = segs[1] == "datasets"
		segs = segs[2:]
		n := repoLen(segs, "revision", "tree")
		rf.repo, rf.op, rf.rev = strings.Join(segs[:n], "/"), opInfo, DefaultRevision
		segs = segs[n:]
		switch {
		case len(segs) == 0:
		case segs[0] == "revision" && len(segs) == 2:
			rf.rev = segs[1]
		case segs[0] == "tree" && len(segs) >= 2:
			rf.op, rf.rev, rf.path = opTree, segs[1], strings.Join(segs[2:], "/")
		default:
			return ref{}, errPath
		}
	} else {
		if segs[0] == "datasets" {
			rf.dataset, segs = true, segs[1:]
		}
		if len(segs) == 0 || segs[0] == "spaces" {
			return ref{}, errPath
		}
		n := repoLen(segs, "resolve")
		if len(segs) < n+3 || segs[n] != "resolve" {
			return ref{}, errPath
		}
		rf.repo, rf.op, rf.rev, rf.path = strings.Join(segs[:n], "/"), opResolve, segs[n+1], strings.Join(segs[n+2:], "/")
	}
	if !validRepo(rf.repo) || !validRevision(rf.rev) || rf.path != "" && !ValidPath(rf.path) {
		return ref{}, errPath
	}
	return rf, nil
}

// repoLen is the number of segs, one or two, that are the repository id:
// one when the second is a keyword with something after it, or there is no
// second.
func repoLen(segs []string, keywords ...string) int {
	if len(segs) < 2 {
		return len(segs)
	}
	for _, k := range keywords {
		if segs[1] == k && len(segs) > 2 {
			return 1
		}
	}
	return 2
}

func validRepo(repo string) bool {
	if repo == "" || strings.Count(repo, "/") > 1 {
		return false
	}
	for seg := range strings.SplitSeq(repo, "/") {
		if seg == "" || len(seg) > maxRepoSegment || seg == "datasets" || seg == "spaces" || seg == "api" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
			case (c == '.' || c == '-') && i > 0:
			default:
				return false
			}
		}
	}
	return true
}

// ValidRepo reports whether repo is a repository id: "name" or "org/name".
func ValidRepo(repo string) bool { return validRepo(repo) }

func validRevision(rev string) bool {
	if rev == "" || len(rev) > maxRevisionLen || rev == "." || rev == ".." {
		return false
	}
	for _, c := range rev {
		if c <= ' ' || c == 0x7f || c == '\\' || c == '?' || c == '#' || c == '@' || c == '\uFFFD' {
			return false
		}
	}
	return true
}

// ValidPath reports whether p is the path of a file within a repository:
// '/'-separated segments, none empty, "." or "..", with no control
// characters or backslash.
func ValidPath(p string) bool {
	if p == "" || len(p) > MaxPathLen {
		return false
	}
	for _, c := range p {
		if c < ' ' || c == 0x7f || c == '\\' || c == '\uFFFD' {
			return false
		}
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// IsCommit reports whether rev is a commit id: 40 lowercase hex digits.
func IsCommit(rev string) bool {
	if len(rev) != 40 {
		return false
	}
	for i := 0; i < len(rev); i++ {
		if c := rev[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// escapePath escapes a file path for a URL, segment by segment.
func escapePath(name string) string {
	segs := strings.Split(name, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// headerText makes msg safe as a header value.
func headerText(msg string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, msg)
}

// writeError answers status with the JSON body and the headers the client
// reads an error from. code is the X-Error-Code, or "".
func writeError(w http.ResponseWriter, status int, code, msg string) {
	hdr := w.Header()
	if code != "" {
		hdr.Set("X-Error-Code", code)
	}
	hdr.Set("X-Error-Message", headerText(msg))
	format.WriteJSONError(w, status, msg)
}

// writeStatusError is writeError with the code the caller set already, or
// the one a status alone tells: a missing file for a 404.
func writeStatusError(w http.ResponseWriter, status int, msg string) {
	code := w.Header().Get("X-Error-Code")
	if code == "" && status == http.StatusNotFound {
		code = codeEntry
	}
	writeError(w, status, code, msg)
}

func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	b, _ := json.Marshal(v)
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// treeEntry is one entry of a tree listing, as the Hub writes it.
type treeEntry struct {
	Type string   `json:"type"`
	OID  string   `json:"oid"`
	Size int64    `json:"size"`
	Path string   `json:"path"`
	LFS  *treeLFS `json:"lfs,omitempty"`
}

type treeLFS struct {
	OID         string `json:"oid"`
	Size        int64  `json:"size"`
	PointerSize int64  `json:"pointerSize"`
}

// file is one file of a repository at a commit, as both handlers list it.
type file struct {
	path string
	size int64
	// sized is unset when the size is not known.
	sized bool
	// blobID is the file's git blob id (40 hex), or "".
	blobID string
	// sha256 is set for a file kept in LFS (64 hex).
	sha256      string
	pointerSize int64
}

// etag is what the client names its cached copy by: the SHA-256 of a file
// in LFS, the git blob id of another.
func (f file) etag() string {
	if f.sha256 != "" {
		return f.sha256
	}
	return f.blobID
}

func (f file) entry() treeEntry {
	e := treeEntry{Type: "file", OID: f.blobID, Size: f.size, Path: f.path}
	if f.sha256 != "" {
		e.LFS = &treeLFS{OID: f.sha256, Size: f.size, PointerSize: f.pointerSize}
	}
	return e
}

// sibling is a file as a repository's description lists it.
type sibling struct {
	RFilename string      `json:"rfilename"`
	Size      *int64      `json:"size,omitempty"`
	BlobID    string      `json:"blobId,omitempty"`
	LFS       *siblingLFS `json:"lfs,omitempty"`
}

type siblingLFS struct {
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	PointerSize int64  `json:"pointerSize"`
}

func (f file) sibling() sibling {
	s := sibling{RFilename: f.path, BlobID: f.blobID}
	if f.sized {
		size := f.size
		s.Size = &size
	}
	if f.sha256 != "" {
		s.LFS = &siblingLFS{SHA256: f.sha256, Size: f.size, PointerSize: f.pointerSize}
	}
	return s
}

// tree lists dir ("" for the root) of files, which are sorted by path:
// with recursive every file and directory below it, else what is directly
// in it. ok is false when there is no such directory.
func tree(files []file, dir string, recursive bool) (out []treeEntry, ok bool) {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	out = []treeEntry{}
	dirs := map[string]bool{}
	for _, f := range files {
		rel, in := strings.CutPrefix(f.path, prefix)
		if !in {
			continue
		}
		ok = true
		segs := strings.Split(rel, "/")
		for i := 1; i < len(segs); i++ {
			d := prefix + strings.Join(segs[:i], "/")
			if !dirs[d] {
				dirs[d] = true
				out = append(out, treeEntry{Type: "directory", Path: d})
			}
			if !recursive {
				break
			}
		}
		if recursive || len(segs) == 1 {
			out = append(out, f.entry())
		}
	}
	return out, ok || dir == ""
}

// recursiveQuery reports whether a tree request asks for every level.
func recursiveQuery(r *http.Request) bool {
	switch strings.ToLower(r.URL.Query().Get("recursive")) {
	case "1", "true":
		return true
	}
	return false
}

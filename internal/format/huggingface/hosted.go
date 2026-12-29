package huggingface

// A huggingface hosted repository (ADR 0147) stores models and datasets and
// serves them through the API the proxy serves, so huggingface_hub
// downloads from it with snapshot_download and hf_hub_download.
//
// Files are published by PUT, not by the Hub's commit API:
//
//   - PUT <repo>/resolve/<rev>/<path> (datasets/<repo>/... for a dataset)
//     stores the request body as the file at path of revision rev: 201,
//     or 200 when it replaced a file (hosted.deployment: allow_redeploy
//     only), 409 when the file exists otherwise. X-Checksum-Sha256
//     declares the digest the body must have.
//   - DELETE of the same path removes the file: 204.
//
// A revision is a name ("main", "v1.2") for a set of files: the stored
// version of the package "<repo>" (or "datasets/<repo>") is the revision.
// There is no history. The commit id the API reports for a revision (sha,
// X-Repo-Commit) is a digest of its files' paths and contents: it changes
// with every file added, replaced or removed, and names the same files on
// every replica. A request by commit id is served while a revision has
// exactly those files, which is what a client holds a snapshot by.
//
// Every file is reported as the Hub reports a file in LFS: its ETag is its
// SHA-256, which the client names its cached copy by. The "blobId" is the
// SHA-1 of the content, not a git blob id.
//
// Policy judges a revision (the coordinates' version is its name): the
// licence rule reads the license of the README.md front matter, min-age
// counts from the revision's first upload. An upload is judged too, so in
// a repository whose licence rule refuses an unknown licence the README.md
// is uploaded first.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // a commit id has the form of git's, and is no security boundary
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// maxHostedRevisionLen bounds a hosted revision's name.
	maxHostedRevisionLen = 100
	// maxCardBytes is how much of a README.md is read for its front matter.
	maxCardBytes = 64 << 10
	// filePage is how many files one store query lists.
	filePage = 1000
	// maxRevisionFiles is the most files of one revision that are listed.
	maxRevisionFiles = 200_000
	// cachedPackages bounds the revisions' listings a handler remembers.
	cachedPackages = 64
)

// HostedHandler serves one huggingface hosted repository. It is safe for
// concurrent use.
type HostedHandler struct {
	repo     string
	mount    string
	deps     format.Deps
	hosted   *hosted.Repo
	log      *slog.Logger
	settings *config.HuggingFaceSettings

	// mu guards cache: the revisions of the packages read last, each valid
	// while the repository's revision marker is the one it was read at.
	mu    sync.Mutex
	cache map[string]*packageRevisions
}

// packageRevisions are the revisions of one package as the store had them
// at marker.
type packageRevisions struct {
	marker    time.Time
	revisions []*revision
}

// revision is one stored revision of a model or dataset.
type revision struct {
	name      string
	commit    string
	createdAt time.Time
	modified  time.Time
	files     []file
	// stored are the files' records, in the order of files.
	stored []meta.HostedFile
}

// NewHosted returns the handler for repo, a huggingface hosted repository
// that passed config validation, to be mounted at
// format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatHuggingFace {
		return nil, formatError(repo)
	}
	hr, err := hosted.New(repo, deps, writeStatusError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger,
		settings: repo.HuggingFace, cache: map[string]*packageRevisions{}}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// StoredPath is the path a hosted repository stores the file at path of
// revision rev of the package name under: the path it is downloaded from.
func StoredPath(name, rev, path string) string {
	return name + "/resolve/" + rev + "/" + path
}

// SplitStoredPath is the reverse of StoredPath for a file of the package
// name at revision rev.
func SplitStoredPath(name, rev, stored string) (path string, ok bool) {
	return strings.CutPrefix(stored, name+"/resolve/"+rev+"/")
}

// HostedFilePath reports whether path is where a hosted repository keeps a
// file of revision version of the model or dataset name: what a bundle
// import checks, since the handler serves, authorizes and judges a file as
// its path says.
func HostedFilePath(name, version, path string) bool {
	_, repo := SplitName(name)
	file, ok := SplitStoredPath(name, version, path)
	return ok && validRepo(repo) && ValidHostedRevision(version) && ValidPath(file)
}

// ValidHostedRevision reports whether rev can name a hosted revision:
// letters, digits, '.', '_' and '-', starting with a letter or digit, and
// not the 40 hex digits of a commit id.
func ValidHostedRevision(rev string) bool {
	if rev == "" || len(rev) > maxHostedRevisionLen || IsCommit(rev) {
		return false
	}
	for i := 0; i < len(rev); i++ {
		c := rev[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return rev != "." && rev != ".."
}

// ServeHTTP implements http.Handler.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.mount)
	if !ok {
		writeError(w, http.StatusNotFound, "", "not found")
		return
	}
	rf, err := parseRef(rest)
	if err != nil {
		writeError(w, http.StatusNotFound, "", "not found: "+err.Error())
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.read(w, r, rf)
	case http.MethodPut, http.MethodDelete:
		if rf.op != opResolve {
			writeError(w, http.StatusMethodNotAllowed, "", "method not allowed: files are written to <repo>/resolve/<revision>/<path>")
			return
		}
		if r.Method == http.MethodPut {
			h.put(w, r, rf)
		} else {
			h.delete(w, r, rf)
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed: this repository takes files by PUT to <repo>/resolve/<revision>/<path>, not the Hub's commit API")
	}
}

// commitID is the commit id of a revision holding files, which are sorted
// by path: a digest of the package, the paths and the contents.
func commitID(name string, files []meta.HostedFile, path func(meta.HostedFile) string) string {
	sum := sha1.New() //nolint:gosec // see the import
	_, _ = fmt.Fprintf(sum, "stowhouse huggingface revision\x00%s\x00", name)
	for _, f := range files {
		_, _ = fmt.Fprintf(sum, "%s\x00%s\x00", path(f), f.Digest.Hex())
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// revisions returns the stored revisions of the package name, none when it
// has none.
func (h *HostedHandler) revisions(ctx context.Context, name string) ([]*revision, error) {
	marker, err := h.hosted.Revision(ctx)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	c := h.cache[name]
	h.mu.Unlock()
	if c != nil && c.marker.Equal(marker) {
		return c.revisions, nil
	}
	versions, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, name)
	if err != nil {
		return nil, fmt.Errorf("huggingface: listing the revisions of %s: %w", name, err)
	}
	var out []*revision
	for _, v := range versions {
		rev := &revision{name: v.Version, createdAt: v.CreatedAt, modified: v.CreatedAt}
		after := ""
		for {
			page, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Name: name, Version: v.Version, After: after, Limit: filePage})
			if err != nil {
				return nil, fmt.Errorf("huggingface: listing the files of %s at %s: %w", name, v.Version, err)
			}
			for _, f := range page {
				after = f.Path
				p, ok := SplitStoredPath(name, v.Version, f.Path)
				if !ok || !ValidPath(p) {
					continue
				}
				rev.files = append(rev.files, file{path: p, size: f.Size, sized: true, blobID: hex.EncodeToString(f.SHA1), sha256: f.Digest.Hex()})
				rev.stored = append(rev.stored, f)
				if f.CreatedAt.After(rev.modified) {
					rev.modified = f.CreatedAt
				}
			}
			if len(page) < filePage || len(rev.files) >= maxRevisionFiles {
				break
			}
		}
		if len(rev.files) == 0 {
			continue
		}
		i := 0
		rev.commit = commitID(name, rev.stored, func(meta.HostedFile) string { i++; return rev.files[i-1].path })
		out = append(out, rev)
	}
	h.mu.Lock()
	if len(h.cache) >= cachedPackages {
		clear(h.cache)
	}
	h.cache[name] = &packageRevisions{marker: marker, revisions: out}
	h.mu.Unlock()
	return out, nil
}

// find returns the revision that rev, a name or a commit id, names.
func find(revs []*revision, rev string) *revision {
	for _, r := range revs {
		if r.name == rev || r.commit == rev {
			return r
		}
	}
	return nil
}

func (h *HostedHandler) read(w http.ResponseWriter, r *http.Request, rf ref) {
	ctx := r.Context()
	name := rf.name()
	c := coord.Coordinates{Ecosystem: config.FormatHuggingFace, Name: name}
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	revs, err := h.revisions(ctx, name)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if len(revs) == 0 {
		// Tells a group whether the name was published here once.
		w.Header().Set("X-Error-Code", codeRepo)
		h.hosted.PackageNotFound(w, r, c, name)
		return
	}
	rev := find(revs, rf.rev)
	if rev == nil {
		// Tells a group that the name is internal, although the revision
		// is not here: its probe asks for main, which need not exist.
		if format.GroupRead(r, h.repo) {
			format.SetClaimed(w.Header())
		}
		writeError(w, http.StatusNotFound, codeRevision, "not found: "+name+" has no revision "+rf.rev)
		return
	}
	c.Version = rev.name
	// A refusal has the code of a gated repository: see codeGated.
	w.Header().Set("X-Error-Code", codeGated)
	res, ok := h.hosted.Judge(w, r, policy.VersionInfo{Coordinates: c, Published: rev.createdAt, Licences: h.licences(ctx, rev)}, func(res policy.Result) string {
		return fmt.Sprintf("%s at %s is refused by policy rule %s: %s", name, rev.name, res.Rule, res.Reason)
	})
	if !ok {
		return
	}
	hdr := w.Header()
	hdr.Del("X-Error-Code")
	hdr.Set("X-Repo-Commit", rev.commit)
	files := rev.files
	if h.settings != nil && len(h.settings.RefuseFiles) > 0 {
		files = slices.DeleteFunc(slices.Clone(files), func(f file) bool { _, refused := h.settings.RefusesFile(f.path); return refused })
	}
	switch rf.op {
	case opInfo:
		if h.deps.Policy.DryRun() {
			format.SetDryRunRules(hdr, res.DryRunFindings)
		}
		writeJSON(w, r, h.info(ctx, rf, rev, files))
	case opTree:
		entries, ok := tree(files, rf.path, recursiveQuery(r))
		if !ok {
			writeError(w, http.StatusNotFound, codeEntry, "not found: no directory "+rf.path+" in "+name+" at "+rev.name)
			return
		}
		writeJSON(w, r, entries)
	default:
		h.serveFile(w, r, rf, rev, c, res)
	}
}

// info is the description of rev, as the Hub writes one.
func (h *HostedHandler) info(ctx context.Context, rf ref, rev *revision, files []file) map[string]any {
	siblings := make([]sibling, len(files))
	for i, f := range files {
		siblings[i] = f.sibling()
	}
	const stamp = "2006-01-02T15:04:05.000Z"
	out := map[string]any{
		"id": rf.repo, "sha": rev.commit, "private": false, "gated": false, "disabled": false,
		"createdAt": rev.createdAt.UTC().Format(stamp), "lastModified": rev.modified.UTC().Format(stamp),
		"tags": []string{}, "siblings": siblings,
	}
	if !rf.dataset {
		out["modelId"] = rf.repo
	}
	if l := h.licences(ctx, rev); len(l) > 0 {
		tags := make([]string, len(l))
		for i, id := range l {
			tags[i] = "license:" + id
		}
		out["tags"] = tags
		if len(l) == 1 {
			out["cardData"] = map[string]any{"license": l[0]}
		} else {
			out["cardData"] = map[string]any{"license": l}
		}
	}
	return out
}

// licences reads the licences the README.md of rev states in its front
// matter; nil when there is no README.md or it states none.
func (h *HostedHandler) licences(ctx context.Context, rev *revision) []string {
	i, ok := slices.BinarySearchFunc(rev.files, "README.md", func(f file, p string) int { return strings.Compare(f.path, p) })
	if !ok {
		return nil
	}
	body, _, err := h.deps.Blobs.Get(ctx, rev.stored[i].Digest)
	if err != nil {
		h.log.WarnContext(ctx, "huggingface: reading a README.md for its licence", "repo", h.repo, "path", rev.stored[i].Path, "err", err)
		return nil
	}
	defer body.Close()
	b, _ := io.ReadAll(io.LimitReader(body, maxCardBytes))
	return FrontMatterLicences(b)
}

// FrontMatterLicences returns the licences that the YAML front matter of a
// model or dataset card states under "license": a scalar, a flow list
// ("[mit, apache-2.0]") or a block list. It reads no YAML beyond that key,
// so nothing in a card can make it work hard.
func FrontMatterLicences(card []byte) []string {
	sc := bufio.NewScanner(bytes.NewReader(card))
	sc.Buffer(make([]byte, 0, 4096), maxCardBytes)
	if !sc.Scan() || strings.TrimRight(sc.Text(), " \t\r") != "---" {
		return nil
	}
	clean := func(s string) string {
		if i := strings.Index(s, " #"); i >= 0 {
			s = s[:i]
		}
		return strings.Trim(strings.TrimSpace(s), `"'`)
	}
	var out []string
	add := func(s string) {
		if s = clean(s); s != "" && len(s) <= 255 && len(out) < 16 {
			out = append(out, s)
		}
	}
	inList := false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t\r")
		if line == "---" || line == "..." {
			break
		}
		if inList {
			if item, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), "- "); ok {
				add(item)
				continue
			}
			if strings.TrimSpace(line) == "" {
				continue
			}
			inList = false
		}
		v, ok := strings.CutPrefix(line, "license:")
		if !ok {
			continue
		}
		v = clean(v)
		switch {
		case v == "":
			inList = true
		case strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]"):
			for item := range strings.SplitSeq(v[1:len(v)-1], ",") {
				add(item)
			}
		default:
			add(v)
		}
	}
	return out
}

// CardDataLicences returns the licences of a description's cardData, the
// JSON object the Hub's API gives.
func CardDataLicences(cardData json.RawMessage) []string {
	var c struct {
		License json.RawMessage `json:"license"`
	}
	if json.Unmarshal(cardData, &c) != nil {
		return nil
	}
	return cardLicences(c.License, nil)
}

func (h *HostedHandler) serveFile(w http.ResponseWriter, r *http.Request, rf ref, rev *revision, c coord.Coordinates, res policy.Result) {
	ctx := r.Context()
	i, found := slices.BinarySearchFunc(rev.files, rf.path, func(f file, p string) int { return strings.Compare(f.path, p) })
	if !found {
		writeError(w, http.StatusNotFound, codeEntry, "not found: no file "+rf.path+" in "+c.Name+" at "+rev.name)
		return
	}
	f, stored := rev.files[i], rev.stored[i]
	if pat, refused := h.settings.RefusesFile(f.path); refused {
		deny := policy.Result{Coordinates: c, Verdict: policy.Deny, Rule: config.RuleHuggingFaceFile,
			Reason: fmt.Sprintf("the file %s matches %q of huggingface.refuse_files", f.path, pat)}
		if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), deny); err != nil {
			h.log.ErrorContext(ctx, "huggingface: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		writeError(w, http.StatusForbidden, codeGated, c.Name+": "+deny.Reason+", which this repository does not serve")
		return
	}
	hdr := w.Header()
	hdr.Set("X-Linked-Etag", `"`+f.sha256+`"`)
	hdr.Set("X-Linked-Size", strconv.FormatInt(f.size, 10))
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Cache-Control", "no-cache")
	format.Sandbox(hdr)
	stored.ContentType = "application/octet-stream"
	if br, ok := h.rangeOf(w, r, stored); ok {
		h.serveRange(w, r, stored, c, br)
		return
	} else if w.Header().Get("Content-Range") != "" {
		return
	}
	h.hosted.ServeJudged(w, r, stored, c, res)
}

// rangeOf reads the request's byte range of f. ok is false without one
// that is honoured; an unsatisfiable one is answered, which the
// Content-Range it sets tells.
func (h *HostedHandler) rangeOf(w http.ResponseWriter, r *http.Request, f meta.HostedFile) (br format.ByteRange, ok bool) {
	v := r.Header.Get("Range")
	etag := `"` + f.Digest.Hex() + `"`
	if v == "" || r.Method != http.MethodGet || !format.IfRange(r.Header.Get("If-Range"), etag, time.Time{}) {
		return br, false
	}
	br, ok, satisfiable := format.ParseByteRange(v, f.Size)
	if ok && !satisfiable {
		w.Header().Set("Content-Range", format.UnsatisfiedContentRange(f.Size))
		writeError(w, http.StatusRequestedRangeNotSatisfiable, "", "range "+strconv.Quote(v)+" is outside the file")
		return br, false
	}
	return br, ok
}

// serveRange answers br of f, for a download a client resumes.
func (h *HostedHandler) serveRange(w http.ResponseWriter, r *http.Request, f meta.HostedFile, c coord.Coordinates, br format.ByteRange) {
	ctx := r.Context()
	body, err := format.StoreRange(ctx, h.deps.Blobs, f.Digest, br)
	if err != nil {
		if body, err = format.WholeRange(ctx, h.deps.Blobs, f.Digest, br); err != nil {
			h.hosted.Fail(w, r, c, fmt.Errorf("huggingface: reading the content of %s: %w", f.Path, err))
			return
		}
	}
	defer body.Close()
	hdr := w.Header()
	hdr.Set("ETag", `"`+f.Digest.Hex()+`"`)
	hdr.Set("Content-Type", f.ContentType)
	hdr.Set("Content-Range", br.ContentRange())
	hdr.Set("Content-Length", strconv.FormatInt(br.Len(), 10))
	w.WriteHeader(http.StatusPartialContent)
	n, err := format.CopyHoldingLast(w, body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "huggingface: file stream failed", "repo", h.repo, "path", f.Path, "err", err)
		panic(http.ErrAbortHandler)
	}
	if br.Last() {
		h.deps.Downloaded(h.repo, c, f.Path)
	} else {
		h.deps.Touch(h.repo, c)
	}
}

// put stores the request body as the file rf names.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, rf ref) {
	ctx := r.Context()
	name := rf.name()
	c := coords(name, rf.rev)
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, name); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if !ValidHostedRevision(rf.rev) {
		fail(hosted.Invalid("%q cannot name a revision: letters, digits, '.', '_' and '-', at most %d, and not a commit id", rf.rev, maxHostedRevisionLen))
		return
	}
	if pat, refused := h.settings.RefusesFile(rf.path); refused {
		fail(&hosted.Error{Status: http.StatusForbidden, Result: hosted.ResultRefused,
			Msg: fmt.Sprintf("the file %s matches %q of huggingface.refuse_files, which this repository does not accept", rf.path, pat)})
		return
	}
	var want hosted.Expect
	if v := r.Header.Get("X-Checksum-Sha256"); v != "" {
		d, err := blob.ParseHex(strings.ToLower(v))
		if err != nil {
			fail(hosted.Invalid("X-Checksum-Sha256 is not 64 hex digits"))
			return
		}
		want.SHA256 = d
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	path := StoredPath(name, rf.rev, rf.path)
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuotaIn(ctx, meta.HostedNamespace(name), r.ContentLength); err != nil {
			fail(err)
			return
		}
		if err := h.hosted.CheckAbsent(ctx, path); err != nil {
			fail(err)
			return
		}
	}
	stored, err := h.hosted.Upload(ctx, r.Body, want)
	if err != nil {
		fail(err)
		return
	}
	f := stored.File(path, "application/octet-stream")
	// The revision is judged by the licence its README.md states: the one
	// being uploaded, or else the one it has.
	var licences []string
	if rf.path == "README.md" {
		licences = h.licences(ctx, &revision{files: []file{{path: rf.path}}, stored: []meta.HostedFile{f}})
	} else if revs, err := h.revisions(ctx, name); err != nil {
		fail(err)
		return
	} else if rev := find(revs, rf.rev); rev != nil {
		licences = h.licences(ctx, rev)
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: f.Digest.String(), ArtifactName: rf.path, Licences: licences})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:         name,
		Version:      &meta.HostedVersion{Version: rf.rev},
		AddToVersion: true,
		Files:        []meta.HostedFile{f},
		Claim:        true,
		// A README.md states the licence the revision is judged by.
		ForgetAdded: true,
	}, check)
	if err != nil {
		fail(err)
		return
	}
	h.hosted.Index(ctx, format.Description{Name: name})
	hdr := w.Header()
	hdr.Set("ETag", `"`+f.Digest.Hex()+`"`)
	hdr.Set("X-Checksum-Sha256", f.Digest.Hex())
	hdr.Set("Content-Type", "application/json")
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		hdr.Set("Location", h.mount+rf.prefix()+rf.repo+"/resolve/"+rf.rev+"/"+escapePath(rf.path))
	}
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]any{"path": rf.path, "revision": rf.rev, "size": f.Size, "sha256": f.Digest.Hex()})
	_, _ = w.Write(append(b, '\n'))
}

// delete removes the file rf names.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, rf ref) {
	ctx := r.Context()
	name := rf.name()
	c := coords(name, rf.rev)
	if err := h.hosted.Authorize(r, auth.ActionDelete, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !ValidHostedRevision(rf.rev) {
		writeError(w, http.StatusNotFound, codeRevision, "not found: a file is deleted from a revision by its name, not by a commit id")
		return
	}
	f, err := h.deps.Hosted.DeleteHostedFile(ctx, h.repo, StoredPath(name, rf.rev, rf.path))
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, codeEntry, "not found: "+rf.path)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, []meta.HostedFile{f})
	// A revision without files is no revision.
	left, err := h.deps.Hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: h.repo, Name: name, Version: rf.rev, Limit: 1})
	if err == nil && len(left) == 0 {
		_, err = h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, name, rf.rev)
	}
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		h.log.ErrorContext(ctx, "huggingface: removing an emptied revision", "repo", h.repo, "coords", c.String(), "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

package huggingface

// A huggingface proxy repository (ADR 0147) serves the models and datasets
// of a Hub (upstream.url, default https://huggingface.co).
//
// Everything is answered from one upstream document for each repository
// and revision: GET /api/<kind>/<repo>/revision/<rev>?blobs=true, which
// names the commit and lists every file with its size, its git blob id
// and, for a file in LFS, its SHA-256. It is cached as metadata
// (upstream.metadata_ttl, served stale while the Hub is down) under a
// branch or tag, and for good under a commit id. A file is then fetched
// once from /<repo>/resolve/<commit>/<path>, following the Hub's redirect
// to its CDN only to a host in upstream.artifact_hosts, checked against
// the SHA-256 (LFS) or the git blob id the document states, and cached
// under the commit.
//
// A HEAD of a file is answered from the document alone, without fetching
// the file: huggingface_hub asks for the metadata of every file of a
// snapshot before it downloads the ones it lacks.
//
// Policy judges the commit: min-age counts from the later of the commit's
// date (GET /api/<kind>/<repo>/commits/<commit>, read only when a rule
// asks) and the time this repository first saw the commit, the licence
// rule reads the model card's license, and a package-list rule matches
// the name. huggingface.refuse_files refuses single files by path, and
// leaves them out of the listings, so a snapshot download skips them.

import (
	"context"
	"crypto/sha1" //nolint:gosec // git blob ids are SHA-1; the digest is checked, not trusted for security beyond what the Hub states
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const (
	// maxInfoBytes bounds a repository's description, which lists every
	// file: about 200 bytes each.
	maxInfoBytes = 64 << 20
	// maxCommitsBytes bounds the first page of a commit list.
	maxCommitsBytes = 8 << 20
	// immutableCaching is the Cache-Control of a file read by its commit.
	// It is not "public": responses to authenticated requests stay out of
	// shared caches.
	immutableCaching = "max-age=31536000, immutable"
)

// errMalformed is wrapped by the errors of an upstream document that is
// not what the Hub's API documents.
var errMalformed = errors.New("huggingface: malformed upstream document")

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager: document keys are
// "info/<kind>/<repo>@<rev>", "info-link/<kind>/<repo>@<commit>" and
// "commits/<kind>/<repo>@<commit>".
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	_, rest, ok := strings.Cut(key, "/")
	if !ok {
		return nil, false
	}
	kind, rest, ok := strings.Cut(rest, "/")
	at := strings.LastIndexByte(rest, '@')
	if !ok || at < 0 {
		return nil, false
	}
	return []string{Name(kind == "datasets", rest[:at])}, IsCommit(rest[at+1:])
}

// Handler serves one huggingface proxy repository. It is safe for
// concurrent use.
type Handler struct {
	repo     string
	mount    string
	deps     format.Deps
	log      *slog.Logger
	patterns format.UpstreamFilter
	settings *config.HuggingFaceSettings
}

// NewProxy returns the handler for repo, a huggingface proxy repository
// that passed config validation, to be mounted at
// format.MountPath(repo.Name).
func NewProxy(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatHuggingFace {
		return nil, formatError(repo)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger,
		patterns: format.NewUpstreamFilter(repo), settings: repo.HuggingFace}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.mount)
	if !ok {
		writeError(w, http.StatusNotFound, "", "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "", "method not allowed: this is a read-only proxy repository")
		return
	}
	rf, err := parseRef(rest)
	if err != nil {
		writeError(w, http.StatusNotFound, "", "not found: "+err.Error())
		return
	}
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coord.Coordinates{Ecosystem: config.FormatHuggingFace, Name: rf.name()}); refused {
		writeError(w, http.StatusForbidden, codeGated, msg)
		return
	}
	info, err := h.info(r.Context(), rf, rf.rev)
	if errors.Is(err, upstream.ErrNotFound) && format.GroupProbe(r, h.repo) {
		// A repository without main is still here when it has the revision
		// the group's client asked for.
		if rev, _ := r.Context().Value(groupRevisionKey{}).(string); rev != "" && rev != rf.rev {
			info, err = h.info(r.Context(), rf, rev)
		}
	}
	if err != nil {
		h.infoFailed(w, r, rf, err)
		return
	}
	res, ok := h.judge(w, r, rf, info)
	if !ok {
		return
	}
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	hdr.Set("X-Repo-Commit", info.SHA)
	switch rf.op {
	case opInfo:
		h.serveInfo(w, r, info)
	case opTree:
		entries, ok := tree(h.served(info.files), rf.path, recursiveQuery(r))
		if !ok {
			writeError(w, http.StatusNotFound, codeEntry, "not found: no directory "+rf.path+" in "+rf.name()+" at "+info.SHA)
			return
		}
		writeJSON(w, r, entries)
	default:
		h.serveFile(w, r, rf, info, res)
	}
}

// repoInfo is a repository's description at a revision.
type repoInfo struct {
	// SHA is the commit the revision named when the Hub answered.
	SHA string
	// raw is the document's members, as the Hub sent them.
	raw   map[string]json.RawMessage
	files []file
	// licences are what the card data states, or the tags.
	licences []string
}

// served returns the files huggingface.refuse_files does not refuse.
func (h *Handler) served(files []file) []file {
	if h.settings == nil || len(h.settings.RefuseFiles) == 0 {
		return files
	}
	out := make([]file, 0, len(files))
	for _, f := range files {
		if _, refused := h.settings.RefusesFile(f.path); !refused {
			out = append(out, f)
		}
	}
	return out
}

// info reads the description of rf's repository at rev.
//
// A description read under a branch or a tag is also the description of
// the commit it names, and is linked to under that commit: the client asks
// for the commit next, and that is then answered without the Hub.
func (h *Handler) info(ctx context.Context, rf ref, rev string) (*repoInfo, error) {
	id := rf.api() + "/" + rf.repo + "@"
	if IsCommit(rev) {
		if info := h.linkedInfo(ctx, "info-link/"+id+rev, rev); info != nil {
			return info, nil
		}
	}
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:       "info/" + id + rev,
		URL:       "/api/" + rf.api() + "/" + rf.repo + "/revision/" + url.PathEscape(rev) + "?blobs=true",
		Header:    http.Header{"Accept": {"application/json"}},
		Immutable: IsCommit(rev),
		MaxBytes:  maxInfoBytes,
	})
	if err != nil {
		return nil, err
	}
	defer doc.Body.Close()
	if doc.Stale {
		h.log.InfoContext(ctx, "huggingface: answering from a stale description", "repo", h.repo, "name", rf.name(), "revision", rev, "err", doc.UpstreamErr)
	}
	info, err := readInfo(doc.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: the description of %s at %s: %w", errMalformed, rf.name(), rev, err)
	}
	if IsCommit(rev) && info.SHA != rev {
		return nil, fmt.Errorf("%w: the description of %s at %s is of commit %s", errMalformed, rf.name(), rev, info.SHA)
	}
	if !IsCommit(rev) {
		if err := h.deps.Upstream.Link(ctx, "info-link/"+id+info.SHA, doc.Digest); err != nil {
			h.log.WarnContext(ctx, "huggingface: linking a commit to its description", "repo", h.repo, "name", rf.name(), "commit", info.SHA, "err", err)
		}
	}
	return info, nil
}

// linkedInfo returns the description of commit that a read under a branch
// linked under key, or nil when there is none that can be used.
func (h *Handler) linkedInfo(ctx context.Context, key, commit string) *repoInfo {
	d, ok, err := h.deps.Upstream.Linked(ctx, key)
	if err != nil || !ok {
		return nil
	}
	body, _, err := h.deps.Blobs.Get(ctx, d)
	if err != nil {
		return nil
	}
	defer body.Close()
	info, err := readInfo(body)
	if err != nil || info.SHA != commit {
		return nil
	}
	return info
}

func readInfo(r io.Reader) (*repoInfo, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxInfoBytes+1))
	if err != nil {
		return nil, err
	}
	return parseInfo(b)
}

func parseInfo(b []byte) (*repoInfo, error) {
	info := &repoInfo{}
	if err := json.Unmarshal(b, &info.raw); err != nil {
		return nil, err
	}
	var doc struct {
		SHA      string `json:"sha"`
		Tags     []string
		CardData struct {
			License json.RawMessage `json:"license"`
		} `json:"cardData"`
		Siblings []sibling `json:"siblings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if !IsCommit(doc.SHA) {
		return nil, fmt.Errorf("its sha %.50q is not a commit id", doc.SHA)
	}
	info.SHA = doc.SHA
	info.licences = cardLicences(doc.CardData.License, doc.Tags)
	seen := map[string]bool{}
	for _, s := range doc.Siblings {
		if !ValidPath(s.RFilename) || seen[s.RFilename] {
			// A path a request cannot name; nothing is lost by its absence.
			continue
		}
		seen[s.RFilename] = true
		f := file{path: s.RFilename}
		if s.Size != nil && *s.Size >= 0 {
			f.size, f.sized = *s.Size, true
		}
		if IsCommit(s.BlobID) {
			f.blobID = s.BlobID
		}
		if s.LFS != nil {
			if _, err := blob.ParseHex(s.LFS.SHA256); err != nil || s.LFS.Size < 0 {
				return nil, fmt.Errorf("the LFS entry of %.100q is not a SHA-256 and a size", s.RFilename)
			}
			f.sha256, f.size, f.sized, f.pointerSize = s.LFS.SHA256, s.LFS.Size, true, s.LFS.PointerSize
		}
		info.files = append(info.files, f)
	}
	slices.SortFunc(info.files, func(a, b file) int { return strings.Compare(a.path, b.path) })
	return info, nil
}

// cardLicences reads the licence a card states: a string or a list of
// them, or else the "license:<id>" tags.
func cardLicences(raw json.RawMessage, tags []string) []string {
	var one string
	var many []string
	switch {
	case json.Unmarshal(raw, &one) == nil && one != "":
		many = []string{one}
	case json.Unmarshal(raw, &many) == nil:
	}
	if len(many) == 0 {
		for _, t := range tags {
			if id, ok := strings.CutPrefix(t, "license:"); ok && id != "" {
				many = append(many, id)
			}
		}
	}
	out := many[:0]
	for _, l := range many {
		if l = strings.TrimSpace(l); l != "" && len(l) <= 255 {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CardLicences returns the licences a model card's metadata states, given
// the JSON of its license member.
func CardLicences(license json.RawMessage) []string { return cardLicences(license, nil) }

// commitDate reads when commit was made, or zero when the Hub does not
// say: min-age then counts from the time the repository first saw it.
func (h *Handler) commitDate(ctx context.Context, rf ref, commit string) time.Time {
	doc, err := h.deps.Upstream.Document(ctx, upstream.DocumentRequest{
		Key:       "commits/" + rf.api() + "/" + rf.repo + "@" + commit,
		URL:       "/api/" + rf.api() + "/" + rf.repo + "/commits/" + commit,
		Header:    http.Header{"Accept": {"application/json"}},
		Immutable: true,
		MaxBytes:  maxCommitsBytes,
	})
	if err != nil {
		h.log.WarnContext(ctx, "huggingface: the commit's date could not be read; min-age counts from when it was first seen", "repo", h.repo, "name", rf.name(), "commit", commit, "err", err)
		return time.Time{}
	}
	defer doc.Body.Close()
	var commits []struct {
		ID   string    `json:"id"`
		Date time.Time `json:"date"`
	}
	if err := json.NewDecoder(io.LimitReader(doc.Body, maxCommitsBytes)).Decode(&commits); err != nil {
		h.log.WarnContext(ctx, "huggingface: the commit list does not decode; min-age counts from when the commit was first seen", "repo", h.repo, "name", rf.name(), "commit", commit, "err", err)
		return time.Time{}
	}
	for _, c := range commits {
		if c.ID == commit {
			return c.Date
		}
	}
	return time.Time{}
}

// judge evaluates the repository's rules on the commit info names. When it
// is refused the request is answered and ok is false.
func (h *Handler) judge(w http.ResponseWriter, r *http.Request, rf ref, info *repoInfo) (res policy.Result, ok bool) {
	ctx := r.Context()
	c := coords(rf.name(), info.SHA)
	res, err := h.deps.Policy.Evaluate(ctx, c, policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		// A commit's date is what its author says: count from the first
		// time it was seen here when that is later (ADR 0011 as amended).
		return policy.VersionInfo{Coordinates: c, Published: h.commitDate(ctx, rf, info.SHA), CountFromFirstSeen: true, Licences: info.licences}, nil
	}))
	if err != nil {
		h.failed(w, r, rf.name(), err)
		return res, false
	}
	if res.Refused() {
		h.auditDecision(r, res)
		writeError(w, http.StatusForbidden, codeGated, fmt.Sprintf("%s at %s is refused by policy rule %s: %s", rf.name(), info.SHA, res.Rule, res.Reason))
		return res, false
	}
	return res, true
}

func (h *Handler) auditDecision(r *http.Request, res policy.Result) {
	if format.GroupProbe(r, h.repo) {
		return
	}
	if err := h.deps.Audit.Decision(r.Context(), format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); err != nil {
		h.log.ErrorContext(r.Context(), "huggingface: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// serveInfo answers the description with the refused files left out.
func (h *Handler) serveInfo(w http.ResponseWriter, r *http.Request, info *repoInfo) {
	files := h.served(info.files)
	siblings := make([]sibling, len(files))
	for i, f := range files {
		siblings[i] = f.sibling()
	}
	out := make(map[string]json.RawMessage, len(info.raw))
	for k, v := range info.raw {
		out[k] = v
	}
	out["siblings"], _ = json.Marshal(siblings)
	writeJSON(w, r, out)
}

// gitBlobHash returns the hash a git blob of size bytes is named by.
func gitBlobHash(size int64) func() hash.Hash {
	return func() hash.Hash {
		h := sha1.New() //nolint:gosec // see the import
		_, _ = fmt.Fprintf(h, "blob %d\x00", size)
		return h
	}
}

// serveFile answers the file rf names at info's commit.
func (h *Handler) serveFile(w http.ResponseWriter, r *http.Request, rf ref, info *repoInfo, res policy.Result) {
	ctx := r.Context()
	name := rf.name()
	c := coords(name, info.SHA)
	i, found := slices.BinarySearchFunc(info.files, rf.path, func(f file, p string) int { return strings.Compare(f.path, p) })
	if !found {
		writeError(w, http.StatusNotFound, codeEntry, "not found: no file "+rf.path+" in "+name+" at "+info.SHA)
		return
	}
	f := info.files[i]
	if pat, refused := h.settings.RefusesFile(f.path); refused {
		res := policy.Result{Coordinates: c, Verdict: policy.Deny, Rule: config.RuleHuggingFaceFile,
			Reason: fmt.Sprintf("the file %s matches %q of huggingface.refuse_files", f.path, pat)}
		h.auditDecision(r, res)
		writeError(w, http.StatusForbidden, codeGated, name+": "+res.Reason+", which this repository does not serve")
		return
	}
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("Cache-Control", "no-cache")
	if IsCommit(rf.rev) {
		hdr.Set("Cache-Control", immutableCaching)
	}
	if r.Method == http.MethodHead && f.sized && f.etag() != "" {
		// Answered without the file: a client asks this of every file
		// before it downloads those it lacks.
		h.fileHeaders(hdr, f, f.etag())
		hdr.Set("Content-Length", strconv.FormatInt(f.size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}
	req := upstream.ArtifactRequest{
		Key:      meta.ArtifactKey{Coordinates: c, Filename: f.path},
		URL:      "/" + rf.prefix() + rf.repo + "/resolve/" + info.SHA + "/" + strings.ReplaceAll(escapePath(f.path), "+", "%2B"),
		Header:   http.Header{"Accept-Encoding": {"identity"}},
		Licences: upstream.Declares(info.licences),
	}
	switch {
	case f.sha256 != "":
		req.Expect, _ = blob.ParseHex(f.sha256)
	case f.blobID != "" && f.sized:
		sum, _ := hex.DecodeString(f.blobID)
		req.Integrity = &upstream.Integrity{Algorithm: "git blob sha1", New: gitBlobHash(f.size), Sum: sum}
	}
	art, err := h.deps.Upstream.Artifact(ctx, req)
	if err != nil {
		h.fileFailed(w, r, c, f.path, err)
		return
	}
	defer art.Body.Close()
	if f.sized && art.Size != f.size {
		h.fileFailed(w, r, c, f.path, fmt.Errorf("%w: %s has %d bytes, and its repository lists %d", upstream.ErrIntegrity, f.path, art.Size, f.size))
		return
	}
	etagValue := f.etag()
	if etagValue == "" {
		etagValue = art.Digest.Hex()
	}
	etag := `"` + etagValue + `"`
	h.fileHeaders(hdr, f, etagValue)
	if match := r.Header.Values("If-Match"); len(match) > 0 && !format.IfMatch(strings.Join(match, ","), etag) {
		writeError(w, http.StatusPreconditionFailed, "", "precondition failed: "+f.path+" is not the content If-Match names")
		return
	}
	var src io.Reader = art.Body
	status, length, last := http.StatusOK, art.Size, true
	if v := r.Header.Get("Range"); v != "" && r.Method == http.MethodGet && format.IfRange(r.Header.Get("If-Range"), etag, time.Time{}) {
		br, ok, satisfiable := format.ParseByteRange(v, art.Size)
		switch {
		case ok && !satisfiable:
			hdr.Set("Content-Range", format.UnsatisfiedContentRange(art.Size))
			writeError(w, http.StatusRequestedRangeNotSatisfiable, "", "range "+strconv.Quote(v)+" is outside "+f.path)
			return
		case ok:
			body, err := format.RangeOfOpen(ctx, h.deps.Blobs, art.Digest, br, art.Body, func(err error) {
				h.log.WarnContext(ctx, "huggingface: ranged read failed, reading the whole file", "repo", h.repo, "path", f.path, "err", err)
			})
			if err != nil {
				h.fileFailed(w, r, c, f.path, err)
				return
			}
			defer body.Close()
			hdr.Set("Content-Range", br.ContentRange())
			src, status, length, last = body, http.StatusPartialContent, br.Len(), br.Last()
		}
	}
	hdr.Set("Content-Length", strconv.FormatInt(length, 10))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, src)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "huggingface: file stream failed", "repo", h.repo, "coords", c.String(), "path", f.path, "err", err)
		panic(http.ErrAbortHandler)
	}
	if last {
		h.deps.Downloaded(h.repo, c, f.path)
	} else {
		h.deps.Touch(h.repo, c)
	}
	err = h.deps.Audit.Serve(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Serve{
		Coordinates: c, Policy: &res, Size: n, Digest: art.Digest.String(), Cache: string(art.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "huggingface: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// fileHeaders sets the headers a client names its cached copy by.
func (h *Handler) fileHeaders(hdr http.Header, f file, etag string) {
	hdr.Set("ETag", `"`+etag+`"`)
	if f.sha256 != "" {
		hdr.Set("X-Linked-Etag", `"`+f.sha256+`"`)
		hdr.Set("X-Linked-Size", strconv.FormatInt(f.size, 10))
	}
}

// infoFailed answers a description that could not be read.
func (h *Handler) infoFailed(w http.ResponseWriter, r *http.Request, rf ref, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	var se *upstream.StatusError
	switch {
	case errors.Is(err, upstream.ErrNotFound):
		// The Hub answers 404 for a repository and for a revision alike:
		// a repository whose default branch is there lacks the revision.
		if rf.rev != DefaultRevision {
			if _, mainErr := h.info(ctx, rf, DefaultRevision); mainErr == nil {
				writeError(w, http.StatusNotFound, codeRevision, "not found: "+rf.name()+" has no revision "+rf.rev)
				return
			}
		}
		writeError(w, http.StatusNotFound, codeRepo, "not found: "+rf.name())
	case errors.As(err, &se) && se.Code == http.StatusUnauthorized:
		// What the Hub answers for a repository that does not exist or
		// that the credential, if any, may not see.
		writeError(w, http.StatusNotFound, codeRepo, "not found: "+rf.name()+" does not exist upstream, or is private and this repository's upstream credential may not read it")
	case errors.As(err, &se) && se.Code == http.StatusForbidden:
		writeError(w, http.StatusForbidden, codeGated, rf.name()+" is gated upstream, and this repository's upstream credential has not been granted access to it")
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "huggingface: upstream document refused", "repo", h.repo, "name", rf.name(), "err", err)
		writeError(w, http.StatusBadGateway, "", "upstream's description of "+rf.name()+" cannot be used")
	default:
		h.failed(w, r, rf.name(), err)
	}
}

// failed answers a request that an upstream or store failure stopped.
func (h *Handler) failed(w http.ResponseWriter, r *http.Request, what string, err error) {
	ctx := r.Context()
	if ctx.Err() != nil {
		return
	}
	status, msg := format.UpstreamStatus(err)
	if status == http.StatusInternalServerError {
		h.log.ErrorContext(ctx, "huggingface: serving", "repo", h.repo, "what", what, "err", err)
	} else {
		h.log.WarnContext(ctx, "huggingface: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	writeStatusError(w, status, msg+": "+what)
}

// fileFailed answers a file that could not be fetched or read. Content
// that is not what the repository's description states is audited as a
// refusal and counted.
func (h *Handler) fileFailed(w http.ResponseWriter, r *http.Request, c coord.Coordinates, path string, err error) {
	if errors.Is(err, upstream.ErrIntegrity) && r.Context().Err() == nil {
		h.log.ErrorContext(r.Context(), "huggingface: file is not what its repository lists", "repo", h.repo, "coords", c.String(), "path", path, "err", err)
		if h.deps.Metrics != nil {
			h.deps.Metrics.IntegrityFailure(h.repo)
		}
		h.auditDecision(r, policy.Result{Coordinates: c, Verdict: policy.Deny, Rule: config.RuleHuggingFaceIntegrity,
			Reason: fmt.Sprintf("%s is not the content its repository lists: %v", path, err)})
		writeError(w, http.StatusBadGateway, "", "upstream's content of "+path+" does not match the digest its repository lists; refusing to serve it")
		return
	}
	h.failed(w, r, c.Name+"/"+path, err)
}

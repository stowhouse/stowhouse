// Package hosted holds what every hosted repository handler (generic files
// in internal/format/generic, and npm and PyPI hosted repositories) shares,
// so that the formats differ only in their wire protocol:
//
//   - the deployment policy (hosted.deployment): CheckWrite refuses every
//     write and delete of a read_only repository with 405, and Publish
//     maps a version or file that exists without allow_redeploy to 409;
//   - the upload size limit (hosted.max_upload_bytes), enforced while the
//     body streams (413), never by buffering it;
//   - the storage quota (quota.max_bytes and quota.namespaces, ADR 0044):
//     an early check before the body is read (CheckQuota, CheckQuotaIn)
//     and the binding one in the publish's
//     transaction, either answered 403 with a message naming the quota;
//   - one pass over the uploaded bytes that stores them with
//     blob.Store.Put and computes their SHA-256, SHA-1 and SHA-512, checking
//     any digest the client declared before anything is stored (400);
//   - authorization through auth.Authenticator.AuthorizeRequest, and the audit
//     events and metrics of every publish, overwrite, delete and refusal.
//
// A handler builds one Repo per repository with New and, for a publish:
// authorizes (Authorize with auth.ActionWrite and the package path), checks
// the deployment policy (CheckWrite) and size (CheckSize), stores the bytes
// (Upload), asks the policy rules (CheckPublish), then writes the metadata
// in one transaction (Publish). Any error
// on the way goes to FailUpload, which counts it, audits it and answers
// with its status; Fail is the same for requests that are not uploads.
//
// Blobs are stored before the metadata transaction, content-addressed: a
// publish that then fails (a conflict, a lost race) leaves an unreferenced
// blob, which blob garbage collection (M5) reclaims.
package hosted

import (
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // npm and checksum headers carry SHA-1; SHA-256 stays the content address.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Results are the outcomes of a publish request, the result label of
// stowhouse_hosted_uploads_total.
const (
	ResultCreated  = "created"
	ResultReplaced = "replaced"
	// ResultMounted is an oci blob linked from another image without
	// being uploaded: it stores no bytes.
	ResultMounted  = "mounted"
	ResultConflict = "conflict"
	ResultReadOnly = "read_only"
	ResultTooLarge = "too_large"
	// ResultOverQuota is a publish refused by the repository's storage
	// quota (quota.max_bytes, ADR 0044).
	ResultOverQuota = "over_quota"
	ResultInvalid   = "invalid"
	ResultDenied    = "denied"
	// ResultRefused is a publish a policy rule refused (CheckPublish).
	ResultRefused = "refused"
	ResultError   = "error"
)

// Error is a refusal a handler answers with Status and Msg (which is safe
// to show the client). Result is its outcome among the Result constants.
// Err, when set, is the underlying error (a *meta.ExistsError for a
// conflict), so a format can answer it in its own convention (npm refuses
// a republished version with 403).
type Error struct {
	Status int
	Result string
	Msg    string
	Err    error
}

func (e *Error) Error() string { return e.Msg }

// Unwrap returns Err.
func (e *Error) Unwrap() error { return e.Err }

// Invalid returns the 400 Error of a malformed request.
func Invalid(format string, args ...any) *Error {
	return &Error{Status: http.StatusBadRequest, Result: ResultInvalid, Msg: fmt.Sprintf(format, args...)}
}

// WriteErrorFunc writes an error response in a format's convention:
// format.WriteJSONError (npm) or format.WriteTextError (PyPI, generic).
type WriteErrorFunc func(w http.ResponseWriter, status int, msg string)

// Repo is what one hosted repository's handler shares with the others. It
// is safe for concurrent use.
type Repo struct {
	name       string
	format     string
	deployment string
	maxUpload  int64
	quota      int64
	quotaCap   func(repo string, own int64) int64
	nsQuota    map[string]int64
	usage      meta.Usage
	store      meta.Hosted
	search     meta.Search
	blobs      blob.Store
	policy     *policy.Engine
	audit      *audit.Recorder
	metrics    *metrics.Metrics
	auth       *auth.Authenticator
	trusted    []netip.Prefix
	log        *slog.Logger
	writeError WriteErrorFunc
	now        func() time.Time
	touch      func(repo string, c coord.Coordinates)
	downloaded func(repo string, c coord.Coordinates, file string)
}

// New returns the Repo of repo, a hosted repository that passed config
// validation, with deps (which must pass Deps.ValidateHosted). writeError
// writes the format's error responses.
func New(repo config.Repository, deps format.Deps, writeError WriteErrorFunc) (*Repo, error) {
	if err := deps.ValidateHosted(); err != nil {
		return nil, err
	}
	if repo.Type != config.TypeHosted || repo.Hosted == nil {
		return nil, fmt.Errorf("hosted: repository %s is not a hosted repository", repo.Name)
	}
	h := &Repo{
		name:       repo.Name,
		format:     repo.Format,
		deployment: repo.Hosted.Deployment,
		maxUpload:  repo.Hosted.MaxUploadBytes,
		quota:      repo.QuotaBytes(),
		quotaCap:   deps.QuotaCap,
		nsQuota:    maps.Clone(repo.NamespaceQuotas()),
		usage:      deps.Usage,
		store:      deps.Hosted,
		search:     deps.Search,
		blobs:      deps.Blobs,
		policy:     deps.Policy,
		audit:      deps.Audit,
		metrics:    deps.Metrics,
		auth:       deps.Auth,
		trusted:    deps.TrustedProxies,
		log:        deps.Logger,
		writeError: writeError,
		now:        time.Now,
		touch:      deps.Touch,
		downloaded: deps.Downloaded,
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	if h.maxUpload <= 0 {
		h.maxUpload = config.DefaultMaxUploadBytes
	}
	if h.writeError == nil {
		h.writeError = format.WriteTextError
	}
	return h, nil
}

// Name is the repository's name.
func (h *Repo) Name() string { return h.name }

// MaxUploadBytes is the largest file a publish may upload.
func (h *Repo) MaxUploadBytes() int64 { return h.maxUpload }

// Redeploy reports whether a publish may replace a version or file that
// exists (hosted.deployment: allow_redeploy).
func (h *Repo) Redeploy() bool { return h.deployment == config.DeployAllowRedeploy }

// Authorize decides whether the request's principal may do action to path
// (the package name with its scope, the normalized PyPI project name, the
// generic file path; "" for a request about the whole repository, which
// only ActionRead allows). It returns nil or a *auth.DeniedError for Fail.
func (h *Repo) Authorize(r *http.Request, action auth.Action, path string) error {
	return h.auth.AuthorizeRequest(r, h.name, action, path)
}

// CanRead reports whether the principal may read path: the filter a
// listing applies to each entry, so that a path-scoped token lists only
// what it may download.
func (h *Repo) CanRead(r *http.Request, path string) bool {
	return h.Authorize(r, auth.ActionRead, path) == nil
}

// CheckWrite returns the 405 Error of a read_only repository, which
// refuses every publish, deletion and metadata change (dist-tags,
// deprecation), and nil otherwise.
func (h *Repo) CheckWrite() error {
	if h.deployment == config.DeployReadOnly {
		return &Error{Status: http.StatusMethodNotAllowed, Result: ResultReadOnly,
			Msg: fmt.Sprintf("repository %s is read-only (hosted.deployment: %s)", h.name, config.DeployReadOnly)}
	}
	return nil
}

// CheckSize returns the 413 Error of a request whose declared
// Content-Length is over the upload limit, before any of it is read. A
// body without a length is checked as it streams (Upload).
func (h *Repo) CheckSize(r *http.Request) error {
	if r.ContentLength > h.maxUpload {
		return h.TooLarge()
	}
	return nil
}

// MaxBytes is the repository's storage quota (quota.max_bytes), lowered to
// what the quota of its project leaves it now (ADR 0156), or 0 for
// none: what a format that writes through its own store calls (oci) passes
// as its writes' MaxBytes.
func (h *Repo) MaxBytes() int64 {
	if h.quotaCap != nil {
		return h.quotaCap(h.name, h.quota)
	}
	return h.quota
}

// NamespaceMaxBytes is the repository's limits per namespace
// (quota.namespaces), or nil for none: what a format that writes through
// its own store calls (oci) passes as its writes' NamespaceMaxBytes. The
// map must not be changed.
func (h *Repo) NamespaceMaxBytes() map[string]int64 { return h.nsQuota }

// CheckQuota is the early quota check of a publish that will add n bytes
// (meta.UnknownSize when the handler cannot tell before reading the body,
// as for npm's base64 JSON or PyPI's multipart form): the 403 Error
// meta.CheckQuota answers, and nil otherwise or without a quota. It reads committed usage,
// so it only refuses early what the publish's transaction would refuse
// anyway (ADR 0044, section 3). A failure to read the usage is not a
// refusal: the transaction still decides.
func (h *Repo) CheckQuota(ctx context.Context, n int64) error {
	quota := h.MaxBytes()
	if quota <= 0 || h.usage == nil {
		return nil
	}
	err := meta.CheckQuota(ctx, h.usage, h.name, quota, n)
	var qe *meta.QuotaError
	switch {
	case errors.As(err, &qe):
		return OverQuota(qe)
	case err != nil:
		h.log.WarnContext(ctx, "hosted: reading usage for the quota check", "repo", h.name, "err", err)
	}
	return nil
}

// CheckQuotaIn is CheckQuota for a publish into namespace ns of the
// repository (meta.HostedNamespace of the package or file name, or
// meta.OCINamespace of the image name; "" for none): after the
// repository's limit it holds the publish to the namespace's
// (quota.namespaces), by the same rule, so that the body of a publish
// into a full namespace is not read. Like CheckQuota it is only an early
// answer from committed usage: the transaction decides, also whether
// blob links are still unmeasured.
func (h *Repo) CheckQuotaIn(ctx context.Context, ns string, n int64) error {
	if err := h.CheckQuota(ctx, n); err != nil {
		return err
	}
	limit := meta.NamespaceLimit(h.nsQuota, ns)
	if limit <= 0 || h.usage == nil {
		return nil
	}
	err := meta.CheckNamespaceQuota(ctx, h.usage, h.name, ns, limit, n)
	var qe *meta.QuotaError
	switch {
	case errors.As(err, &qe):
		return OverQuota(qe)
	case err != nil:
		h.log.WarnContext(ctx, "hosted: reading namespace usage for the quota check", "repo", h.name, "namespace", ns, "err", err)
	}
	return nil
}

// OverQuota is the 403 Error of a write the repository's storage quota
// refused. 403, not 413 (taken by the upload size limit) or 507 (which npm
// and others retry): a full repository refuses until an operator acts.
func OverQuota(qe *meta.QuotaError) *Error {
	return &Error{Status: http.StatusForbidden, Result: ResultOverQuota, Msg: qe.Error(), Err: qe}
}

// TooLarge is the 413 Error of an upload over the upload limit, for a
// handler that reads a body itself before Upload.
func (h *Repo) TooLarge() *Error {
	return &Error{Status: http.StatusRequestEntityTooLarge, Result: ResultTooLarge,
		Msg: fmt.Sprintf("upload is larger than this repository's limit of %d bytes (hosted.max_upload_bytes)", h.maxUpload)}
}

// BeginUpload is what an upload of one file checks before its body is
// read, in the order a handler otherwise does itself: that the principal
// may write name (Authorize), that the repository takes writes
// (CheckWrite), unless it redeploys that the declared length fits the
// quota (CheckQuota) and that no file is at path yet (CheckAbsent), and
// that the declared length is within the upload limit (CheckSize). The
// error is the first of theirs, for FailUpload.
func (h *Repo) BeginUpload(r *http.Request, name, path string) error {
	if err := h.Authorize(r, auth.ActionWrite, name); err != nil {
		return err
	}
	if err := h.CheckWrite(); err != nil {
		return err
	}
	if !h.Redeploy() {
		if err := h.CheckQuota(r.Context(), cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
			return err
		}
		if err := h.CheckAbsent(r.Context(), path); err != nil {
			return err
		}
	}
	return h.CheckSize(r)
}

// CheckAbsent returns the 409 Error of a publish to path, a file that
// exists, in a repository that does not redeploy, so a handler can refuse
// before reading the upload. Publish checks again in its transaction,
// which decides a race.
func (h *Repo) CheckAbsent(ctx context.Context, path string) error {
	if h.Redeploy() {
		return nil
	}
	_, err := h.store.GetHostedFile(ctx, h.name, path)
	switch {
	case err == nil:
		return h.conflict(&meta.ExistsError{Repo: h.name, Path: path})
	case errors.Is(err, meta.ErrNotFound):
		return nil
	}
	return fmt.Errorf("hosted: %s: %w", h.name, err)
}

func (h *Repo) conflict(e *meta.ExistsError) *Error {
	what := fmt.Sprintf("%s %s", e.Name, e.Version)
	if e.Path != "" {
		what = strconv.Quote(e.Path)
	}
	return &Error{Status: http.StatusConflict, Result: ResultConflict, Err: e,
		Msg: fmt.Sprintf("%s already exists and repository %s does not allow redeploying (hosted.deployment: %s)", what, h.name, h.deployment)}
}

// CheckPublish judges a publish with the repository's policy rules at the
// publish stage (policy.Engine.EvaluatePublish), before the metadata
// transaction, so a version a rule refuses is never stored in a repository
// that enforces the rule (ADR 0024). info describes what is being
// published: its coordinates (with or without a version), the stored
// artifact's digest and whatever metadata facts the format has. A refusal
// is a 403 Error naming the rule and its reason, which FailUpload counts
// (ResultRefused) and audits; a repository in policy dry-run never
// refuses. Any other error is the evaluation's (the request ended).
//
// An allowed publish returns a PublishCheck to pass to Publish: when a
// dry-run rule would have refused it, the check carries those findings,
// and Publish records them on the publish's audit events. The rules' own
// outcomes reach the metrics through the engine's Observer either way.
func (h *Repo) CheckPublish(ctx context.Context, info policy.VersionInfo) (PublishCheck, error) {
	res, err := h.policy.EvaluatePublish(ctx, info)
	if err != nil {
		return PublishCheck{}, fmt.Errorf("hosted: %s: publish policy: %w", h.name, err)
	}
	if res.Refused() {
		return PublishCheck{}, &Error{Status: http.StatusForbidden, Result: ResultRefused,
			Msg: fmt.Sprintf("refused by policy rule %s: %s", res.Rule, res.Reason)}
	}
	if res.WouldRefuse() {
		return PublishCheck{DryRunFindings: res.DryRunFindings, Reason: res.Reason}, nil
	}
	return PublishCheck{}, nil
}

// PublishCheck is what CheckPublish found about an allowed publish.
type PublishCheck struct {
	// DryRunFindings name the dry-run rules that would have refused it,
	// in evaluation order, or are nil.
	DryRunFindings []string
	// Reason is the policy's reason when there are findings.
	Reason string
}

// Attrs are the audit attributes of c: none without findings. Publish
// adds them itself; a format that writes its own publish event (oci) adds
// them to it.
func (c PublishCheck) Attrs() []slog.Attr {
	if len(c.DryRunFindings) == 0 {
		return nil
	}
	return []slog.Attr{
		slog.Any("dry_run_findings", c.DryRunFindings),
		slog.String("policy_reason", c.Reason),
	}
}

// Expect are digests the client declared for an upload; zero fields are
// not checked.
type Expect struct {
	SHA256 blob.Digest
	SHA1   []byte
	SHA512 []byte
}

// Stored is an uploaded file's content as Upload stored it.
type Stored struct {
	Digest blob.Digest
	Size   int64
	SHA1   []byte
	SHA512 []byte
	// Pin is the blob store's pin of the content (ADR 0038), which the
	// publish passes to the metadata store with the file.
	Pin blob.PinID
}

// Check returns the 400 Error of stored content that does not have a
// digest want declares, for a client whose declared digests are known
// only after the content streamed (npm's manifest may follow its
// attachment). The content stays in the blob store, unreferenced, until
// blob garbage collection (M5).
func (s Stored) Check(want Expect) error {
	differs := func(want, got []byte) bool {
		return want != nil && subtle.ConstantTimeCompare(want, got) != 1
	}
	switch {
	case !want.SHA256.IsZero() && want.SHA256 != s.Digest:
		return Invalid("upload does not match its declared SHA-256")
	case differs(want.SHA1, s.SHA1):
		return Invalid("upload does not match its declared SHA-1")
	case differs(want.SHA512, s.SHA512):
		return Invalid("upload does not match its declared SHA-512")
	}
	return nil
}

// File returns the HostedFile of the content stored at path, with
// contentType; Publish fills in the rest.
func (s Stored) File(path, contentType string) meta.HostedFile {
	return meta.HostedFile{Path: path, Digest: s.Digest, Size: s.Size, ContentType: contentType, SHA1: s.SHA1, SHA512: s.SHA512, Pin: s.Pin}
}

// Upload streams body into the blob store, computing its SHA-256, SHA-1 and
// SHA-512 on the way. A body over the upload limit is a 413 Error and one
// that does not match a digest in want a 400 Error; either way the blob
// store keeps nothing (the reader fails before Put commits). npm decodes
// its base64 attachment and passes a reader over it; PyPI passes the
// multipart part.
func (h *Repo) Upload(ctx context.Context, body io.Reader, want Expect) (Stored, error) {
	hr := &hashingReader{r: body, limit: h.maxUpload, want: want, sha256: sha256.New(), sha1: sha1.New(), sha512: sha512.New()} //nolint:gosec // See the import.
	info, err := h.blobs.Put(ctx, hr, want.SHA256)
	var he *Error
	switch {
	case errors.As(err, &he):
		if he.Result == ResultTooLarge {
			he = h.TooLarge()
		}
		return Stored{}, he
	case errors.Is(err, blob.ErrDigestMismatch):
		return Stored{}, Invalid("upload does not match its declared SHA-256")
	case err != nil:
		return Stored{}, fmt.Errorf("hosted: %s: storing upload: %w", h.name, err)
	case !hr.eof:
		// Every store reads to the end; a store that did not has not
		// stored what the digests describe.
		return Stored{}, fmt.Errorf("hosted: %s: storing upload: the blob store stopped before the end of the body", h.name)
	}
	return Stored{Digest: info.Digest, Size: info.Size, SHA1: hr.sha1.Sum(nil), SHA512: hr.sha512.Sum(nil), Pin: info.Pin}, nil
}

// hashingReader passes body through, hashing it, and fails (so that Put
// stores nothing) once more than limit bytes arrive or, at the end, when a
// digest does not match want.
type hashingReader struct {
	r                    io.Reader
	limit, n             int64
	want                 Expect
	sha256, sha1, sha512 hash.Hash
	eof                  bool
	err                  error
}

func (h *hashingReader) Read(p []byte) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	if room := h.limit - h.n + 1; int64(len(p)) > room {
		// Read at most one byte past the limit: enough to tell.
		p = p[:room]
	}
	n, err := h.r.Read(p)
	h.n += int64(n)
	if h.n > h.limit {
		h.err = &Error{Result: ResultTooLarge}
		return 0, h.err
	}
	for _, d := range []hash.Hash{h.sha256, h.sha1, h.sha512} {
		d.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		h.eof = true
		if bad := h.mismatch(); bad != "" {
			h.err = Invalid("upload does not match its declared %s", bad)
			return n, h.err
		}
	}
	return n, err
}

// mismatch names the first declared digest the content does not have, or
// returns "".
func (h *hashingReader) mismatch() string {
	differs := func(want []byte, d hash.Hash) bool {
		return want != nil && subtle.ConstantTimeCompare(want, d.Sum(nil)) != 1
	}
	switch {
	case !h.want.SHA256.IsZero() && differs(h.want.SHA256[:], h.sha256):
		return "SHA-256"
	case differs(h.want.SHA1, h.sha1):
		return "SHA-1"
	case differs(h.want.SHA512, h.sha512):
		return "SHA-512"
	}
	return ""
}

// Publish writes p in one transaction, as the request's principal, now,
// redeploying when the deployment policy allows it, and reports whether it
// replaced what existed. A read_only repository is a 405 Error and a
// version or file that exists without redeploy a 409 Error wrapping the
// *meta.ExistsError, and a publish over the repository's quota a 403 Error
// wrapping the *meta.QuotaError. On success it counts the upload and records one audit
// event per file (ActionHostedPublish, or ActionHostedOverwrite when it
// replaced), or one for a publish without files, and one ActionHostedDelete
// event per file the publish superseded (meta.HostedPublish.SameFile); c
// are the coordinates the events carry. checks are what CheckPublish
// returned for this publish: their dry-run findings go on the publish
// events, so a publish a rule would have refused leaves an audit trace.
// A versioned c has its cached policy decisions forgotten when the publish
// creates or replaces the version, unless the caller names p.Forget. A p.Redeploy the caller set is kept: a format whose protocol makes some
// content replaceable whatever the deployment policy (Maven SNAPSHOT
// builds) sets it for that content.
func (h *Repo) Publish(ctx context.Context, r *http.Request, c coord.Coordinates, p meta.HostedPublish, checks ...PublishCheck) (replaced bool, err error) {
	if err := h.CheckWrite(); err != nil {
		return false, err
	}
	p.Repo, p.Actor, p.Time, p.Redeploy, p.MaxBytes = h.name, auth.Principal(r.Context()), h.now(), p.Redeploy || h.Redeploy(), h.MaxBytes()
	p.NamespaceMaxBytes = h.nsQuota
	if len(p.Forget) == 0 && c.Version != "" {
		// A replaced version's cached verdicts were reached on the old
		// bytes, and a new one's on a copy since deleted; the store drops
		// them only when the publish creates or replaces the version.
		p.Forget = []coord.Coordinates{c}
	}
	res, err := h.store.PutHosted(ctx, p)
	var exists *meta.ExistsError
	var qe *meta.QuotaError
	switch {
	case errors.As(err, &exists):
		return false, h.conflict(exists)
	case errors.As(err, &qe):
		return false, OverQuota(qe)
	case errors.Is(err, meta.ErrInvalid):
		return false, Invalid("%s", err.Error())
	case err != nil:
		return false, fmt.Errorf("hosted: %s: publish: %w", h.name, err)
	}
	replaced = res.Replaced
	if len(res.Superseded) > 0 {
		h.record(ctx, r, meta.ActionHostedDelete, c, "superseded", res.Superseded, nil)
	}
	result, action, verb := ResultCreated, meta.ActionHostedPublish, "published"
	if replaced {
		result, action, verb = ResultReplaced, meta.ActionHostedOverwrite, "redeployed"
	}
	var n int64
	for _, f := range p.Files {
		n += f.Size
	}
	h.count(result, n)
	var extra []slog.Attr
	for _, ch := range checks {
		extra = append(extra, ch.Attrs()...)
	}
	h.record(ctx, r, action, c, verb, p.Files, extra)
	return replaced, nil
}

// Deleted records the audit events of a deletion that removed files (one
// event per file, or one when none were removed, as for a version without
// files); c are the coordinates the events carry. It then removes the
// package's search entry if nothing of it is left (meta.PruneSearchEntry).
func (h *Repo) Deleted(ctx context.Context, r *http.Request, c coord.Coordinates, files []meta.HostedFile) {
	h.record(ctx, r, meta.ActionHostedDelete, c, "deleted", files, nil)
	if h.search == nil {
		return
	}
	if err := meta.PruneSearchEntry(ctx, h.store, h.search, h.name, c.Name); err != nil {
		h.log.ErrorContext(ctx, "hosted: search index", "repo", h.name, "name", c.Name, "err", err)
	}
}

// Index records d, a package just published, in the package search index
// (ADR 0026). A failure is logged and never fails the publish, which has
// succeeded: the package is served, and found again at its next publish.
func (h *Repo) Index(ctx context.Context, d format.Description) {
	if h.search == nil {
		return
	}
	if err := h.search.PutSearchEntry(ctx, d.Entry(h.name, h.format, h.now())); err != nil {
		h.log.ErrorContext(ctx, "hosted: search index", "repo", h.name, "name", d.Name, "err", err)
	}
}

// record writes one audit event per file, or one if there are none, each
// with extra attributes appended.
func (h *Repo) record(ctx context.Context, r *http.Request, action string, c coord.Coordinates, verb string, files []meta.HostedFile, extra []slog.Attr) {
	req := format.AuditRequest(r, h.name, h.trusted)
	if len(files) == 0 {
		h.activity(ctx, req, audit.Activity{Action: action, Coordinates: c, Reason: verb + " " + c.String(), Attrs: extra})
		return
	}
	for _, f := range files {
		attrs := []slog.Attr{slog.String("path", f.Path), slog.String("digest", f.Digest.String()), slog.Int64("size", f.Size)}
		h.activity(ctx, req, audit.Activity{
			Action: action, Coordinates: c, Reason: verb + " " + f.Path,
			Attrs: append(attrs, extra...),
		})
	}
}

func (h *Repo) activity(ctx context.Context, req audit.Request, a audit.Activity) {
	if err := h.audit.Activity(ctx, req, a); err != nil {
		h.log.ErrorContext(ctx, "hosted: audit", "repo", h.name, "action", a.Action, "coords", a.Coordinates.String(), "err", err)
	}
}

// count observes one upload with its result and the bytes it stored.
func (h *Repo) count(result string, n int64) {
	if h.metrics != nil {
		h.metrics.HostedUpload(h.name, h.format, result, n)
	}
}

// WriteError writes a response with status and msg in the format's
// convention, for answers that are not refusals (404).
func (h *Repo) WriteError(w http.ResponseWriter, status int, msg string) {
	h.answer(w, status, msg)
}

// FailUpload is Fail for a publish request: it also counts the upload
// with the error's result.
func (h *Repo) FailUpload(w http.ResponseWriter, r *http.Request, c coord.Coordinates, err error) {
	h.fail(w, r, c, err, true)
}

// PackageNotFound answers a request for the metadata of package name,
// which has nothing published: 404. When the request is a group's read
// (format.GroupRead) and the name is claimed (meta.HostedClaim: it was
// published here once), the 404 carries format.HeaderHostedClaim, so the
// group treats the name as internal and never asks its proxies (ADR
// 0019). A failure to read the claim answers 500 rather than a 404 the
// group would take for "not internal".
func (h *Repo) PackageNotFound(w http.ResponseWriter, r *http.Request, c coord.Coordinates, name string) {
	if format.GroupRead(r, h.name) {
		_, err := h.store.GetHostedClaim(r.Context(), h.name, name)
		switch {
		case err == nil:
			format.SetClaimed(w.Header())
		case !errors.Is(err, meta.ErrNotFound):
			h.Fail(w, r, c, fmt.Errorf("hosted: claim of %q: %w", name, err))
			return
		}
	}
	h.answer(w, http.StatusNotFound, "not found: "+name)
}

// Fail answers a request that err stopped: a *auth.DeniedError as
// auth.Authenticator.Deny does (401 or 403), an *Error with its status and
// message, anything else 500 (logged, unless the client went away). A
// refusal (a denial or an *Error) is also audited as ActionHostedRefuse
// when c are valid coordinates (a request whose path did not parse has
// none).
func (h *Repo) Fail(w http.ResponseWriter, r *http.Request, c coord.Coordinates, err error) {
	h.fail(w, r, c, err, false)
}

func (h *Repo) fail(w http.ResponseWriter, r *http.Request, c coord.Coordinates, err error, upload bool) {
	ctx := r.Context()
	var de *auth.DeniedError
	var he *Error
	switch {
	case errors.As(err, &de):
		if upload {
			h.count(ResultDenied, 0)
		}
		h.refused(ctx, r, c, ResultDenied, de.Status(), de.Error())
		h.auth.Deny(w, r, h.name, err)
	case errors.As(err, &he):
		if upload {
			h.count(he.Result, 0)
		}
		h.refused(ctx, r, c, he.Result, he.Status, he.Msg)
		if he.Status == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", "GET, HEAD")
		}
		h.answer(w, he.Status, he.Msg)
	case errors.Is(err, meta.ErrBlobUnpinned):
		// Garbage collection is deleting a blob the write names (ADR
		// 0038): the client's retry stores and pins it anew.
		if upload {
			h.count(ResultError, 0)
		}
		w.Header().Set("Retry-After", format.RetryAfterUnpinned)
		h.answer(w, http.StatusServiceUnavailable, "content is being garbage collected; retry shortly")
	default:
		if upload {
			h.count(ResultError, 0)
		}
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "hosted: request failed", "repo", h.name, "method", r.Method, "coords", c.String(), "err", err)
		}
		h.answer(w, http.StatusInternalServerError, "internal error")
	}
}

// answer writes an error in the format's convention, with its code in
// format.HeaderErrorCode: a text body has no field for it.
func (h *Repo) answer(w http.ResponseWriter, status int, msg string) {
	w.Header().Set(format.HeaderErrorCode, format.ErrorCode(status))
	h.writeError(w, status, msg)
}

// refused audits a refusal with valid coordinates.
func (h *Repo) refused(ctx context.Context, r *http.Request, c coord.Coordinates, result string, status int, reason string) {
	if c.Validate() != nil {
		return
	}
	h.activity(ctx, format.AuditRequest(r, h.name, h.trusted), audit.Activity{
		Action: meta.ActionHostedRefuse, Coordinates: c, Reason: reason,
		Attrs: []slog.Attr{slog.String("method", r.Method), slog.String("result", result), slog.Int("status", status)},
	})
}

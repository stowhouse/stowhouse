// Package promote copies a package version from one hosted repository into
// another of the same format (ADR 0035): staging to prod, so that what
// reaches prod is exactly what was built, tested and judged in staging,
// byte for byte, and judged again by prod's rules on the way in.
//
// A promotion is a server-side copy of metadata. The bytes are blobs in the
// content-addressed store both repositories share, so nothing is uploaded,
// downloaded or stored twice. Facts stored about an artifact (attestations,
// ADR 0025) are keyed by coordinates and digest, not by repository, so the
// target sees them as soon as it holds the version.
//
// Promote decides, in this order, each step refusing with its own error:
//
//  1. The request names a source, a different target, a package and a
//     version (ErrInvalid).
//  2. The caller may read the package in the source, write it in the
//     target and, for a move, delete it from the source (a
//     *auth.DeniedError). This is decided before anything about either
//     repository is looked up, so a caller without those rights learns
//     nothing about what the repositories hold or whether they exist.
//  3. Both repositories exist (ErrNotFound), the target is hosted (no
//     promotion into a proxy, whose content is upstream's, or a group,
//     which holds nothing), the source is hosted, both have the same
//     format, the format is one promotion supports and the version is not
//     a Maven SNAPSHOT (ErrInvalid). A move needs a source that is not
//     read-only (ErrConflict).
//  4. The source holds the version (ErrNotFound).
//  5. The target's policy rules allow every file of it at the promote
//     stage and then at the publish stage, as a publish to the target
//     would be judged (hosted.Repo.CheckPublish), with the licences the
//     version declared when it was published (its stored metadata): a
//     *RefusedError names the rule and its reason. A repository in
//     policy dry-run refuses nothing; the would-be refusals are recorded
//     on the audit event.
//     A hosted rpm repository's uploaded updateinfo or comps document
//     (ADR 0050) is not a package and is not judged; it is held to what
//     its upload is instead, its size and its XML (ErrConflict), and
//     replaces the target's whatever the target's deployment.
//  6. The store copies the version and its files, removes them from the
//     source for a move and writes the promotions log row in one
//     transaction, after checking the source still holds exactly the
//     files judged (ErrConflict otherwise, as for a version the target
//     holds and whose deployment does not allow redeploying).
//
// An OCI image is promoted as its closure instead of a version and its
// files: steps 4 to 6 are promoteOCI's (oci.go). Generic files are promoted
// by path (files.go).
//
// A target whose deployment is read_only takes promotions: refusing every
// client write while promotion fills it is how a prod repository is kept to
// what was promoted. A promotion succeeds or writes nothing, and every
// outcome past step 1 is audited: ActionPromote in both repositories, or
// ActionPromoteRefuse in the target with the reason.
package promote

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/cargo"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	hexfmt "github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/searchindex"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Errors of Promote and List besides *auth.DeniedError and *RefusedError.
var (
	// ErrInvalid is wrapped by the error of a request that cannot be
	// carried out as made: a missing field, the same repository twice, a
	// repository of the wrong type or format.
	ErrInvalid = errors.New("promote: invalid request")
	// ErrNotFound is wrapped by the error for a repository or a source
	// version that does not exist.
	ErrNotFound = errors.New("promote: not found")
	// ErrConflict is wrapped by the error of a promotion the repositories'
	// state refuses: the target holds the version and does not redeploy,
	// the source changed while the promotion was judged, a move from a
	// read-only source, or a target whose storage quota the version would
	// exceed (ADR 0044).
	ErrConflict = errors.New("promote: conflict")
)

// Policy stages a RefusedError names.
const (
	StagePromote = string(policy.StagePromote)
	StagePublish = string(policy.StagePublish)
)

// RefusedError is a promotion the target's policy refused.
type RefusedError struct {
	// Repo is the repository whose rules refused: the target, or the
	// proxy a promotion copies out of the cache of (StageArtifact).
	Repo string
	// Coordinates are the version (for PyPI, of the file) judged.
	Coordinates coord.Coordinates
	// Stage is StagePromote or StagePublish for the target's rules, and
	// StageArtifact for a source proxy's.
	Stage string
	// Rule is the refusing rule and Reason its reason.
	Rule, Reason string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("promote: repository %s refuses %s at the %s stage: rule %s: %s", e.Repo, e.Coordinates, e.Stage, e.Rule, e.Reason)
}

// Request is one promotion.
type Request struct {
	// From and To name the source and target repositories.
	From string `json:"from"`
	To   string `json:"to"`
	// Package and Version name the version as its clients spell it: an
	// npm name with its scope, a PyPI project name in any spelling (it is
	// normalized) and a PEP 440 version in any spelling ("1.0.0" is the
	// release "1"), a Maven "<groupId>:<artifactId>" and its version, an
	// apt package and its version with the epoch, or an rpm name and its
	// [epoch:]version-release.arch.
	Package string `json:"package"`
	Version string `json:"version"`
	// Move removes the version from From once it is in To.
	Move bool `json:"move,omitempty"`
	// DistTags also points, in To, the npm dist-tags that name the
	// version in From at it. Only an npm promotion takes it.
	DistTags bool `json:"dist_tags,omitempty"`
}

// Caller is who asks for a promotion.
type Caller struct {
	// Principal is recorded as the promotion's actor and on its audit
	// events: a token name or a session subject.
	Principal string
	// OwnerUserID is the user who owns the token Principal names (ADR
	// 0062), recorded on the audit events; 0 without one.
	OwnerUserID int64
	// ClientIP is the client's address, for the audit events.
	ClientIP string
	// Authorize decides whether the caller may do action to path (the
	// package path, as repository handlers pass it) in repo: nil allows,
	// a *auth.DeniedError refuses. A nil Authorize allows everything (an
	// admin).
	Authorize func(repo string, action auth.Action, path string) error
	// Readable, unless nil, are the repositories the caller may read, for
	// a caller limited to some (ADR 0063): List selects by them in the
	// query, so its pages and cursor cover nothing else.
	Readable []string
	// Redact, unless nil, returns a policy reason as the caller may see
	// it. The audit log keeps the whole reason.
	Redact func(reason string) string
}

func (c Caller) authorize(repo string, action auth.Action, path string) error {
	if c.Authorize == nil {
		return nil
	}
	return c.Authorize(repo, action, path)
}

// Repository is a repository the server serves now: its effective
// configuration, its policy engine (nil for a group) and, for a proxy,
// its handler.
type Repository struct {
	Config config.Repository
	Policy *policy.Engine
	// Handler is a proxy repository's own handler, mounted where the
	// server mounts it but without the server's authentication: a
	// promotion out of the proxy's cache reads every file through it, so
	// the proxy's rules judge the read (cache.go). Promotion authorizes
	// the caller itself (step 2). Nil for any other repository.
	Handler http.Handler
}

// Repositories finds the repositories the server serves now, file and
// runtime ones alike.
type Repositories interface {
	Repository(name string) (Repository, bool)
}

// Store is what promotion reads and writes.
type Store interface {
	meta.Hosted
	meta.OCI
	meta.Promotions
	meta.Releases
	meta.Search
	// The artifact index and the document cache of a proxy, which a
	// promotion out of its cache reads.
	meta.Artifacts
	meta.Packages
	meta.Documents
}

// Options configure a Service.
type Options struct {
	Repositories Repositories
	Store        Store
	// Blobs holds the files' bytes, read only to compute a digest the
	// store lacks.
	Blobs blob.Store
	Audit *audit.Recorder
	// Logger receives audit write failures. Nil discards.
	Logger *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// QuotaCap returns the most bytes a target may hold, given its own
	// quota (0 for none): what the quota of its project leaves it (ADR
	// 0156). Nil: the target's own quota.
	QuotaCap func(repo string, own int64) int64
}

// Service promotes. It is safe for concurrent use.
type Service struct {
	repos Repositories
	store Store
	blobs blob.Store
	audit *audit.Recorder
	log   *slog.Logger
	now   func() time.Time
	// quotaCap is Options.QuotaCap.
	quotaCap func(repo string, own int64) int64
	// releasing holds a token for each PromoteRelease under way.
	releasing chan struct{}
}

// New returns a Service. Repositories, Store, Blobs and Audit are
// required: without one New panics, a wiring mistake no request could
// recover from.
func New(o Options) *Service {
	if o.Repositories == nil || o.Store == nil || o.Blobs == nil || o.Audit == nil {
		panic("promote: New needs repositories, a store, a blob store and an audit recorder")
	}
	s := &Service{repos: o.Repositories, store: o.Store, blobs: o.Blobs, audit: o.Audit, log: o.Logger, now: o.Now, quotaCap: o.QuotaCap, releasing: make(chan struct{}, 1)}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// Result is a promotion carried out.
type Result struct {
	// Promotion is the log row, with the stored package name and version.
	Promotion meta.Promotion
	// Coordinates are the version promoted.
	Coordinates coord.Coordinates
	// Superseded are the files of the target's previous copy of the
	// version it replaced (allow_redeploy); Removed the files a move
	// removed from the source.
	Superseded, Removed []meta.HostedFile
	// DistTags are the dist-tags the promotion pointed at the version in
	// the target (Request.DistTags), in byte order.
	DistTags []string
	// DryRunFindings name the dry-run rules that would have refused the
	// promotion, and PolicyReason says why; both empty without findings.
	DryRunFindings []string
	PolicyReason   string
	// source is the source file of a FilesRequest's promotion.
	source meta.HostedFile
	// prepared, of a check, is the promotion it found nothing against.
	prepared *prepared
	// release, when set, is the release the promotion was a part of.
	release string
}

// prepared is a judged promotion that the store has not carried out.
type prepared struct {
	unit meta.ReleaseUnit
	// dst is the target as it was judged by.
	dst Repository
	// failed is the error of a promotion the store refused with err.
	failed func(err error) error
}

// Promote carries out req for c; see the package documentation for what it
// checks and the errors it returns.
func (s *Service) Promote(ctx context.Context, c Caller, req Request) (Result, error) {
	return s.run(ctx, c, req, nil, false)
}

// run is Promote. With pin the source must hold what it names, and be a
// hosted repository. With check nothing is promoted: the error is the one a
// promotion made now would end with, as far as can be told without making
// it. A refusal is audited either way.
func (s *Service) run(ctx context.Context, c Caller, req Request, pin *Pin, check bool) (Result, error) {
	// Every event below carries the owner: the promotion's own and those a
	// proxy records for the reads made of it (cacheRead.pull).
	ctx = audit.WithOwner(ctx, c.Principal, c.OwnerUserID)
	if err := req.validate(); err != nil {
		return Result{}, err
	}
	src, srcOK := s.repos.Repository(req.From)
	dst, dstOK := s.repos.Repository(req.To)
	// The format comes from whichever repository exists, only to spell the
	// path the caller is authorized for; a missing one is reported after
	// authorization.
	f := formatOf(src, srcOK, dst, dstOK)
	name, ver := f.name(req.Package), f.version(req.Version)
	cs := coord.Coordinates{Ecosystem: cmpOr(dst.Config.Format, src.Config.Format, "unknown"), Name: name, Version: ver}
	res, err := s.promote(ctx, c, req, pin, check, src, srcOK, dst, dstOK, name, ver)
	return s.finish(ctx, c, req.To, cs, res, err)
}

// finish ends every promotion of cs into to: it audits a refusal and returns
// res and err as c may see them.
func (s *Service) finish(ctx context.Context, c Caller, to string, cs coord.Coordinates, res Result, err error) (Result, error) {
	if err != nil && !errors.Is(err, errUnchanged) {
		s.refused(ctx, c, to, cs, err)
		var re *RefusedError
		if c.Redact != nil && errors.As(err, &re) {
			shown := *re
			shown.Reason = c.Redact(re.Reason)
			err = &shown
		}
		return Result{}, err
	}
	if c.Redact != nil {
		res.PolicyReason = c.Redact(res.PolicyReason)
	}
	return res, err
}

func (s *Service) promote(ctx context.Context, c Caller, req Request, pin *Pin, check bool, src Repository, srcOK bool, dst Repository, dstOK bool, name, ver string) (Result, error) {
	if err := c.authorize(req.From, auth.ActionRead, name); err != nil {
		return Result{}, err
	}
	if err := c.authorize(req.To, auth.ActionWrite, name); err != nil {
		return Result{}, err
	}
	if req.Move {
		if err := c.authorize(req.From, auth.ActionDelete, name); err != nil {
			return Result{}, err
		}
	}
	if pin != nil && srcOK && src.Config.Type != config.TypeHosted {
		return Result{}, fmt.Errorf("%w: source %s is no longer a hosted repository", ErrConflict, req.From)
	}
	if err := checkRepositories(req, false, src, srcOK, dst, dstOK); err != nil {
		return Result{}, err
	}
	if dst.Config.Format == config.FormatOCI {
		return s.promoteOCI(ctx, c, req, pin, check, src, dst, name, ver)
	}
	f := formats[dst.Config.Format]
	if f.refuse != nil {
		if err := f.refuse(ver); err != nil {
			return Result{}, err
		}
	}
	if dst.Config.Format == config.FormatMaven && dst.Config.MavenVersionPolicy() == config.MavenSnapshot {
		return Result{}, fmt.Errorf("%w: repository %s takes SNAPSHOT versions only (maven.version_policy), and only a release is promoted", ErrInvalid, req.To)
	}
	if src.Config.Type == config.TypeProxy {
		return s.promoteCached(ctx, c, req, src, dst, f, name, ver)
	}
	v, err := s.store.GetHostedVersion(ctx, req.From, name, ver)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return Result{}, fmt.Errorf("%w: repository %s has no version %s of %s", ErrNotFound, req.From, ver, name)
	case err != nil:
		return Result{}, fmt.Errorf("promote: %s: %w", req.From, err)
	}
	files, err := s.versionFiles(ctx, req.From, name, ver)
	if err != nil {
		return Result{}, err
	}
	if pin != nil && !pin.holds(files) {
		return Result{}, fmt.Errorf("%w: %s %s in repository %s has other files than the %s recorded", ErrConflict, name, ver, req.From, pin.owner())
	}
	// A hosted rpm repository's uploaded updateinfo or comps (ADR 0050)
	// is not a package: the target's rules do not judge it and its
	// deployment policy does not keep it from replacing the target's, as
	// on upload and on import. Only the document's own file earns this,
	// as there (bundle import's planVersion): a version of that name
	// carrying anything else is promoted like any version.
	document := config.IsRPMMetadataVersion(dst.Config.Format, name, ver) && len(files) == 1 && files[0].Path == name
	var infos []policy.VersionInfo
	var findings []string
	var reason string
	if document {
		// What the upload is held to instead: the source may hold one
		// that never passed it (imported by an earlier release).
		err := rpm.CheckStoredDocument(ctx, s.blobs, files[0])
		switch {
		case errors.Is(err, rpm.ErrDocument):
			return Result{}, fmt.Errorf("%w: repository %s holds a %s no upload would be accepted as: %w", ErrConflict, req.From, name, err)
		case err != nil:
			return Result{}, fmt.Errorf("promote: %s: %w", req.From, err)
		}
	} else {
		if infos, err = s.infos().versionInfos(ctx, dst.Config, f, v, files); err != nil {
			return Result{}, err
		}
		if findings, reason, err = judge(ctx, dst, infos); err != nil {
			return Result{}, err
		}
	}
	p := meta.HostedPromotion{
		From: req.From, To: req.To, Name: name, Version: ver, Expect: files, ExpectVersion: v, Forget: forget(infos),
		Move: req.Move, Claim: !f.noClaim,
		Redeploy: document,
	}
	if check {
		p = s.complete(c, req, dst, p)
		return Result{Coordinates: hostedCoords(dst, name, ver), DryRunFindings: findings, PolicyReason: reason,
			prepared: &prepared{unit: meta.ReleaseUnit{Hosted: &p}, dst: dst, failed: func(err error) error { return hostedFailed(req, dst, name, ver, err) }},
		}, s.checkTarget(ctx, req, dst, name, ver, files, document)
	}
	return s.commit(ctx, c, req, dst, name, ver, findings, reason, p)
}

func hostedCoords(dst Repository, name, ver string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: dst.Config.Format, Name: name, Version: ver}
}

// complete returns p with what every promotion of req into dst sets.
func (s *Service) complete(c Caller, req Request, dst Repository, p meta.HostedPromotion) meta.HostedPromotion {
	p.CopyDistTags = req.DistTags
	// p.Redeploy is already set for a document, which replaces the
	// target's whatever its deployment.
	p.Redeploy = p.Redeploy || dst.Config.Hosted.Deployment == config.DeployAllowRedeploy
	p.Actor, p.Time = c.Principal, s.now()
	p.MaxBytes, p.NamespaceMaxBytes = s.maxBytes(dst), dst.Config.NamespaceQuotas()
	return p
}

// maxBytes is the quota a write into dst is checked against: its own,
// lowered to what the quota of its project leaves it.
func (s *Service) maxBytes(dst Repository) int64 {
	own := dst.Config.QuotaBytes()
	if s.quotaCap != nil {
		return s.quotaCap(dst.Config.Name, own)
	}
	return own
}

// hostedFailed is the error of req, which the store refused with err.
func hostedFailed(req Request, dst Repository, name, ver string, err error) error {
	var exists *meta.ExistsError
	var qe *meta.QuotaError
	switch {
	case errors.As(err, &qe):
		return fmt.Errorf("%w: %s", ErrConflict, qe.Error())
	case errors.As(err, &exists):
		return alreadyHeld(req.To, name, ver, dst)
	case errors.Is(err, meta.ErrSourceChanged):
		return fmt.Errorf("%w: version %s of %s in repository %s changed during the promotion; retry", ErrConflict, ver, name, req.From)
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("%w: repository %s has no version %s of %s", ErrNotFound, req.From, ver, name)
	}
	return fmt.Errorf("promote: %w", err)
}

// commit is step 6: the store carries p out, completed with what every
// promotion into dst sets, and the promotion is audited.
func (s *Service) commit(ctx context.Context, c Caller, req Request, dst Repository, name, ver string, findings []string, reason string, p meta.HostedPromotion) (Result, error) {
	if err := s.checkEqual(ctx, req, dst, name, ver); err != nil {
		return Result{}, err
	}
	p = s.complete(c, req, dst, p)
	out, err := s.store.PromoteHosted(ctx, p)
	if err != nil {
		return Result{}, hostedFailed(req, dst, name, ver, err)
	}
	res := Result{Promotion: out.Promotion, Coordinates: hostedCoords(dst, name, ver),
		Superseded: out.Superseded, Removed: out.Removed, DistTags: out.DistTags, DryRunFindings: findings, PolicyReason: reason}
	s.promoted(ctx, c, res)
	// The client going away does not leave it unindexed.
	ctx = context.WithoutCancel(ctx)
	s.index(ctx, dst.Config.Format, req.To, name)
	if req.Move {
		s.index(ctx, dst.Config.Format, req.From, name)
	}
	return res, nil
}

// index brings the package search index (ADR 0026) in step with what repo
// holds of package name after a promotion into or out of it. A failure is
// logged and never fails the promotion, which has succeeded.
func (s *Service) index(ctx context.Context, format, repo, name string) {
	if _, err := searchindex.Hosted(ctx, s.store, s.blobs, format, repo, name); err != nil {
		s.log.ErrorContext(ctx, "promote: search index", "repo", repo, "name", name, "err", err)
	}
}

// checkEqual refuses a version that clients take for another one the target
// holds, as the publish of either is refused.
func (s *Service) checkEqual(ctx context.Context, req Request, dst Repository, name, ver string) error {
	equal := formats[dst.Config.Format].equal
	if equal == nil {
		return nil
	}
	held, err := s.store.ListHostedVersionSummaries(ctx, req.To, name)
	if err != nil {
		return fmt.Errorf("promote: %s: %w", req.To, err)
	}
	for _, v := range held {
		if v.Version != ver && equal(v.Version, ver) {
			return fmt.Errorf("%w: repository %s holds %s %s, which clients take for the same version as %s", ErrConflict, req.To, name, v.Version, ver)
		}
	}
	return nil
}

func alreadyHeld(to, name, ver string, dst Repository) error {
	return fmt.Errorf("%w: repository %s already holds %s %s and does not allow redeploying (hosted.deployment: %s)",
		ErrConflict, to, name, ver, dst.Config.Hosted.Deployment)
}

// validate checks the request's fields (step 1).
func (r Request) validate() error {
	var missing []string
	for _, f := range []struct{ name, v string }{{"from", r.From}, {"to", r.To}, {"package", r.Package}, {"version", r.Version}} {
		if strings.TrimSpace(f.v) == "" {
			missing = append(missing, f.name)
		}
	}
	switch {
	case len(missing) > 0:
		return fmt.Errorf("%w: %s required", ErrInvalid, strings.Join(missing, ", "))
	case r.From == r.To:
		return fmt.Errorf("%w: from and to are the same repository", ErrInvalid)
	}
	return nil
}

// checkRepositories is step 3, of a version or, with files, of generic
// files.
func checkRepositories(req Request, files bool, src Repository, srcOK bool, dst Repository, dstOK bool) error {
	switch {
	case !srcOK:
		return fmt.Errorf("%w: no repository %s", ErrNotFound, req.From)
	case !dstOK:
		return fmt.Errorf("%w: no repository %s", ErrNotFound, req.To)
	case dst.Config.Type != config.TypeHosted:
		return fmt.Errorf("%w: target %s is a %s repository; only a hosted repository takes promotions", ErrInvalid, req.To, dst.Config.Type)
	case files && checkFileSource(req.From, src) != nil:
		return checkFileSource(req.From, src)
	case src.Config.Type != config.TypeHosted && src.Config.Type != config.TypeProxy:
		return fmt.Errorf("%w: source %s is a %s repository, which holds nothing of its own; promote from its hosted member", ErrInvalid, req.From, src.Config.Type)
	case src.Config.Format != dst.Config.Format:
		return fmt.Errorf("%w: source %s is %s and target %s is %s; promotion stays within one format", ErrInvalid, req.From, src.Config.Format, req.To, dst.Config.Format)
	case !files && dst.Config.Format == config.FormatGeneric:
		return fmt.Errorf("%w: promotion by version of generic repositories is not supported, as their files have none; promote them by path with POST %s", ErrInvalid, FilesPath)
	case !files && !Supported(dst.Config.Format):
		return fmt.Errorf("%w: promotion of %s repositories is not supported", ErrInvalid, dst.Config.Format)
	case req.DistTags && dst.Config.Format != config.FormatNPM:
		return fmt.Errorf("%w: dist_tags is for npm repositories; a %s repository has no dist-tags", ErrInvalid, dst.Config.Format)
	case dst.Policy == nil || dst.Config.Hosted == nil:
		return fmt.Errorf("promote: repository %s is served without its hosted settings or policy engine", req.To)
	case dst.Config.Replication != nil:
		return fmt.Errorf("%w: target %s is a replica (ADR 0045): it holds only what its source replicates", ErrConflict, req.To)
	case src.Config.Type == config.TypeProxy:
		return checkProxySource(req, src)
	case src.Config.Hosted == nil:
		return fmt.Errorf("promote: repository %s is served without its hosted settings", req.From)
	case req.Move && dst.Config.Format == config.FormatOCI:
		return fmt.Errorf("%w: move is not supported for OCI images; promote, then delete from %s", ErrInvalid, req.From)
	case req.Move && src.Config.Hosted.Deployment == config.DeployReadOnly:
		return fmt.Errorf("%w: source %s is read-only (hosted.deployment: %s), so a move cannot remove anything from it", ErrConflict, req.From, config.DeployReadOnly)
	}
	return nil
}

// checkProxySource is step 3 for a source that is a proxy repository.
func checkProxySource(req Request, src Repository) error {
	switch {
	case req.Move:
		return fmt.Errorf("%w: source %s is a proxy repository; a promotion copies out of its cache and removes nothing from it, so it cannot be a move",
			ErrInvalid, req.From)
	case !CacheSupported(src.Config.Format):
		return fmt.Errorf("%w: promotion from the cache of a %s proxy repository is not supported", ErrInvalid, src.Config.Format)
	case src.Handler == nil || src.Policy == nil:
		return fmt.Errorf("promote: proxy repository %s is served without its handler or policy engine", req.From)
	}
	return nil
}

// versionFiles returns the files of version ver of name in repo, by path.
func (s *Service) versionFiles(ctx context.Context, repo, name, ver string) ([]meta.HostedFile, error) {
	var out []meta.HostedFile
	after := ""
	for {
		page, err := s.store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo, Name: name, After: after, Limit: meta.DefaultArtifactLimit})
		if err != nil {
			return nil, fmt.Errorf("promote: files of %s in %s: %w", name, repo, err)
		}
		for _, f := range page {
			if f.Version == ver {
				out = append(out, f)
			}
		}
		if len(page) < meta.DefaultArtifactLimit {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// infoReader reads the facts versions are judged by.
type infoReader struct {
	blobs blob.Store
	// store holds the files of the repository a version goes to; nil when
	// no Maven version is read.
	store maven.HostedFiles
}

func (s *Service) infos() *infoReader { return &infoReader{blobs: s.blobs, store: s.store} }

// versionInfos are the version facts each file of v (v itself when it
// has none) is judged by: its coordinates in format f, v's publish time,
// the licences v's stored metadata declares, the file's digest in the
// algorithm its ecosystem signs and, for PyPI, Maven, apt, rpm, Helm,
// NuGet, conda, RubyGems, Terraform, Composer, Conan and apk, the file's name, as their publishes judge it. A
// digest the store does not hold (an npm file stored without its SHA-512) is computed from the blob, so a file
// is never judged without one. A Maven version's licence is read from its
// POM, among files or, for a parent, in to, the repository the version is
// to be stored in: that is where a build will look for it.
func (s *infoReader) versionInfos(ctx context.Context, to config.Repository, f format, v meta.HostedVersion, files []meta.HostedFile) ([]policy.VersionInfo, error) {
	format, licences := to.Format, f.licencesOf(v)
	if len(files) == 0 {
		return []policy.VersionInfo{{Coordinates: f.coords(v.Name, v.Version, meta.HostedFile{}), Published: v.CreatedAt, Licences: licences}}, nil
	}
	infos := make([]policy.VersionInfo, 0, len(files))
	for _, file := range files {
		if format == config.FormatConan && !conan.JudgedFile(file.Path) {
			continue // Its publish judges the recipe and the archives of binaries.
		}
		d := artifactDigest(format, file)
		if d == "" {
			sum, err := s.sha512(ctx, file)
			if err != nil {
				return nil, err
			}
			d = "sha512:" + hex.EncodeToString(sum)
		}
		info := policy.VersionInfo{Coordinates: f.coords(v.Name, v.Version, file), Published: v.CreatedAt, ArtifactDigest: d, SHA256: file.Digest.String(), Licences: licences}
		switch format {
		case config.FormatPyPI, config.FormatMaven, config.FormatApt, config.FormatRPM, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatAPK, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex:
			// Their publishes judge the file's name: a PyPI publish
			// attestation is bound to it as well as to its digest (ADR
			// 0034).
			info.ArtifactName = path.Base(file.Path)
		}
		if format == config.FormatMaven && s.store != nil {
			info = maven.HostedPOMs{Repo: to.Name, Files: s.store, Blobs: s.blobs, Extra: files}.Describe(info, file.Path)
		}
		infos = append(infos, info)
	}
	return infos, nil
}

// sha512 streams file's blob through SHA-512.
func (s *infoReader) sha512(ctx context.Context, file meta.HostedFile) ([]byte, error) {
	rc, _, err := s.blobs.Get(ctx, file.Digest)
	if err != nil {
		return nil, fmt.Errorf("promote: blob of %s: %w", file.Path, err)
	}
	defer rc.Close()
	h := sha512.New()
	if _, err := io.Copy(h, rc); err != nil {
		return nil, fmt.Errorf("promote: blob of %s: %w", file.Path, err)
	}
	return h.Sum(nil), nil
}

// forget are the distinct coordinates infos judge, whose cached decisions
// a promotion replacing the target's copy removes.
func forget(infos []policy.VersionInfo) []coord.Coordinates {
	var out []coord.Coordinates
	for _, i := range infos {
		if !slices.Contains(out, i.Coordinates) {
			out = append(out, i.Coordinates)
		}
	}
	return out
}

// judge is step 5: every file of v (v itself when it has none) at the
// promote stage, then at the publish stage, by dst's rules. It returns the
// dry-run findings of the allowed promotion with their reason.
func judge(ctx context.Context, dst Repository, infos []policy.VersionInfo) (findings []string, reason string, err error) {
	seen := map[string]bool{}
	note := func(r policy.Result) {
		for _, d := range r.DryRunFindings {
			if !seen[d] {
				seen[d] = true
				findings = append(findings, d)
				reason = r.Reason
			}
		}
	}
	signatureOf := mavenSignatures(dst, infos)
	for _, info := range infos {
		// The two stages of one file share what a verifying rule works
		// out (policy.WithMemo): a bundle is read and verified once.
		ctx := policy.WithMemo(signatureOf(ctx, info))
		res, err := dst.Policy.EvaluatePromote(ctx, info.Coordinates, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
			return info, nil
		}))
		if err != nil {
			return nil, "", fmt.Errorf("promote: %s: promote policy: %w", dst.Config.Name, err)
		}
		if res.Refused() {
			return nil, "", &RefusedError{Repo: dst.Config.Name, Coordinates: info.Coordinates, Stage: StagePromote, Rule: res.Rule, Reason: res.Reason}
		}
		note(res)
		// The publish stage, exactly as hosted.Repo.CheckPublish asks it
		// of a client's publish to the target.
		res, err = dst.Policy.EvaluatePublish(ctx, info)
		if err != nil {
			return nil, "", fmt.Errorf("promote: %s: publish policy: %w", dst.Config.Name, err)
		}
		if res.Refused() {
			return nil, "", &RefusedError{Repo: dst.Config.Name, Coordinates: info.Coordinates, Stage: StagePublish, Rule: res.Rule, Reason: res.Reason}
		}
		note(res)
	}
	return findings, reason, nil
}

// mavenSignatures returns what gives a context the OpenPGP signature
// promoted beside a file: the file named after it with ".asc" among infos,
// which are all the files of the version. The target holds neither yet. It
// changes no context when no rule of dst checks such signatures.
func mavenSignatures(dst Repository, infos []policy.VersionInfo) func(context.Context, policy.VersionInfo) context.Context {
	if dst.Config.Format != config.FormatMaven || !dst.Policy.NeedsContent(config.FormatMaven) {
		return func(ctx context.Context, _ policy.VersionInfo) context.Context { return ctx }
	}
	digests := make(map[string]string, len(infos))
	for _, i := range infos {
		digests[i.ArtifactName] = i.ArtifactDigest
	}
	return func(ctx context.Context, i policy.VersionInfo) context.Context {
		if provenance.IsSignatureFile(i.ArtifactName) {
			return ctx
		}
		sig := provenance.PGPSignature{Signature: digests[i.ArtifactName+provenance.PGPSuffix], Subject: i.ArtifactDigest}
		return provenance.WithPGPSignature(ctx, i.Coordinates, i.ArtifactDigest, func(context.Context) (provenance.PGPSignature, error) {
			return sig, nil
		})
	}
}

// promoted audits res in both repositories.
func (s *Service) promoted(ctx context.Context, c Caller, res Result) {
	p := res.Promotion
	verb := "promoted"
	if p.Move {
		verb = "moved"
	}
	attrs := []slog.Attr{slog.Int64("promotion_id", p.ID), slog.String("from", p.From), slog.String("to", p.To),
		slog.Bool("move", p.Move), slog.Bool("replaced", p.Replaced)}
	if res.release != "" {
		attrs = append(attrs, slog.String("release", res.release))
	}
	for _, f := range p.Files {
		group := []any{slog.String("path", f.Path), slog.String("digest", f.Digest.String()), slog.Int64("size", f.Size)}
		if f.SourcePath != "" {
			group = append(group, slog.String("source_path", f.SourcePath))
		}
		attrs = append(attrs, slog.Group("file", group...))
	}
	if len(res.DistTags) > 0 {
		attrs = append(attrs, slog.Any("dist_tags", res.DistTags))
	}
	if len(res.DryRunFindings) > 0 {
		attrs = append(attrs, slog.Any("dry_run_findings", res.DryRunFindings), slog.String("policy_reason", res.PolicyReason))
	}
	s.activity(ctx, c, p.To, audit.Activity{Action: meta.ActionPromote, Coordinates: res.Coordinates,
		Reason: fmt.Sprintf("%s %s from %s", verb, res.Coordinates, p.From), Attrs: attrs})
	from := res.Coordinates
	if p.SourceName() != p.Name {
		from.Name = p.SourceName()
	}
	s.activity(ctx, c, p.From, audit.Activity{Action: meta.ActionPromote, Coordinates: from,
		Reason: fmt.Sprintf("%s %s to %s", verb, from, p.To), Attrs: attrs})
}

// refused audits a refused promotion in the target repository, when the
// request named one and valid coordinates. A policy refusal names the
// refusing rule.
func (s *Service) refused(ctx context.Context, c Caller, to string, cs coord.Coordinates, err error) {
	if to == "" || cs.Validate() != nil {
		return
	}
	attrs := []slog.Attr{slog.String("result", outcome(err))}
	rule := ""
	if re, ok := errors.AsType[*RefusedError](err); ok {
		// The rule goes in the event itself, so the stored row names it
		// too: the findings summary counts the promotions a vulnerability
		// rule refused by it (ADR 0055).
		cs, rule = re.Coordinates, re.Rule
		attrs = append(attrs, slog.String("stage", re.Stage))
	}
	s.activity(ctx, c, to, audit.Activity{Action: meta.ActionPromoteRefuse, Coordinates: cs, Rule: rule, Reason: err.Error(), Attrs: attrs})
}

func (s *Service) activity(ctx context.Context, c Caller, repo string, a audit.Activity) {
	req := audit.Request{Repo: repo, ClientIP: c.ClientIP, Principal: c.Principal}
	if err := s.audit.Activity(ctx, req, a); err != nil {
		s.log.ErrorContext(ctx, "promote: audit", "repo", repo, "action", a.Action, "coords", a.Coordinates.String(), "err", err)
	}
}

// outcome names the outcome of a promotion that failed with err, for the
// audit event's result field: denied, invalid, not_found, conflict,
// refused or error.
func outcome(err error) string {
	var de *auth.DeniedError
	var re *RefusedError
	switch {
	case errors.As(err, &de):
		return "denied"
	case errors.As(err, &re):
		return "refused"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	}
	return "error"
}

// List returns the promotions log matching f, newest first, for a caller
// whose Authorize allows reading the package in the target and in the
// source, both of which a promotion names (ADR 0063); an admin sees all.
//
// The store pages before the caller's rights filter, so List reads pages
// of f.Limit rows until it has f.Limit allowed ones, the log ends, or it
// has scanned maxListPages pages. next is the cursor (a BeforeID) of the
// row after the last one scanned, or 0 when the log ended: a page may
// hold fewer than f.Limit rows and still have a next one, when the
// caller may read few of the rows scanned.
func (s *Service) List(ctx context.Context, c Caller, f meta.PromotionFilter) (out []meta.Promotion, next int64, err error) {
	if f.Limit <= 0 {
		f.Limit = meta.DefaultAuditLimit
	}
	f.Readable = c.Readable
	out = []meta.Promotion{}
	for range maxListPages {
		ps, err := s.store.ListPromotions(ctx, f)
		if err != nil {
			return nil, 0, fmt.Errorf("promote: list: %w", err)
		}
		for i, p := range ps {
			if c.authorize(p.To, auth.ActionRead, p.Name) != nil || c.authorize(p.From, auth.ActionRead, p.SourceName()) != nil {
				continue
			}
			out = append(out, p)
			if len(out) == f.Limit {
				if i == len(ps)-1 && len(ps) < f.Limit {
					return out, 0, nil
				}
				return out, p.ID, nil
			}
		}
		if len(ps) < f.Limit {
			return out, 0, nil
		}
		f.BeforeID = ps[len(ps)-1].ID
	}
	return out, f.BeforeID, nil
}

// maxListPages bounds the pages one List call scans for rows the caller
// may read.
const maxListPages = 20

// format is what promotion knows about one format's names and versions.
type format struct {
	// name and version spell a request's package and version as the
	// hosted store keys them.
	name, version func(string) string
	// coords are the coordinates policy judges file of version ver of
	// package name by, as the format's hosted handler judges a read of
	// it; nil for a format promotion does not support.
	coords func(name, ver string, file meta.HostedFile) coord.Coordinates
	// licences read the declared licences from a hosted version's stored
	// metadata, as the format's hosted handler judged its publish. Nil
	// for a format that stores none: its versions are judged with an
	// unknown licence (a licence rule's on_unknown), as at publish.
	licences func(metadata []byte) []string
	// refuse, when set, refuses a version the format never promotes
	// (ErrInvalid), before the source is read.
	refuse func(ver string) error
	// equal, when set, reports whether clients take two versions spelled
	// differently for one, of which a hosted repository keeps one.
	equal func(a, b string) bool
	// noClaim leaves the package name unclaimed in the target, for a
	// format whose publishes claim none (rpm, ADR 0050).
	noClaim bool
}

// licencesOf returns the licences v declared, nil (unknown) when f stores
// none.
func (f format) licencesOf(v meta.HostedVersion) []string {
	if f.licences == nil {
		return nil
	}
	return f.licences(v.Metadata)
}

func same(s string) string { return s }

// artifactDigest is file's digest in the algorithm its ecosystem signs,
// as "<algorithm>:<hex>", the form attestations are stored under (ADR
// 0025): sha512 for npm (its dist.integrity), sha256 for the others; ""
// for an npm file stored without a SHA-512. The provenance rules match
// an attestation's subject against it.
func artifactDigest(format string, file meta.HostedFile) string {
	if format == config.FormatNPM {
		if len(file.SHA512) == 0 {
			return ""
		}
		return "sha512:" + hex.EncodeToString(file.SHA512)
	}
	return file.Digest.String()
}

// Supported reports whether hosted repositories of format take
// promotions of versions. OCI images are promoted by their own path
// (promoteOCI), and generic files, which have none, by PromoteFiles.
func Supported(format string) bool {
	return format == config.FormatOCI || formats[format].coords != nil
}

var formats = map[string]format{
	config.FormatNPM: {name: same, version: same, coords: func(name, ver string, _ meta.HostedFile) coord.Coordinates {
		return coord.Coordinates{Ecosystem: config.FormatNPM, Name: name, Version: ver}
	}, licences: npm.StoredLicences},
	config.FormatPyPI: {name: pypiName, version: pypiRelease, coords: pypiCoords, licences: pypi.StoredLicences},
	// "<groupId>:<artifactId>" and the version as deployed; a Maven
	// publish stores no licence.
	config.FormatMaven: {name: same, version: same, coords: versionCoords(config.FormatMaven), refuse: refuseSnapshot},
	// The control file's package and version, epoch included; an apt
	// upload is judged without a licence.
	config.FormatApt: {name: same, version: same, coords: versionCoords(config.FormatApt)},
	// The module path and its canonical version; a hosted module stores
	// no licence (ADR 0053).
	config.FormatGo: {name: same, version: same, coords: versionCoords(config.FormatGo)},
	// The crate name as first published and its version; the licence its
	// publish read from the crate's Cargo.toml.
	config.FormatCargo: {name: same, version: same, coords: versionCoords(config.FormatCargo), licences: cargo.StoredLicences},
	// The header's name and [epoch:]version-release.arch.
	config.FormatRPM: {name: same, version: rpmVersion, coords: versionCoords(config.FormatRPM), licences: rpm.StoredLicences, noClaim: true},
	// The chart's name and version as its Chart.yaml spells them, and the
	// licence its annotations declare.
	config.FormatHelm: {name: same, version: same, coords: versionCoords(config.FormatHelm), licences: helm.StoredLicences},
	// The package's name and version-build.subdir, and the licence its
	// index.json states.
	config.FormatConda: {name: same, version: same, coords: versionCoords(config.FormatConda), licences: conda.StoredLicences},
	// The gem's name and version[-platform], and the licences its gemspec
	// states.
	config.FormatRubyGems: {name: same, version: same, coords: versionCoords(config.FormatRubyGems), licences: rubygems.StoredLicences, equal: rubygems.SameVersion},
	// The name in lowercase and the version; neither providers nor modules
	// state a licence.
	config.FormatTerraform: {name: same, version: same, coords: versionCoords(config.FormatTerraform)},
	// The name in lowercase, the version as uploaded and the licence of the
	// composer.json.
	config.FormatComposer: {name: same, version: same, coords: versionCoords(config.FormatComposer), licences: composer.StoredLicences, equal: composer.SameVersion},
	// The name with user and channel, the version with the recipe revision,
	// and the licence its conanfile.py states.
	config.FormatConan: {name: same, version: same, coords: versionCoords(config.FormatConan), licences: conan.StoredLicences},
	// The package's name and version.arch, and the licence its .PKGINFO
	// states.
	config.FormatAPK: {name: same, version: same, coords: versionCoords(config.FormatAPK), licences: apk.StoredLicences},
	// The collection as "namespace.name" and its version, and the licences
	// of its MANIFEST.json.
	config.FormatAnsible: {name: same, version: same, coords: versionCoords(config.FormatAnsible), licences: ansible.StoredLicences},
	// The package and the version as stored: a source package's own, a
	// binary's with what it was built for, which policy does not see. The
	// licence is the DESCRIPTION's.
	config.FormatCRAN: {name: same, version: same, licences: cran.StoredLicences,
		coords: func(name, ver string, _ meta.HostedFile) coord.Coordinates { return cran.Coordinates(name, ver) }},
	// The package and its version, and the licences of the tarball's
	// metadata.config.
	config.FormatHex: {name: same, version: same, coords: versionCoords(config.FormatHex), licences: hexfmt.StoredLicences},
	// The model or dataset and the revision's name; the licence is read
	// from the README.md by the handler, so a promotion is judged without
	// one, as an upload of a file other than the README.md is not.
	config.FormatHuggingFace: {name: same, version: same, coords: versionCoords(config.FormatHuggingFace)},
	// The project and the object's OID; a gitlfs repository has no rules.
	config.FormatGitLFS: {name: same, version: same, coords: versionCoords(config.FormatGitLFS)},
	// The name and the version of the pubspec; no licence is read from an
	// archive.
	config.FormatPub: {name: same, version: same, coords: versionCoords(config.FormatPub), equal: pub.SameVersion},
	// The identifier in lowercase and the version; a release states no
	// licence.
	config.FormatSwift: {name: strings.ToLower, version: same, coords: versionCoords(config.FormatSwift), equal: swift.SameVersion},
	// The id and version in any spelling, and the licence expression of
	// the .nuspec.
	config.FormatNuGet: {name: nuget.NormalizeID, version: nuget.NormalizeVersion, coords: versionCoords(config.FormatNuGet), licences: nuget.StoredLicences},
}

// versionCoords are the coordinates of a format whose hosted handler
// judges each file by the version's: {ecosystem, name, version}.
func versionCoords(ecosystem string) func(name, ver string, file meta.HostedFile) coord.Coordinates {
	return func(name, ver string, _ meta.HostedFile) coord.Coordinates {
		return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: ver}
	}
}

// Promotable refuses a version in a hosted repository of format that no
// promotion could take, for whoever records it to be promoted later.
func Promotable(format, version string) error {
	switch format {
	case config.FormatGeneric, config.FormatOCI:
		return nil
	}
	f, ok := formats[format]
	if !ok {
		return fmt.Errorf("%w: the versions of %s repositories are not promoted", ErrInvalid, format)
	}
	if f.refuse != nil {
		return f.refuse(version)
	}
	return nil
}

// refuseSnapshot refuses a Maven SNAPSHOT version: its timestamped
// builds are added and replaced in place, so what prod would serve under
// it is not what was judged; promote a release.
func refuseSnapshot(ver string) error {
	if strings.HasSuffix(ver, "-SNAPSHOT") {
		return fmt.Errorf("%w: %s is a SNAPSHOT version, whose builds change in place; only a release is promoted", ErrInvalid, ver)
	}
	return nil
}

// rpmVersion is the version key of an rpm, as the hosted handler keys it:
// [epoch:]version-release.arch with the epoch only when it is not 0, so
// "0:1.0-1.noarch" is "1.0-1.noarch".
func rpmVersion(s string) string {
	if v, ok := strings.CutPrefix(s, "0:"); ok {
		return v
	}
	return s
}

// formatOf returns the format of the target, or of the source when only
// it exists, or one that spells names as given.
func formatOf(src Repository, srcOK bool, dst Repository, dstOK bool) format {
	var f format
	switch {
	case dstOK:
		f = formats[dst.Config.Format]
	case srcOK:
		f = formats[src.Config.Format]
	}
	if f.name == nil {
		f.name, f.version = same, same
	}
	return f
}

func cmpOr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// pypiName is the normalized project name (PEP 503), the hosted store's
// key and the path tokens are scoped by.
func pypiName(s string) string { return osv.NormalizeName(osv.EcosystemPyPI, s) }

// pypiRelease is the release key of a PEP 440 version, as the PyPI hosted
// handler keys it: normalized, without trailing ".0" release segments
// ("1.0.0" is "1"); a version that is not PEP 440 as given.
func pypiRelease(s string) string {
	if r, ok := version.PEP440Release(s); ok {
		return r
	}
	return s
}

// pypiCoords are the coordinates the PyPI hosted handler judges a file
// by: the project and the normalized version as the file's name spells it
// (its path is "<project>/<version as spelled>/<file>"), or the release
// for a version without files.
func pypiCoords(name, ver string, file meta.HostedFile) coord.Coordinates {
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: name, Version: ver}
	if parts := strings.Split(file.Path, "/"); len(parts) == 3 && parts[1] != "" {
		c.Version = parts[1]
		if p, err := version.ParsePEP440(parts[1]); err == nil {
			c.Version = p.String()
		}
	}
	return c
}

// VersionInfos returns the facts each file of v (v itself when it has
// none) is judged by at the promote and publish stages, exactly as a
// promotion into a hosted repository of format judges them: v's publish
// time, the licences its stored metadata declares and the file's digest
// in the algorithm its ecosystem signs (an npm file stored without its
// SHA-512 has it computed from blobs). A format promotion does not
// support is judged by {format, name, version} and the file's SHA-256,
// with no licences. to is the repository v is written to, and store holds
// its files, for the parents of a Maven POM. Bundle import (ADR 0039)
// judges what it writes with it.
func VersionInfos(ctx context.Context, blobs blob.Store, store maven.HostedFiles, to config.Repository, v meta.HostedVersion, files []meta.HostedFile) ([]policy.VersionInfo, error) {
	format := to.Format
	f, ok := formats[format]
	if !ok || f.coords == nil {
		f.coords = func(name, ver string, _ meta.HostedFile) coord.Coordinates {
			return coord.Coordinates{Ecosystem: format, Name: name, Version: ver}
		}
	}
	return (&infoReader{blobs: blobs, store: store}).versionInfos(ctx, to, f, v, files)
}

// Judge runs the promote stage and then the publish stage of eng, the
// policy engine of repository repo, over infos, as a promotion into repo
// does: a *RefusedError names the first refusal. It returns the dry-run
// findings of an allowed write with their reason.
func Judge(ctx context.Context, repo config.Repository, eng *policy.Engine, infos []policy.VersionInfo) (findings []string, reason string, err error) {
	return judge(ctx, Repository{Config: repo, Policy: eng}, infos)
}

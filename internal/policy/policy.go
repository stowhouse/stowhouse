// Package policy decides, per package version, whether stowhouse serves it.
//
// ADR 0003 puts policy in the request path: format handlers ask the Engine
// for a verdict on every version they are about to list or serve, remove
// refused versions from metadata documents and refuse direct downloads of
// them. The Engine evaluates a repository's configured rules in order
// (osv-malicious, min-age) and combines their outcomes into one verdict with
// the deciding rule and a reason a person can act on.
//
// Per-rule settings come from the configuration (ADR 0007):
//
//   - on_error: a rule that cannot decide (the OSV feed has never synced,
//     upstream metadata lacks a publish time, the store fails) allows with
//     fail-open and denies with fail-closed, and the reason says so.
//   - dry_run: the rule is evaluated and its outcome reported, to the
//     Observer and in the reason, but it never refuses a version. This is
//     how a rule is trialled on a real workload before it is enforced.
//
// A whole repository can be put in dry-run (policy.dry_run, or the
// repository's own dry_run; Options.DryRun): every rule then behaves as if
// its dry_run were set, including a fail-closed rule that cannot decide, so
// the repository is observed with its full rule set while nothing is
// refused. This is how stowhouse is dogfooded beside an existing proxy.
//
// Because policy is in the request path, verdicts are cached per version in
// the metadata store (meta.Decisions), shared by every replica. A cached
// verdict must never outlive what it was based on, so the cache key and
// expiry are built as follows:
//
//   - The key is the version's coordinates plus a hash of the repository
//     name, the repository dry-run setting and the ordered rule
//     configurations (name, type, parameters, on_error, dry_run; see
//     RuleSetHash), so any configuration change
//     misses the old entries. Rules whose answer depends on external data
//     fold a token for that data into the key: the osv-malicious rule adds
//     the ecosystem feed's validators (ETag, Last-Modified, record count),
//     which change exactly when the feed's records are replaced, so new
//     advisories take effect as soon as the engine sees the new feed state
//     (within FeedStateTTL), without waiting for decision_cache_ttl.
//   - The expiry is decision_cache_ttl, shortened to the moment any rule's
//     outcome would change on its own: a min-age refusal of a version
//     published at T expires at T+min_age, when it would become an allow.
//   - An evaluation in which any rule failed is not cached at all, so a
//     transient error (with fail-closed, a refusal) is retried on the next
//     request rather than pinned for the cache lifetime.
//
// A cached verdict carries the final verdict, deciding rule, reason and the
// names of the dry-run rules that would have refused (Result.DryRunFindings,
// stored in meta.Decision.DryRunFindings), not the per-rule breakdown;
// Result.FromCache marks it.
//
// Format handlers evaluate a whole metadata document with EvaluateMany (one
// cache read and one cache write per document) and a single download with
// Evaluate. PyPI also judges each file by its own upload time with
// EvaluateUpload, because a release can gain files long after it was first
// published.
//
// Each of these is an evaluation stage (ADR 0024): EvaluateMany is
// StageMetadata, Evaluate and EvaluateUpload StageArtifact, and a hosted
// repository judges a publish with EvaluatePublish (StagePublish) and a
// promotion with EvaluatePromote (StagePromote), neither of which uses the
// decision cache. A rule may answer differently per stage, using only
// cheap hints at the metadata stage; when one does, the stage is part of
// the cache key. Rule types are registered (RegisterRule) rather than
// listed here, so a new type is a new file; rules may ask for stored facts
// about an artifact (attestations, SBOMs, scans) through Facts.
package policy

import (
	"context"
	"errors"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// Verdict is the outcome of policy for one package version. Its values are
// stored as strings in meta.Decision.Verdict.
type Verdict string

// Verdicts (ADR 0003).
const (
	// Allow serves the version.
	Allow Verdict = "allow"
	// Deny refuses the version. A min-age refusal is a Deny that expires
	// when the version is old enough.
	Deny Verdict = "deny"
	// Hold refuses the version for now, pending something other than time
	// (reserved for quarantine and manual approval, M2). Format handlers
	// treat it like Deny.
	Hold Verdict = "hold"
)

// severity orders verdicts for combining rule outcomes: Deny over Hold over
// Allow.
func (v Verdict) severity() int {
	switch v {
	case Deny:
		return 2
	case Hold:
		return 1
	}
	return 0
}

func (v Verdict) valid() bool { return v == Allow || v == Deny || v == Hold }

var (
	// ErrInvalid is wrapped by errors for coordinates the engine cannot
	// evaluate: invalid, or without a version.
	ErrInvalid = errors.New("policy: invalid request")
	// ErrNoPublishTime is wrapped by the min-age rule's error when the
	// version's publish time is unknown; the rule's on_error setting
	// decides the outcome.
	ErrNoPublishTime = errors.New("policy: publish time unknown")
	// ErrFeedNotSynced is wrapped by the osv-malicious and
	// osv-vulnerability rules' error when the ecosystem's OSV feed has
	// never synced; on_error decides.
	ErrFeedNotSynced = errors.New("policy: OSV feed has never synced")
	// ErrNoProvider is wrapped by a rule's error when it needs version
	// facts and the caller passed no Provider.
	ErrNoProvider = errors.New("policy: no version facts provider")
)

// VersionInfo is what upstream says about one package version, supplied by
// the format handler for rules that need it.
type VersionInfo struct {
	// Coordinates identify the version.
	Coordinates coord.Coordinates
	// Published is when the version was published upstream (npm's
	// packument "time" entry, PyPI's earliest file upload_time), or zero
	// if unknown.
	Published time.Time
	// CountFromFirstSeen marks a format whose Published the upstream does
	// not vouch for (a Go module's commit time, which its author sets) or
	// that has none (apt). min-age then counts from the later of Published
	// and the time the repository first saw the version (meta.FirstSeen),
	// recorded when the rule first asks (ADR 0011 as amended).
	CountFromFirstSeen bool
	// ArtifactDigest is the digest of the artifact being judged, as
	// "<algorithm>:<hex>", or "" when there is no single artifact (a
	// metadata listing) or it is not known yet.
	ArtifactDigest string
	// ArtifactName is the file name of the artifact being judged, or ""
	// when the format does not bind attestations to one. A PyPI publish
	// attestation must name it (PEP 740 binds a statement to the file's
	// name as well as its SHA-256), so bytes attested as one release's
	// file cannot pass as another's.
	ArtifactName string
	// ContentPending marks an evaluation of a version before the file a
	// client asked for has been fetched, or of a document about the
	// version rather than a file of it, in a repository with a rule that
	// judges content (Engine.NeedsContent). Such a rule allows it, since
	// every file is judged with its digest before it is served; every
	// other rule judges as ever. So a version that another rule refuses
	// is never fetched.
	ContentPending bool
	// Licences are the version's declared licences (SPDX expressions as
	// metadata states them), or nil if unknown.
	Licences []string
	// LicenceDocument, when set, reads the licence from a document that
	// states it beside the artifact, which costs reads or fetches: a Maven
	// version's POM and the parents it inherits from (ADR 0090). Only a
	// licence rule with config.LicenceSourcePOM calls it, only when
	// Licences is nil, and never for a metadata listing. It may be called
	// more than once in an evaluation.
	LicenceDocument func(context.Context) (LicenceDeclaration, error)
	// IsLicenceDocument marks the artifact being judged as that document
	// itself, or a signature of it. A licence rule that reads such
	// documents does not refuse to serve one.
	IsLicenceDocument bool
	// SHA256 is the "sha256:<hex>" of the artifact when ArtifactDigest is
	// in another algorithm (npm's SHA-512), or "". SBOMs are stored under
	// it.
	SHA256 string
	// AttestationHint is what metadata says about the version's
	// attestations; zero means AttestationUnknown.
	AttestationHint AttestationHint
	// OwnPush is when the principal asking for the artifact stored it
	// itself in the hosted repository that serves it, or zero: for any
	// other principal, an anonymous one, and a repository that does not
	// record who stored what. It describes the request, not only the
	// version: a rule may answer the pusher differently only with an
	// Outcome that is never cached (ValidUntil at Input.Now), since the
	// decision cache is not keyed by principal. The signature and
	// provenance rules' signing_grace reads it (ADR 0034, SIG-7).
	OwnPush time.Time
}

// Provider supplies upstream version facts to rules. The Engine calls it at
// most once per version evaluated, only on a cache miss and only when a rule needs
// the facts, so a handler can fetch them lazily (PyPI's JSON API) or answer
// from a document it already parsed (an npm packument). The exception is
// Evaluate in a repository with a stage-sensitive rule (provenance,
// signature), which reads the facts before the cache lookup to key the
// decision by the artifact digest.
type Provider interface {
	VersionInfo(ctx context.Context, c coord.Coordinates) (VersionInfo, error)
}

// ProviderFunc adapts a function to Provider.
type ProviderFunc func(ctx context.Context, c coord.Coordinates) (VersionInfo, error)

// VersionInfo implements Provider.
func (f ProviderFunc) VersionInfo(ctx context.Context, c coord.Coordinates) (VersionInfo, error) {
	return f(ctx, c)
}

// RuleResult is one rule's part in an evaluation.
type RuleResult struct {
	// Rule is the rule's configured name, Type its type.
	Rule string
	Type string
	// Outcome is what the rule concluded, with on_error already applied
	// when it could not decide, but before dry-run.
	Outcome Verdict
	// Verdict is the rule's effective verdict: Outcome, or Allow for a
	// dry-run rule or one an approval overrode.
	Verdict Verdict
	// Approval is the ID of the approval that turned a refusing Outcome
	// into an Allow, or "". Reason then names it and its reason.
	Approval string
	// Waivers are the IDs of the waivers the rule left findings out for
	// (Outcome.Waivers); Reason names them.
	Waivers []string
	// DryRun reports the rule is in dry-run mode.
	DryRun bool
	// Reason explains Outcome.
	Reason string
	// Err is why the rule could not decide, or nil.
	Err error
	// ValidUntil is when Outcome would change on its own (a min-age
	// refusal becoming an allow), or zero if it would not.
	ValidUntil time.Time
	// Duration is the time the rule took.
	Duration time.Duration
	// Advisories are Outcome.Advisories of a rule that refuses.
	Advisories []RefusedAdvisory
	// Missing names what the rule needed and an inquiry (package inquiry)
	// did not find out, or is nil. Outcome is then only what the rule
	// concludes without it, and a download may be judged differently.
	Missing []string
}

// WouldRefuse reports a dry-run rule that would have refused the version.
func (r RuleResult) WouldRefuse() bool { return r.DryRun && r.Outcome != Allow }

// Result is the outcome of evaluating one package version.
type Result struct {
	Coordinates coord.Coordinates
	// Verdict is the final, enforced verdict.
	Verdict Verdict
	// Rule names the rule that decided a Deny or Hold, or "" for Allow.
	Rule string
	// Reason explains the verdict. For Allow it notes any dry-run rule
	// that would have refused and any fail-open error.
	Reason string
	// DryRunFindings names, in evaluation order, the dry-run rules that
	// would have refused the version, or is nil. Unlike Rules it is kept
	// for a cached result.
	DryRunFindings []string
	// FromCache reports the result came from the decision cache; Rules is
	// then nil.
	FromCache bool
	// Rules holds each rule's result in evaluation order, for a fresh
	// evaluation.
	Rules []RuleResult
	// Listed is whether the version was judged as one of a listing, as
	// EvaluateMany judges, rather than because a client asked for it. It
	// says so in the audit log (ADR 0105) and changes nothing else.
	Listed bool
	// ExpiresAt is when the cached decision expires: the stored expiry for
	// a fresh result that was cached, or the cached entry's expiry. Zero
	// when the result is not in the cache.
	ExpiresAt time.Time
}

// Refused reports whether the version must not be served (Deny or Hold).
func (r Result) Refused() bool { return r.Verdict != Allow }

// Undecided reports that the verdict of an inquiry could be another one
// for a download: a rule that is enforced lacked a fact, no approval lets
// the version past it, and no other rule refuses the version anyway. A
// cached decision is what a download gets, whatever the rules lack.
func (r Result) Undecided() bool {
	if r.FromCache {
		return false
	}
	missing := false
	for _, rr := range r.Rules {
		switch {
		case len(rr.Missing) == 0:
			if rr.Verdict != Allow {
				return false
			}
		case !rr.DryRun && rr.Approval == "":
			missing = true
		}
	}
	return missing
}

// WouldRefuse reports an allowed result with a dry-run finding: a dry-run
// rule that would have refused the version had it been enforced.
func (r Result) WouldRefuse() bool { return !r.Refused() && len(r.DryRunFindings) > 0 }

// EvaluationEvent describes one Evaluate call that produced a Result.
type EvaluationEvent struct {
	// Repo is the repository the engine serves.
	Repo   string
	Result Result
	// CacheErr is a decision-cache read or write failure, or a failure to
	// build the cache key, that the evaluation worked around by evaluating
	// fresh or by not caching. Nil when the cache behaved.
	CacheErr error
	// Duration is the wall time of the call.
	Duration time.Duration
}

// Observer receives what the Engine decides, so that audit logging and
// metrics attach without this package depending on them. Methods are called
// synchronously from the request path, concurrently, and must be safe for
// concurrent use and fast; they must not call back into the Engine.
type Observer interface {
	// ObserveRule is called once per rule evaluated on a cache miss, in
	// evaluation order, before ObserveEvaluation.
	ObserveRule(repo string, c coord.Coordinates, r RuleResult)
	// ObserveEvaluation is called once per version evaluation that
	// returned a Result (each Evaluate, and each version of an
	// EvaluateMany), including cache hits.
	ObserveEvaluation(e EvaluationEvent)
}

// NopObserver ignores every event. Embed it to implement only some methods.
type NopObserver struct{}

// ObserveRule implements Observer.
func (NopObserver) ObserveRule(string, coord.Coordinates, RuleResult) {}

// ObserveEvaluation implements Observer.
func (NopObserver) ObserveEvaluation(EvaluationEvent) {}

// MultiObserver returns an Observer that passes every event to each of obs
// in order, skipping nil entries.
func MultiObserver(obs ...Observer) Observer {
	var m multiObserver
	for _, o := range obs {
		if o != nil {
			m = append(m, o)
		}
	}
	return m
}

type multiObserver []Observer

func (m multiObserver) ObserveRule(repo string, c coord.Coordinates, r RuleResult) {
	for _, o := range m {
		o.ObserveRule(repo, c, r)
	}
}

func (m multiObserver) ObserveEvaluation(e EvaluationEvent) {
	for _, o := range m {
		o.ObserveEvaluation(e)
	}
}

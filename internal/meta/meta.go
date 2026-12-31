// Package meta is the metadata store: everything stowhouse knows about the
// packages it proxies, other than the artifact bytes themselves.
//
// ADR 0004 keeps nodes stateless by putting all state in two places: blobs,
// content-addressed in internal/blob, and metadata, in SQL. This package owns
// the second. It records the upstream documents stowhouse has cached and how
// to revalidate them, which blob holds each artifact, the policy verdicts
// already reached, the OSV malicious-package data the policy engine checks,
// the audit log, the repositories admins create at runtime (ADR 0014), and
// web UI sign-ins and sessions (ADR 0016). It also records what hosted
// repositories hold, robot tokens, the sigstore attestations held for
// artifacts (ADR 0025), the SBOMs builders attach to them (ADR 0036), and the
// package search index (ADR 0026).
//
// The package is interface-first. Store is what every other component
// depends on; PostgreSQL through pgx is the implementation (ADR 0009), and
// the conformance tests are written against the interface so that fakes and
// any later backend are held to the same contract. Callers never see SQL,
// driver types or backend-specific errors: a missing row is always
// ErrNotFound and an invalid argument is always ErrInvalid.
//
// Several stowhouse replicas share one database (ADR 0004), so nothing here
// assumes a single process. Writes are upserts or transactions that are
// correct under concurrent replicas, schema migrations serialize on an
// advisory lock, and work that must run once per cluster at a time (the OSV
// sync, decision-cache garbage collection) takes a Locker lock.
//
// Times are stored with microsecond precision in UTC; a time read back equals
// the stored time truncated to the microsecond, in UTC. The zero time.Time
// means "unknown" wherever a field allows it.
//
// String fields are stored as Postgres text, which holds only valid UTF-8
// without NUL bytes: writing a string outside that set fails with ErrInvalid,
// and looking one up finds nothing (or fails with ErrInvalid where the
// lookup key has invariants of its own, as ArtifactKey does). The exceptions are the HTTP header
// values stored verbatim (Document.ETag, LastModified and ContentType, and
// FeedState.ETag and LastModified), which may be any bytes.
package meta

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

var (
	// ErrNotFound is wrapped by errors for a record the store does not hold,
	// including a policy decision that has expired.
	ErrNotFound = errors.New("metadata not found")
	// ErrInvalid is wrapped by errors for a record that breaks the
	// invariants documented on its type. Nothing is written when it is
	// returned.
	ErrInvalid = errors.New("invalid metadata")
	// ErrSchemaTooNew is wrapped by the error from opening a database whose
	// schema was written by a newer stowhouse than this one. The database is
	// left untouched; downgrades are not supported.
	ErrSchemaTooNew = errors.New("metadata schema is newer than this build")
	// ErrConflict is wrapped by errors for a write that lost an optimistic
	// concurrency check: creating a record that already exists, or updating
	// or deleting one whose version is no longer the one the writer read.
	// Nothing is written when it is returned.
	ErrConflict = errors.New("metadata write conflict")
)

// Document is a cached upstream metadata document (an npm packument, a PyPI
// simple page), or the record that upstream answered 404 for it. The body is
// a blob; this row is what lets the upstream client revalidate it and decide
// whether it may still be served.
//
// Invariants: Repo and Key are non-empty; FetchedAt is non-zero; if NotFound
// is true, Digest is zero and Size is 0, otherwise Digest is non-zero and
// Size is not negative.
type Document struct {
	// Repo is the repository name the document was fetched for.
	Repo string
	// Key identifies the document within the repository, typically the
	// upstream request path. Its form is the upstream client's choice.
	Key string
	// ETag and LastModified are the upstream validators, verbatim from the
	// response headers, or "" if upstream sent none.
	ETag         string
	LastModified string
	// ContentType is the upstream Content-Type header, verbatim.
	ContentType string
	// FetchedAt is when upstream last answered for this document, either
	// with a body or with 304 Not Modified. Freshness and max-stale are
	// measured from it.
	FetchedAt time.Time
	// NotFound records that upstream answered 404 (negative caching).
	NotFound bool
	// Digest and Size describe the blob holding the body.
	Digest blob.Digest
	Size   int64
	// Pin is the writer's own pin of the blob (blob.Info.Pin, or
	// BlobGC.PinBlob's), which the store's blob guard checks (ADR 0038).
	// Zero claims an existing reference instead. It is not stored, and
	// reads leave it zero.
	Pin blob.PinID
}

// ArtifactKey identifies one artifact file of one package version in one
// repository. A version can have several files (a PyPI sdist and wheels), so
// the file name is part of the key.
//
// Invariants: Repo and Filename are non-empty; Coordinates pass Validate and
// have a Version.
type ArtifactKey struct {
	Repo        string
	Coordinates coord.Coordinates
	// Filename is the artifact's file name as the ecosystem names it, for
	// example "express-4.21.2.tgz" or "requests-2.32.3-py3-none-any.whl".
	Filename string
}

// Artifact maps an artifact to the blob holding its bytes.
//
// Invariants: the ArtifactKey invariants hold; Digest is non-zero; Size is
// not negative.
type Artifact struct {
	ArtifactKey
	Digest blob.Digest
	Size   int64
	// SHA1 is the SHA-1 of the bytes, for finding the artifact by it
	// (AssetQuery), or zero when it is not known. PutArtifact with zero
	// keeps the stored one if the digest is the same.
	SHA1 SHA1
	// Licences are what the artifact's package declares, as the licence
	// rule reads it, for the licence report (ADR 0089): nil when that is
	// not recorded, which only GetArtifact tells, and empty when it
	// declares none. PutArtifact with nil keeps the stored ones if the
	// digest is the same.
	Licences []string
	// UpstreamURL is where the bytes were fetched from.
	UpstreamURL string
	// CreatedAt is when the artifact was first stored. PutArtifact sets it
	// to now when it is zero.
	CreatedAt time.Time
	// Pin is the writer's own pin of the blob (blob.Info.Pin, or
	// BlobGC.PinBlob's), which the store's blob guard checks (ADR 0038).
	// Zero claims an existing reference instead. It is not stored, and
	// reads leave it zero.
	Pin blob.PinID
}

// Decision is a cached policy verdict for one package version under one rule
// set. The rule set hash is the policy engine's digest of the rules and their
// settings, so changing a repository's rules can never return a verdict
// reached under the old ones.
//
// Invariants: Coordinates pass Validate and have a Version; RuleSetHash and
// Verdict are non-empty; DecidedAt and ExpiresAt are non-zero and ExpiresAt
// is after DecidedAt when both are truncated to the microsecond.
type Decision struct {
	Coordinates coord.Coordinates
	RuleSetHash string
	// Verdict is the policy engine's verdict ("allow", "deny", "hold"); this
	// package stores it without interpreting it.
	Verdict string
	// Rule names the rule that decided, or "" when no rule objected.
	Rule string
	// Reason is the human-readable explanation recorded with the verdict.
	Reason string
	// DryRunFindings names, in evaluation order, the dry-run rules that
	// would have refused the version had they been enforced. Each name is
	// non-empty. Empty and nil are equivalent; a decision read back has nil
	// when there are none.
	DryRunFindings []string
	DecidedAt      time.Time
	ExpiresAt      time.Time
}

// MaliciousRecord is one OSV malicious-package advisory (an ID starting
// "MAL-") as it applies to one package. An advisory naming several packages
// is stored as one record per package.
//
// Invariants: Ecosystem, Name and ID are non-empty. Name is the form the
// policy engine looks packages up by (PEP 503-normalised for PyPI); this
// package compares names byte for byte.
type MaliciousRecord struct {
	// Ecosystem is the OSV ecosystem name, for example "npm" or "PyPI".
	Ecosystem string
	Name      string
	ID        string
	Summary   string
	// Modified is the advisory's OSV "modified" time, or zero if unknown.
	Modified time.Time
	// Versions lists explicitly affected versions.
	Versions []string
	// Ranges are the advisory's affected ranges, as OSV states them. The
	// policy engine interprets them; this package only stores them.
	Ranges []Range
}

// Range is one OSV affected range: a range type ("SEMVER", "ECOSYSTEM",
// "GIT") and its ordered events.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Event is one OSV range event. Exactly one field is set in a well-formed
// event; this package stores whatever it is given.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// FeedState is the sync state of one OSV ecosystem feed: the validators for
// a conditional download and when the feed last succeeded, so a failing feed
// keeps its last good data and its staleness is visible.
//
// Invariants: Ecosystem is non-empty; Records is not negative.
type FeedState struct {
	// Ecosystem is the OSV ecosystem, or for the state of an exploit feed
	// (Exploits) FeedKEV or FeedEPSS.
	Ecosystem string
	// ETag and LastModified are the validators of the last successful
	// download, verbatim, or "".
	ETag         string
	LastModified string
	// LastAttempt is when a sync last ran, successful or not.
	LastAttempt time.Time
	// LastSuccess is when a sync last completed, including a 304 Not
	// Modified answer. Zero means the feed has never synced.
	LastSuccess time.Time
	// LastError is the error of the last attempt, or "" if it succeeded.
	LastError string
	// Records is the number of records held for the ecosystem:
	// MaliciousRecords, or VulnerabilityRecords or ExploitRecords for the
	// state of those.
	Records int
}

// Audit actions.
const (
	// ActionDecision records a policy verdict.
	ActionDecision = "decision"
	// ActionServe records an artifact served to a client.
	ActionServe = "serve"
	// ActionTokenCreate, ActionTokenRotate and ActionTokenRevoke record a
	// robot token created, given a new secret (ADR 0083) or revoked through
	// the admin API. Their Coordinates are
	// {Ecosystem: AuditEcosystemToken, Name: <token name>}, Principal is
	// who acted and Reason lists the token's grants.
	ActionTokenCreate = "token_create"
	ActionTokenRotate = "token_rotate"
	ActionTokenRevoke = "token_revoke"
	// ActionTokenRefuse records a valid credential refused because it was
	// used from an address outside its allowed_cidrs (ADR 0130), at most once
	// a minute per replica, principal and address. Principal is the token's,
	// Repo the repository asked for, and the Coordinates are those of the
	// token, or of the federation rule for a workload.
	ActionTokenRefuse = "token_refuse"
	// ActionClientCertificate records a TLS client certificate that
	// authenticated requests without a token, or was refused (ADR 0142), at
	// most once in five minutes per replica, certificate and result.
	// Principal is "cert:<rule>:<name>", or "cert::<sha256>" for one no
	// rule matches; Reason has the result and the certificate's subject,
	// serial number and SHA-256 fingerprint. The Coordinates are
	// {Ecosystem: AuditEcosystemCertificate, Name: <rule name>}.
	ActionClientCertificate = "client_certificate"
	// ActionFederationCreate, ActionFederationUpdate and
	// ActionFederationDelete record a runtime federation rule written
	// through the admin API. Their Coordinates are
	// {Ecosystem: AuditEcosystemFederation, Name: <rule name>}, Principal
	// is the admin who acted and Reason lists the rule's issuer, claims and
	// grants.
	ActionFederationCreate = "federation_create"
	ActionFederationUpdate = "federation_update"
	ActionFederationDelete = "federation_delete"
	// ActionHostedPublish, ActionHostedOverwrite and ActionHostedDelete
	// record a file or version published to, redeployed in or deleted
	// from a hosted repository; ActionHostedRefuse a publish or delete
	// refused (by authorization, the deployment policy, the upload size
	// limit or a checksum). Their Coordinates are the package (a generic
	// file: {generic, <path>}) and Reason says what happened.
	ActionHostedPublish   = "hosted_publish"
	ActionHostedOverwrite = "hosted_overwrite"
	ActionHostedDelete    = "hosted_delete"
	ActionHostedRefuse    = "hosted_refuse"
	// ActionHostedDistTag records an npm dist-tag set or removed, and
	// ActionHostedDeprecate an npm version deprecated or undeprecated, in a
	// hosted repository. Their Coordinates are the version (a removed tag:
	// the package) and Reason says what changed.
	ActionHostedDistTag   = "hosted_dist_tag"
	ActionHostedDeprecate = "hosted_deprecate"
	// ActionHostedProperties records a change of the custom properties of a
	// hosted version or file (HostedProperties). Its Coordinates are the
	// version (a generic file: {generic, <path>}) and Reason names the
	// keys, never the values.
	ActionHostedProperties = "hosted_properties"
	// ActionHostedClaimRelease records an admin releasing a hosted
	// repository's claim of a package name (HostedClaim) through the admin
	// API. Its Coordinates are the package.
	ActionHostedClaimRelease = "hosted_claim_release"
	// ActionCacheInvalidate records an admin making a proxy repository's
	// cached upstream metadata expired through the admin API (ADR 0064).
	// Its Coordinates name the package pattern, "**" for the whole
	// repository, and Reason says how many documents it reached.
	ActionCacheInvalidate = "cache_invalidate"
	// ActionUpstreamCredentialUse records an admin writing a runtime
	// repository so that it starts to use a credential of
	// upstream_credentials.dir, or to use it for another upstream (ADR
	// 0088). Its Coordinates are {credential, <name>}, Repo the repository
	// and Reason the upstream's origin.
	ActionUpstreamCredentialUse = "upstream_credential_use" //nolint:gosec // An action name.
	// ActionHeldNameApprove and ActionHeldNameRefuse record an admin's
	// decision about a name a dependency-confusion rule held (ADR 0032, as
	// amended). Their Coordinates are the name, Repo the proxy that last
	// held it, Rule the rule that held it, Principal the admin, and Reason
	// the internal name it resembles and the admin's note.
	ActionHeldNameApprove = "held_name_approve"
	ActionHeldNameRefuse  = "held_name_refuse"
	// ActionApprovalAdd, ActionApprovalChange and ActionApprovalRevoke
	// record an admin adding, changing or revoking a runtime policy
	// approval (ADR 0052 decision 6), and ActionApprovalExpire its expiry.
	// Their Coordinates are {approval, <id>}, Repo the approval's
	// repository ("*" for all), Rule the rules it bypasses, joined with
	// commas, and Reason what it covers, its reason and its expiry.
	// Principal is the admin; for an expiry, which nobody performs, it is
	// AuditPrincipalSystem and Reason names who last wrote the approval.
	ActionApprovalAdd    = "approval_add"
	ActionApprovalChange = "approval_change"
	ActionApprovalRevoke = "approval_revoke"
	ActionApprovalExpire = "approval_expire"
)

// AuditEcosystemCredential is the Coordinates.Ecosystem of
// ActionUpstreamCredentialUse events, which concern no package.
const AuditEcosystemCredential = "credential"

// AuditEcosystemCertificate is the Coordinates.Ecosystem of
// ActionClientCertificate events, which concern no package.
const AuditEcosystemCertificate = "certificate"

// AuditEcosystemToken is the Coordinates.Ecosystem of robot token events,
// which concern no package.
const AuditEcosystemToken = "token"

// AuditEcosystemApproval is the Coordinates.Ecosystem of policy approval
// events, which concern an approval rather than one package.
const AuditEcosystemApproval = "approval"

// AuditPrincipalSystem is the Principal of an event stowhouse itself
// caused, such as the expiry of a policy approval.
const AuditPrincipalSystem = "system"

// AuditEcosystemFederation is the Coordinates.Ecosystem of federation rule
// events, which concern no package.
const AuditEcosystemFederation = "federation"

// AuditEvent is one audit log entry.
//
// Invariants: Time is non-zero; Action is non-empty; Coordinates pass
// Validate.
type AuditEvent struct {
	// ID is assigned by AppendAudit from a sequence: IDs are never reused
	// and increase in the order inserts start, so they serve as a cursor.
	// With concurrent writers an insert can commit after one with a larger
	// ID, so a reader polling with AfterID may skip such an event; readers
	// that need every event re-read a short window behind their cursor.
	ID          int64
	Time        time.Time
	Repo        string
	Action      string
	Coordinates coord.Coordinates
	// Decision, Rule and Reason are the policy outcome, for ActionDecision
	// and for an ActionServe of a version a rule looked at.
	Decision string
	Rule     string
	Reason   string
	// DryRun marks a verdict a dry-run rule reached but did not enforce.
	DryRun   bool
	ClientIP string
	// Principal is who the request was served to: a token name, or
	// "anonymous". Empty in events recorded before authentication existed.
	Principal string
	// OwnerUserID is the user who owned the robot token Principal names
	// (ADR 0062), as of the event: never negative, and not checked against
	// the users. 0 for a principal without an owner and for events
	// recorded before the owner was.
	OwnerUserID int64
	// Asked says of an ActionDecision what the client asked for: the
	// version itself (AskedVersion) or a listing the version is in
	// (AskedListing). Empty when that was not recorded.
	Asked string
	// AgentRun is the ID of the agent run whose token caused the event (ADR
	// 0134), and AgentName and RunID are its labels: the caller chose them,
	// and nothing proves them. All three are set or none is.
	AgentRun         int64
	AgentName, RunID string
	// ChainSeq and ChainHash (hex) are the event's place in the audit log's
	// hash chain (ADR 0146). Only the forwarder fills them; no store reads
	// or writes them with the event.
	ChainSeq  int64
	ChainHash string
}

// Values of AuditEvent.Asked.
const (
	AskedVersion = "version"
	AskedListing = "listing"
)

// AuditFilter selects audit events. Zero fields do not filter.
type AuditFilter struct {
	// AfterID returns only events with a larger ID.
	AfterID int64
	// BeforeID returns only events with a smaller ID: the cursor of a
	// newest-first page.
	BeforeID int64
	// Since returns only events at or after this time, Until only events
	// before it.
	Since, Until time.Time
	// Repo returns only events for this repository.
	Repo string
	// Name returns only events for this package name (Coordinates.Name).
	Name string
	// Version returns only events for this version (Coordinates.Version).
	Version string
	// Principal returns only events of this principal.
	Principal string
	// AgentRun, AgentName and RunID return only events of the agent run of
	// that ID, or of the runs with that label.
	AgentRun         int64
	AgentName, RunID string
	// Action returns only events with this action (ActionDecision,
	// ActionServe).
	Action string
	// Decision returns only events with this policy outcome ("allow",
	// "deny", "hold").
	Decision string
	// Newest orders the events by descending ID, newest first, so that a
	// page with a Limit holds the most recent matches. The default is
	// ascending ID.
	Newest bool
	// Limit caps the number of events returned. Zero or negative means
	// DefaultAuditLimit.
	Limit int
}

// PackageFilter selects package names for ListPackages. Zero fields do not
// filter, except Repo, which is required.
type PackageFilter struct {
	// Repo is the repository whose artifacts are listed.
	Repo string
	// Prefix returns only names starting with it, byte for byte.
	Prefix string
	// After returns only names that sort after it byte for byte: the
	// cursor of the next page is the last name of the previous one.
	After string
	// Limit caps the number of names returned. Zero or negative means
	// DefaultPackageLimit.
	Limit int
}

// Page sizes of the browsing queries when the caller sets none.
const (
	// DefaultPackageLimit is ListPackages' page size.
	DefaultPackageLimit = 50
	// DefaultArtifactLimit is ListPackageArtifacts' page size.
	DefaultArtifactLimit = 1000
)

// DefaultAuditLimit is the page size ListAudit uses when AuditFilter.Limit is
// not positive.
const DefaultAuditLimit = 1000

// Documents caches upstream metadata documents.
type Documents interface {
	// GetDocument returns the document, or an error wrapping ErrNotFound.
	GetDocument(ctx context.Context, repo, key string) (Document, error)
	// PutDocument inserts or replaces the document with the same Repo and
	// Key.
	PutDocument(ctx context.Context, d Document) error
	// DeleteDocument removes the document. Deleting a missing document
	// succeeds.
	DeleteDocument(ctx context.Context, repo, key string) error
	// DeleteDocumentIf removes the document with d's Repo and Key if it
	// is stored as d: every stored field equal, FetchedAt compared to the
	// microsecond. It reports whether it removed it. A reader that found
	// the copy it read unusable deletes that copy this way and no other:
	// a document written since differs at least in FetchedAt, so it
	// stays, whether or not its content is the same. d.Pin is not
	// compared. A missing document is (false, nil).
	DeleteDocumentIf(ctx context.Context, d Document) (bool, error)
	// DeleteExpiredNegatives removes negative-cache entries (NotFound
	// documents) whose FetchedAt is before before, in every repository,
	// and returns how many it removed. Positive documents are never
	// touched. Run it under TryLock(LockDocumentGC) so one replica collects
	// at a time; it is safe, only wasteful, without.
	DeleteExpiredNegatives(ctx context.Context, before time.Time) (int64, error)
	// ListDocumentKeys returns up to limit (> 0) keys of repo's documents
	// that sort after after ("" for the first page), in the store's key
	// order: the last one is the cursor of the next page.
	ListDocumentKeys(ctx context.Context, repo, after string, limit int) ([]DocumentKey, error)
	// ExpireDocuments makes the documents of repo under keys expired (ADR
	// 0064): a negative-cache entry is removed, and any other document's
	// FetchedAt is moved back to to, unless it is older already, so that
	// its next reader asks upstream again. Everything else a document
	// records stays, its body, validators and blob reference included. It
	// returns how many documents it found of either kind; a key without a
	// document is skipped.
	ExpireDocuments(ctx context.Context, repo string, keys []string, to time.Time) (expired, negatives int64, err error)
}

// DocumentKey is the key of a stored document, and whether the document is
// a negative-cache entry.
type DocumentKey struct {
	Key      string
	NotFound bool
}

// Artifacts indexes artifact files by coordinates.
type Artifacts interface {
	// GetArtifact returns the artifact, or an error wrapping ErrNotFound.
	GetArtifact(ctx context.Context, k ArtifactKey) (Artifact, error)
	// PutArtifact inserts or replaces the artifact with the same key. A
	// replaced artifact keeps its original CreatedAt.
	PutArtifact(ctx context.Context, a Artifact) error
	// SetArtifactLicences records a.Licences for the artifact with a's key
	// and digest if none are recorded; without such an artifact it does
	// nothing.
	SetArtifactLicences(ctx context.Context, a Artifact) error
	// DigestReferenced reports whether any document, artifact, hosted
	// file, oci manifest, oci blob link, oci upload session, attestation
	// bundle or SBOM document refers to the blob, which garbage collection
	// must check before deleting it.
	DigestReferenced(ctx context.Context, d blob.Digest) (bool, error)
}

// Packages lists the artifact index for browsing (the admin API and web
// UI, ADR 0015). It lists what has been cached, not what upstream has.
type Packages interface {
	// ListPackages returns the distinct names of packages with at least one
	// artifact in f.Repo, in byte order (keyset pagination on f.After). A
	// repository with none, or a filter field that is not storable,
	// returns an empty slice and no error.
	ListPackages(ctx context.Context, f PackageFilter) ([]string, error)
	// ListPackageArtifacts returns the artifacts of the package name in
	// repo, of any ecosystem, newest CreatedAt first and then by version
	// and file name in byte order, at most limit of them
	// (DefaultArtifactLimit when limit is not positive). A package with
	// none returns an empty slice and no error.
	ListPackageArtifacts(ctx context.Context, repo, name string, limit int) ([]Artifact, error)
	// ListVersionArtifacts returns every artifact of the version c in
	// repo, by file name in byte order: what a proxy has cached of one
	// version, which a promotion out of its cache copies (ADR 0035). c
	// must have a version; coordinates that are not storable, or a
	// version with none, return an empty slice and no error.
	ListVersionArtifacts(ctx context.Context, repo string, c coord.Coordinates) ([]Artifact, error)
}

// DecisionKey identifies one cached decision: a version and the rule set
// hash it was decided under.
type DecisionKey struct {
	Coordinates coord.Coordinates
	RuleSetHash string
}

// Decisions caches policy verdicts.
type Decisions interface {
	// GetDecision returns the decision for c under ruleSetHash, or an error
	// wrapping ErrNotFound if there is none or it expired at or before now.
	GetDecision(ctx context.Context, c coord.Coordinates, ruleSetHash string, now time.Time) (Decision, error)
	// GetDecisions is GetDecision for many coordinates in one round trip.
	// It returns the live decisions found under ruleSetHash, keyed by
	// coordinates; coordinates with none (or only an expired one) are
	// absent. Repeated coordinates are looked up once. Every coordinate
	// must pass Validate and have a Version, otherwise it fails with
	// ErrInvalid and returns nothing.
	GetDecisions(ctx context.Context, cs []coord.Coordinates, ruleSetHash string, now time.Time) (map[coord.Coordinates]Decision, error)
	// GetDecisionsKeyed is GetDecisions for coordinates that each have a
	// rule set hash of their own, still in one round trip: a listing whose
	// versions are covered by different policy approvals has one cache
	// key per version (ADR 0052 decision 5). It returns the live decisions
	// found, keyed by the DecisionKey asked for; keys with none are
	// absent, repeated keys are looked up once, and a key that is not
	// storable finds nothing. Coordinates are checked as in GetDecisions.
	GetDecisionsKeyed(ctx context.Context, keys []DecisionKey, now time.Time) (map[DecisionKey]Decision, error)
	// PutDecision inserts or replaces the decision with the same
	// coordinates and rule set hash.
	PutDecision(ctx context.Context, d Decision) error
	// PutDecisions is PutDecision for many decisions in one round trip.
	// When two have the same coordinates and rule set hash, the later one
	// is stored. If any decision is invalid it fails with ErrInvalid and
	// writes nothing; otherwise the writes are applied together or not at
	// all.
	PutDecisions(ctx context.Context, ds []Decision) error
	// DeleteExpiredDecisions removes decisions that expired at or before
	// now and returns how many it removed.
	DeleteExpiredDecisions(ctx context.Context, now time.Time) (int64, error)
}

// FirstSeen keeps the time each proxy repository first saw a version
// upstream, the clock min-age counts from for formats whose publish time
// the upstream does not vouch for (ADR 0011 as amended).
type FirstSeen interface {
	// FirstSeen returns when repo first saw c, which must pass Validate
	// and have a Version. With no record yet it records the earliest
	// CreatedAt of repo's artifact index entries for c (a version cached
	// before records were kept, or imported with a bundle's cache), or now
	// when there is none, and returns that. The first record is kept:
	// callers on every replica get the same time, whoever wrote it.
	FirstSeen(ctx context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error)
	// FirstSeenMany is FirstSeen for many versions at once, with the
	// times each alone would get. If any of cs is invalid it fails with
	// ErrInvalid and records nothing.
	FirstSeenMany(ctx context.Context, repo string, cs []coord.Coordinates, now time.Time) (map[coord.Coordinates]time.Time, error)
	// PeekFirstSeen returns what FirstSeen would, and records nothing: a
	// version without a record gets another answer at a later now.
	PeekFirstSeen(ctx context.Context, repo string, c coord.Coordinates, now time.Time) (time.Time, error)
}

// PathDates keeps the Last-Modified date of each content a proxy serves at
// a path whose content can change (an apt pool file, ADR 0037 as amended).
// No two contents of one path hold the same second, so the date is a
// strong validator (RFC 9110 section 8.8.2.2): a Range request whose
// If-Range date matches is answered from the content the date was sent
// with, and from no other.
type PathDates interface {
	// PathDate returns the date of the content d at path in repo. With no
	// record yet it records candidate, truncated to the second, or when
	// another content of the path holds that second the first later second
	// none holds, and returns that. The first record is kept: callers on
	// every replica get the same date, whoever wrote it, and a later
	// candidate does not move it. repo and path must be storable and not
	// empty, d and candidate not zero, otherwise the error wraps
	// ErrInvalid.
	PathDate(ctx context.Context, repo, path string, d blob.Digest, candidate time.Time) (time.Time, error)
}

// Malicious holds the OSV malicious-package data.
type Malicious interface {
	// ReplaceMalicious atomically replaces every record of the ecosystem
	// with records and stores state, whose Records field it sets to
	// len(records). Readers see either the old data or the new, never a
	// mix. Every record's Ecosystem must equal ecosystem.
	ReplaceMalicious(ctx context.Context, ecosystem string, records []MaliciousRecord, state FeedState) error
	// MaliciousFor returns the records for a package, ordered by ID. A
	// package with none returns an empty slice and no error.
	MaliciousFor(ctx context.Context, ecosystem, name string) ([]MaliciousRecord, error)
	// MaliciousNames returns the names of the ecosystem's packages that
	// have a record, each once, in no particular order.
	MaliciousNames(ctx context.Context, ecosystem string) ([]string, error)
	// GetFeedState returns the feed's state, or an error wrapping
	// ErrNotFound if it has never been recorded.
	GetFeedState(ctx context.Context, ecosystem string) (FeedState, error)
	// PutFeedState records a sync attempt that did not replace the data (a
	// failure or a 304), leaving the records and the stored Records count
	// unchanged.
	PutFeedState(ctx context.Context, state FeedState) error
}

// AuditLog stores the audit log.
type AuditLog interface {
	// AppendAudit stores the event and returns its assigned ID. e.ID is
	// ignored.
	AppendAudit(ctx context.Context, e AuditEvent) (int64, error)
	// AppendAuditBatch stores the events in one round trip, in order, all
	// or none: if any event is invalid it fails with ErrInvalid and writes
	// nothing. IDs are assigned as by AppendAudit and are not returned;
	// the events' ID fields are ignored.
	AppendAuditBatch(ctx context.Context, es []AuditEvent) error
	// ListAudit returns events matching f in ascending ID order, or
	// descending with f.Newest. A filter string that is not storable
	// matches nothing.
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error)
	// ListRefused adds up the policy refusals among the newest
	// MaxRefusedScan events by version, for the view of refused versions
	// (ADR 0105). A filter string that is not storable matches nothing.
	ListRefused(ctx context.Context, f RefusedFilter) (RefusedVersions, error)
}

// Locker grants cluster-wide mutual exclusion for work that must run on one
// replica at a time, such as the OSV sync and decision-cache garbage
// collection.
//
// Use it per run, not as a long-lived leadership claim: on each tick, call
// TryLock; if ok is false another replica is doing the work, so skip this
// tick; otherwise do the work and call unlock. The lock lives as long as one
// database session, so if that connection fails the lock is released and
// another replica may start the same work before the holder notices. Work
// done under the lock must therefore be safe to repeat or overlap
// (ReplaceMalicious and DeleteExpiredDecisions both are); the lock prevents
// wasted duplicate work, not corruption. Long work should take the lock
// with TryLockContext, whose context ends when the lock is lost.
type Locker interface {
	// TryLock takes the named lock if no session in the cluster holds it,
	// without waiting. When ok is true the caller holds the lock until it
	// calls unlock, which is safe to call more than once and never fails:
	// if releasing fails, the session is closed, which releases the lock.
	// When ok is false, unlock is nil. While held, the lock pins one
	// connection of a separate lock pool, never one that queries need. name is non-empty.
	TryLock(ctx context.Context, name string) (unlock func(), ok bool, err error)
}

// Lock names used by stowhouse's own background jobs.
const (
	// LockOSVSync serialises OSV feed syncs across replicas.
	LockOSVSync = "osv-sync"
	// LockDecisionGC serialises decision-cache garbage collection.
	LockDecisionGC = "decision-gc"
	// LockDocumentGC serialises negative-cache garbage collection in the
	// document cache.
	LockDocumentGC = "document-gc"
	// LockSessionGC serialises garbage collection of expired web UI
	// sessions and sign-ins in progress.
	LockSessionGC = "session-gc"
	// LockUsageReconcile serialises the storage usage reconcile job (ADR
	// 0044).
	LockUsageReconcile = "usage-reconcile"
	// LockSearchBackfill serialises the indexing of stored packages that
	// package search does not know (ADR 0026, 0075).
	LockSearchBackfill = "search-backfill"
)

// Store is the metadata store. Implementations are safe for concurrent use,
// and a write is visible to every later read once its method returns, from
// any replica.
type Store interface {
	Documents
	Artifacts
	Packages
	Decisions
	FirstSeen
	PathDates
	Malicious
	Vulnerabilities
	Exploits
	AuditLog
	RuntimeRepositories
	Sessions
	NPMLogins
	Users
	LocalMFA
	RoleBindings
	CustomRoles
	UserGroups
	Projects
	SCIM
	Hosted
	Trash
	HostedProperties
	HostedFolders
	HostedIndexes
	LFSLocks
	OCI
	RobotTokens
	AgentRuns
	FederationRules
	Attestations
	SBOMs
	SBOMIndex
	LicenceReport
	Scans
	ScanFindings
	VEXDocuments
	Inspections
	BlobGC
	BlobScrub
	BlobStoreSessions
	Search
	Assets
	Promotions
	Builds
	Queries
	Releases
	Exporter
	Retention
	DownloadCounts
	Replication
	ConfigReplication
	Imports
	Usage
	HeldNames
	PolicyApprovals
	JobRuns
	Locker
	// Ping reports whether the store can serve requests.
	Ping(ctx context.Context) error
	// Close releases the store's resources. No method may be called after
	// it, and every lock taken with TryLock must be unlocked before it.
	Close() error
}

// Open builds the Store selected by cfg, which must have passed
// config.Validate, creating and migrating the database schema as needed.
// The Postgres connection string is read from the environment variable
// cfg.Postgres.DSNEnv; errors name that variable and never contain its
// value.
func Open(ctx context.Context, cfg config.Metadata) (Store, error) {
	switch cfg.Type {
	case config.MetadataPostgres:
		dsn, err := postgresDSN(cfg.Postgres)
		if err != nil {
			return nil, err
		}
		pg := *cfg.Postgres
		pg.BlobStore = cfg.BlobStore
		s, err := OpenPostgres(ctx, dsn, pg)
		if err != nil {
			return nil, fmt.Errorf("%w (connection string from %s)", err, cfg.Postgres.DSNEnv)
		}
		return s, nil
	default:
		return nil, fmt.Errorf("meta: unknown store type %q", cfg.Type)
	}
}

// postgresDSN reads the connection string from the variable pg names.
func postgresDSN(pg *config.PostgresMetadata) (string, error) {
	if pg == nil {
		return "", errors.New("meta: postgres store selected without a postgres block")
	}
	if pg.DSNEnv == "" {
		return "", errors.New("meta: postgres dsn_env is empty")
	}
	dsn := os.Getenv(pg.DSNEnv)
	if dsn == "" {
		return "", fmt.Errorf("meta: environment variable %s, which should hold the Postgres connection string, is unset or empty", pg.DSNEnv)
	}
	return dsn, nil
}

// storable reports whether s fits a Postgres text column: valid UTF-8 with
// no NUL byte.
func storable(s string) bool {
	return utf8.ValidString(s) && strings.IndexByte(s, 0) < 0
}

// checkStorable returns an ErrInvalid error naming the first field whose
// value is not storable. fields alternates names and values.
func checkStorable(what string, fields ...string) error {
	for i := 0; i+1 < len(fields); i += 2 {
		if !storable(fields[i+1]) {
			return invalid("%s: %s %q is not valid UTF-8 or contains NUL", what, fields[i], fields[i+1])
		}
	}
	return nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// SameDocument reports whether a and b are one stored document: every
// stored field equal, FetchedAt compared to the microsecond, which is what
// the store keeps. Pin is not stored and not compared. It is
// DeleteDocumentIf's comparison, for a store that keeps documents in
// memory.
func SameDocument(a, b Document) bool {
	return a.Repo == b.Repo && a.Key == b.Key &&
		a.ETag == b.ETag && a.LastModified == b.LastModified && a.ContentType == b.ContentType &&
		a.FetchedAt.Truncate(time.Microsecond).Equal(b.FetchedAt.Truncate(time.Microsecond)) &&
		a.NotFound == b.NotFound && a.Digest == b.Digest && a.Size == b.Size
}

func (d Document) validate() error {
	switch {
	case d.Repo == "" || d.Key == "":
		return invalid("document repo and key are required")
	case d.FetchedAt.IsZero():
		return invalid("document %s %q has no fetch time", d.Repo, d.Key)
	case d.NotFound && (!d.Digest.IsZero() || d.Size != 0):
		return invalid("not-found document %s %q has a body", d.Repo, d.Key)
	case !d.NotFound && d.Digest.IsZero():
		return invalid("document %s %q has no digest", d.Repo, d.Key)
	case d.Size < 0:
		return invalid("document %s %q has negative size %d", d.Repo, d.Key, d.Size)
	}
	return checkStorable("document", "repo", d.Repo, "key", d.Key)
}

func validateVersioned(c coord.Coordinates) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if c.Version == "" {
		return invalid("coordinates %s have no version", c)
	}
	return nil
}

func (k ArtifactKey) validate() error {
	if k.Repo == "" || k.Filename == "" {
		return invalid("artifact repo and filename are required")
	}
	if err := checkStorable("artifact", "repo", k.Repo, "filename", k.Filename); err != nil {
		return err
	}
	return validateVersioned(k.Coordinates)
}

func (a Artifact) validate() error {
	if err := a.ArtifactKey.validate(); err != nil {
		return err
	}
	if a.Digest.IsZero() {
		return invalid("artifact %s %s has no digest", a.Coordinates, a.Filename)
	}
	if a.Size < 0 {
		return invalid("artifact %s %s has negative size %d", a.Coordinates, a.Filename, a.Size)
	}
	return checkStorable("artifact", "upstream URL", a.UpstreamURL)
}

func (d Decision) validate() error {
	if err := validateVersioned(d.Coordinates); err != nil {
		return err
	}
	switch {
	case d.RuleSetHash == "" || d.Verdict == "":
		return invalid("decision for %s needs a rule set hash and a verdict", d.Coordinates)
	case d.DecidedAt.IsZero() || d.ExpiresAt.IsZero():
		return invalid("decision for %s needs decided and expiry times", d.Coordinates)
	case !d.ExpiresAt.Truncate(time.Microsecond).After(d.DecidedAt.Truncate(time.Microsecond)):
		// Compared at the stored precision, so that two times within one
		// microsecond, equal once stored, are refused here.
		return invalid("decision for %s does not expire after it was decided", d.Coordinates)
	}
	fields := []string{"rule set hash", d.RuleSetHash, "verdict", d.Verdict, "rule", d.Rule, "reason", d.Reason}
	for _, f := range d.DryRunFindings {
		if f == "" {
			return invalid("decision for %s has an empty dry-run finding", d.Coordinates)
		}
		fields = append(fields, "dry-run finding", f)
	}
	return checkStorable("decision for "+d.Coordinates.String(), fields...)
}

func (r MaliciousRecord) validate(ecosystem string) error {
	return validateAffected("malicious record", ecosystem, r)
}

// validateAffected checks what a malicious-package and a vulnerability
// record have in common; what names the kind of record in errors.
func validateAffected(what, ecosystem string, r MaliciousRecord) error {
	switch {
	case r.Ecosystem == "" || r.Name == "" || r.ID == "":
		return invalid("%s needs ecosystem, name and ID", what)
	case r.Ecosystem != ecosystem:
		return invalid("%s %s is for ecosystem %q, not %q", what, r.ID, r.Ecosystem, ecosystem)
	}
	// Versions and range events go into jsonb, which rejects NUL (\u0000)
	// and into which invalid UTF-8 would be silently replaced.
	fields := []string{"ecosystem", r.Ecosystem, "name", r.Name, "ID", r.ID, "summary", r.Summary}
	for _, v := range r.Versions {
		fields = append(fields, "version", v)
	}
	for _, rg := range r.Ranges {
		fields = append(fields, "range type", rg.Type)
		for _, e := range rg.Events {
			fields = append(fields, "range event", e.Introduced, "range event", e.Fixed,
				"range event", e.LastAffected, "range event", e.Limit)
		}
	}
	return checkStorable(what, fields...)
}

func (s FeedState) validate() error {
	if s.Ecosystem == "" {
		return invalid("feed state needs an ecosystem")
	}
	if s.Records < 0 {
		return invalid("feed state for %s has negative record count", s.Ecosystem)
	}
	return checkStorable("feed state", "ecosystem", s.Ecosystem, "last error", s.LastError)
}

func (e AuditEvent) validate() error {
	if e.Time.IsZero() || e.Action == "" {
		return invalid("audit event needs a time and an action")
	}
	if e.OwnerUserID < 0 {
		return invalid("audit event owner %d is negative", e.OwnerUserID)
	}
	if e.Asked != "" && e.Asked != AskedVersion && e.Asked != AskedListing {
		return invalid("audit event has an unknown kind of request %q", e.Asked)
	}
	if (e.AgentRun != 0 || e.AgentName != "" || e.RunID != "") &&
		(e.AgentRun <= 0 || !ValidAgentLabel(e.AgentName, MaxAgentName) || !ValidAgentLabel(e.RunID, MaxAgentRunID)) {
		return invalid("audit event has an agent run without an ID or a valid label")
	}
	if err := e.Coordinates.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return checkStorable("audit event", "repo", e.Repo, "action", e.Action, "decision", e.Decision,
		"rule", e.Rule, "reason", e.Reason, "client IP", e.ClientIP, "principal", e.Principal)
}

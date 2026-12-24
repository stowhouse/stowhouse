package meta

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Bundle export (ADR 0039) reads the store through one consistent
// snapshot: every row of every kind as of one instant, so a bundle never
// holds a dist-tag without its version or a manifest without its blobs'
// links. Postgres runs the snapshot as one REPEATABLE READ, read-only
// transaction.
//
// Each iterator calls fn once per row, in the order its comment states,
// and stops at the first error fn returns, returning it. Orders are byte
// order (COLLATE "C"), so the same rows always come out in the same order.
// fn must not call the snapshot again: Postgres streams one query at a time
// over the snapshot's connection. It may call the store itself (PinBlob),
// which uses other connections.
//
// A repos argument selects rows by repository name; nil selects every
// repository, and an empty non-nil slice selects none.

// Kinds of ExportVersion.
const (
	ExportVersionHosted   = "hosted"
	ExportVersionOCI      = "oci"
	ExportVersionArtifact = "artifact"
)

// ExportVersion is one package version a selection holds: a hosted
// version, an OCI manifest (Version is its digest) or a cached artifact's
// version. Export carries the attestations of these versions.
type ExportVersion struct {
	Kind string
	Repo string
	// Ecosystem is the artifact's own for ExportVersionArtifact and empty
	// otherwise: the repository's format names the others' ecosystem.
	Ecosystem string
	Name      string
	Version   string
}

// ExportInfo identifies the database a snapshot reads.
type ExportInfo struct {
	// InstallID is gc_state.install_id, the random installation id.
	InstallID string
	// SchemaMigration is the newest migration the database has applied.
	SchemaMigration int
	// ChangesSeq is the highest replication change sequence number in
	// the snapshot (ADR 0045): a target seeded from it replicates from
	// there.
	ChangesSeq int64
}

// HostedDistTag is one npm dist-tag of a hosted package.
type HostedDistTag struct {
	Repo    string
	Name    string
	Tag     string
	Version string
}

// OCITag is one tag of an OCI image.
type OCITag struct {
	Repo   string
	Name   string
	Tag    string
	Digest blob.Digest
	// UpdatedAt is when the tag was last pushed or moved, which retention
	// ranks and ages tags by.
	UpdatedAt time.Time
}

// ExportSnapshot reads one consistent snapshot of the store.
type ExportSnapshot interface {
	// Info identifies the database.
	Info(ctx context.Context) (ExportInfo, error)
	// RuntimeRules, RuntimeRepositories and FederationRules iterate those
	// tables by name. RuntimeRepository.RuleRefs is sorted.
	RuntimeRules(ctx context.Context, fn func(RuntimeRule) error) error
	RuntimeRepositories(ctx context.Context, fn func(RuntimeRepository) error) error
	FederationRules(ctx context.Context, fn func(FederationRule) error) error
	// Versions iterates the hosted versions and OCI manifests of repos,
	// and with cache their cached artifacts, in no particular order.
	Versions(ctx context.Context, repos []string, cache bool, fn func(ExportVersion) error) error
	// Attestations iterates every attestation by ecosystem, name,
	// version, artifact digest and bundle digest. ID is zero.
	Attestations(ctx context.Context, fn func(Attestation) error) error
	// SBOMs calls fn for every SBOM (ID zero) with its components in
	// document order, ordered by ecosystem, name, version, artifact digest
	// and document digest.
	SBOMs(ctx context.Context, fn func(SBOM, []SBOMComponent) error) error
	// HostedClaims iterates the claims of repos by repo and name.
	HostedClaims(ctx context.Context, repos []string, fn func(HostedClaim) error) error
	// HostedVersions iterates the versions of repos by repo, name and
	// version, each with its files by path.
	HostedVersions(ctx context.Context, repos []string, fn func(HostedVersion, []HostedFile) error) error
	// HostedFiles iterates the files of repos that belong to no version,
	// by repo and path.
	HostedFiles(ctx context.Context, repos []string, fn func(HostedFile) error) error
	// HostedDistTags iterates the dist-tags of repos by repo, name and
	// tag.
	HostedDistTags(ctx context.Context, repos []string, fn func(HostedDistTag) error) error
	// OCIBlobLinks iterates the blob links of repos by repo, name and
	// digest.
	OCIBlobLinks(ctx context.Context, repos []string, fn func(OCIBlobLink) error) error
	// OCIManifests iterates the manifests of repos by repo, name and
	// digest, each with its references by kind and digest.
	OCIManifests(ctx context.Context, repos []string, fn func(OCIManifest, []OCIRef) error) error
	// OCITags iterates the tags of repos by repo, name and tag.
	OCITags(ctx context.Context, repos []string, fn func(OCITag) error) error
	// Promotions iterates the promotions of versions whose source or
	// target is in repos, by ID. Those of generic files stay out: a record
	// needs a version (ADR 0119).
	Promotions(ctx context.Context, repos []string, fn func(Promotion) error) error
	// Documents iterates the positive cached documents of repos by repo
	// and key; negative entries are left out.
	Documents(ctx context.Context, repos []string, fn func(Document) error) error
	// Artifacts iterates the cached artifacts of repos by repo,
	// ecosystem, name, version and filename.
	Artifacts(ctx context.Context, repos []string, fn func(Artifact) error) error
	// FeedStates iterates the OSV feed states by ecosystem.
	FeedStates(ctx context.Context, fn func(FeedState) error) error
	// Malicious iterates the OSV records of one ecosystem by name and ID.
	Malicious(ctx context.Context, ecosystem string, fn func(MaliciousRecord) error) error
}

// Exporter opens export snapshots.
type Exporter interface {
	// ExportSnapshot runs fn with a snapshot of the store, which lives
	// until fn returns.
	ExportSnapshot(ctx context.Context, fn func(ExportSnapshot) error) error
}

// Validate checks d's invariants, as PutDocument does, and returns an
// error wrapping ErrInvalid. Bundle readers call it on records.
func (d Document) Validate() error { return d.validate() }

// Validate reports whether AppendAudit accepts e; other stores (testutil)
// use it to refuse the events Postgres would.
func (e AuditEvent) Validate() error { return e.validate() }

// Validate checks a's invariants, as PutArtifact does.
func (a Artifact) Validate() error { return a.validate() }

// Validate checks v's invariants, as PutHosted does once a publish has
// filled Repo, Name and the creation fields.
func (v HostedVersion) Validate() error { return v.validate() }

// Validate checks f's invariants, as PutHosted does once a publish has
// filled Repo, Name and the creation fields.
func (f HostedFile) Validate() error { return f.validate() }

// Validate checks m's invariants, as PutOCIManifest does once a put has
// filled the creation fields.
func (m OCIManifest) Validate() error { return m.validate() }

// Validate checks r's invariants for ReplaceMalicious of ecosystem.
func (r MaliciousRecord) Validate(ecosystem string) error { return r.validate(ecosystem) }

// Validate checks s's invariants, as PutFeedState does.
func (s FeedState) Validate() error { return s.validate() }

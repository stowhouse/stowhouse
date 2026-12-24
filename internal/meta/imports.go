package meta

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Bundle import (ADR 0039 sections 4 and 6) writes most rows through the
// store's ordinary write methods, which keep the given times and actors
// and run the same invariant checks and blob guard as a client write:
// PutHosted (with HostedPublish.KeepFileTimes), SetHostedDistTag,
// LinkOCIBlob, PutOCIManifest, PutAttestation, PutSBOM, PutDocument,
// PutArtifact and ReplaceMalicious. Imports holds the writes no client
// path makes: a claim with its own time, a promotions log row with its
// origin, a runtime object with its source's times and an import change
// row, and the record of each import run.

// Audit actions of bundle import. ActionImport records a run (its
// Coordinates are {AuditEcosystemBundle, <bundle id>}) and each hosted
// version, generic file and OCI tag it wrote (the package's coordinates);
// ActionImportRefuse a unit the target's publish-stage policy or quota
// refused.
const (
	ActionImport       = "import"
	ActionImportRefuse = "import_refuse"
)

// AuditEcosystemBundle is the Coordinates.Ecosystem of an import run's
// audit event, which concerns no package.
const AuditEcosystemBundle = "bundle"

// AuditEcosystemRuntime is the Coordinates.Ecosystem of ActionImport and
// ActionImportRefuse events about a runtime repository or rule taken over
// from a replication source (ADR 0125); Name is "<kind>/<name>".
const AuditEcosystemRuntime = "runtime"

// ChangeImport is the runtime change action of a runtime repository,
// runtime rule or federation rule a bundle import wrote.
const ChangeImport = "import"

// LockBundleImport serialises bundle imports across the cluster.
const LockBundleImport = "bundle-import"

// Bundle import run states.
const (
	BundleImportRunning = "running"
	BundleImportDone    = "done"
	BundleImportFailed  = "failed"
)

// RuntimeImport is one runtime repository, runtime rule or federation rule
// a bundle import writes: created when absent, its spec and times
// replaced when present (Replace). The object keeps the source's
// CreatedBy, CreatedAt, UpdatedBy and UpdatedAt; the write bumps the
// generation every replica polls and appends one change with the action
// ChangeImport, by Actor at Time.
//
// Invariants: Name, Actor, CreatedBy and UpdatedBy are non-empty and
// storable; Spec is a JSON object; the times are non-zero; RuleRefs and
// MemberRefs (repositories only) are non-empty storable names.
type RuntimeImport struct {
	Name string
	Spec []byte
	// RuleRefs and MemberRefs are as in RuntimeRepositoryWrite: a
	// repository naming a missing runtime rule or member fails with an
	// error wrapping ErrConflict.
	RuleRefs   []string
	MemberRefs []string
	CreatedBy  string
	CreatedAt  time.Time
	UpdatedBy  string
	UpdatedAt  time.Time
	// Replace overwrites an existing object; without it, one existing
	// fails with an error wrapping ErrConflict and nothing is written.
	Replace bool
	Actor   string
	Time    time.Time
}

// Validate checks the invariants of an import of a runtime object; what
// names the kind in errors.
func (w RuntimeImport) Validate(what string) error {
	if err := validateRuntimeWrite(what, ChangeImport, w.Name, w.Actor, w.Time, w.Spec, 1, 0); err != nil {
		return err
	}
	if w.CreatedBy == "" || w.UpdatedBy == "" || w.CreatedAt.IsZero() || w.UpdatedAt.IsZero() {
		return invalid("%s import %q: created and updated actors and times are required", what, w.Name)
	}
	fields := []string{"created by", w.CreatedBy, "updated by", w.UpdatedBy}
	for _, r := range append(append([]string{}, w.RuleRefs...), w.MemberRefs...) {
		if r == "" {
			return invalid("%s import %q: empty reference", what, w.Name)
		}
		fields = append(fields, "reference", r)
	}
	return checkStorable(what+" import", fields...)
}

// BundleImport is one run of a bundle import, as bundle_imports records
// it.
//
// Invariants: BundleID, Actor and State are non-empty and storable, State
// one of the BundleImport* states; ManifestDigest and SignatureDigest are
// non-zero; Options and Counts are JSON objects (nil is "{}");
// ProgressRecords is not negative; StartedAt is non-zero.
type BundleImport struct {
	// ID is assigned by StartBundleImport.
	ID       int64
	BundleID string
	// ManifestDigest and SignatureDigest are the blobs of the verified
	// bundle.json and bundle.sig, registered blob references (ADR 0038):
	// the writer passes the pins of their Puts.
	ManifestDigest  blob.Digest
	SignatureDigest blob.Digest
	ManifestPin     blob.PinID
	SignaturePin    blob.PinID
	// KeyID is the trusted key whose signature verified, "" for an
	// unsigned bundle.
	KeyID string
	// Options are the run's options (conflict mode, overrides), as JSON.
	Options []byte
	State   string
	// ProgressKind and ProgressRecords are the last committed position:
	// every record of kinds before ProgressKind and the first
	// ProgressRecords of it are applied.
	ProgressKind    string
	ProgressRecords int64
	// Counts are the run's counts per kind and outcome, as JSON.
	Counts     []byte
	Error      string
	StartedAt  time.Time
	FinishedAt time.Time
	Actor      string
}

// Validate checks a run's invariants: those of a new run when start, of
// an update otherwise.
func (b BundleImport) Validate(start bool) error {
	switch {
	case b.BundleID == "" || b.Actor == "":
		return invalid("bundle import: bundle id and actor are required")
	case b.State != BundleImportRunning && b.State != BundleImportDone && b.State != BundleImportFailed:
		return invalid("bundle import %q: unknown state %q", b.BundleID, b.State)
	case start && (b.ManifestDigest.IsZero() || b.SignatureDigest.IsZero()):
		return invalid("bundle import %q: manifest and signature digests are required", b.BundleID)
	case b.StartedAt.IsZero() && start:
		return invalid("bundle import %q: start time is required", b.BundleID)
	case b.ProgressRecords < 0:
		return invalid("bundle import %q: negative progress", b.BundleID)
	case !jsonObject(orEmptyObject(b.Options)) || !jsonObject(orEmptyObject(b.Counts)):
		return invalid("bundle import %q: options and counts must be JSON objects", b.BundleID)
	case strings.Contains(string(b.Options)+string(b.Counts), `\u0000`):
		return invalid("bundle import %q: options or counts contain NUL", b.BundleID)
	}
	return checkStorable("bundle import", "bundle id", b.BundleID, "actor", b.Actor, "key id", b.KeyID,
		"progress kind", b.ProgressKind, "error", b.Error)
}

// orEmptyObject returns b, or "{}" for nil.
func orEmptyObject(b []byte) []byte {
	if b == nil {
		return []byte("{}")
	}
	return b
}

// Imports holds the writes only bundle import makes (ADR 0039).
type Imports interface {
	// ImportHostedClaim records c (with its own ClaimedAt and ClaimedBy)
	// unless the name is claimed in the repository already, and reports
	// whether it did. An existing claim is kept as it is: a claim's only
	// fact is that the name is claimed.
	ImportHostedClaim(ctx context.Context, c HostedClaim) (created bool, err error)
	// ReplaceHostedClaim records c as ImportHostedClaim does and, when
	// the name is claimed already with another ClaimedAt or ClaimedBy,
	// writes c's over them. It reports which it did; neither for a claim
	// that is c already. It is for the claim of an oci image name that
	// the target's own writes made from content, with the content's
	// writer and time, before the source's claim record arrived (ADR
	// 0041 and 0045, as amended): the name is claimed either way, and
	// the record says by whom and when.
	ReplaceHostedClaim(ctx context.Context, c HostedClaim) (created, replaced bool, err error)
	// ImportPromotion appends p, whose Origin identifies it across
	// installations, to the promotions log unless a row of that origin
	// exists, and reports whether it did. p.ID is ignored.
	ImportPromotion(ctx context.Context, p Promotion) (created bool, err error)
	// ImportRuntimeRule, ImportRuntimeRepository and ImportFederationRule
	// write w as RuntimeImport describes.
	ImportRuntimeRule(ctx context.Context, w RuntimeImport) (RuntimeRule, error)
	ImportRuntimeRepository(ctx context.Context, w RuntimeImport) (RuntimeRepository, error)
	ImportFederationRule(ctx context.Context, w RuntimeImport) (FederationRule, error)
	// StartBundleImport records a new run and returns its id. Its
	// manifest and signature digests pass the blob guard with their pins.
	StartBundleImport(ctx context.Context, b BundleImport) (int64, error)
	// UpdateBundleImport stores b's state, progress, counts, error and
	// finish time on the run b.ID (ErrNotFound for none).
	UpdateBundleImport(ctx context.Context, b BundleImport) error
	// ListBundleImports returns the runs of bundleID ("" for every
	// bundle), newest first, at most limit (DefaultAuditLimit when not
	// positive).
	// MarkImported records that an import wrote each unit at t.At:
	// the access row's imported_at, from which retention counts the
	// unit's age when later than its own time, and its last_accessed
	// (both only ever move forward). It is written whether or not
	// access tracking is on (ADR 0039).
	// With onlyMissing, a unit is marked only if it never was: a unit
	// found identical is healed, not made younger by every import.
	MarkImported(ctx context.Context, touches []AccessTouch, onlyMissing bool) error
	ListBundleImports(ctx context.Context, bundleID string, limit int) ([]BundleImport, error)
}

// ValidateImportedClaim checks c's invariants.
func ValidateImportedClaim(c HostedClaim) error {
	if c.Repo == "" || c.Name == "" || c.ClaimedBy == "" || c.ClaimedAt.IsZero() {
		return invalid("hosted claim import: repo, name, claimed by and claimed at are required")
	}
	return checkStorable("hosted claim import", "repo", c.Repo, "name", c.Name, "claimed by", c.ClaimedBy)
}

// ValidateImportedPromotion checks the invariants of a promotion log row
// ImportPromotion writes.
func ValidateImportedPromotion(p Promotion) error {
	switch {
	case p.Origin == "":
		return invalid("promotion import: origin is required")
	case p.From == "" || p.To == "" || p.Name == "" || p.Version == "" || p.Actor == "" || p.Time.IsZero():
		return invalid("promotion import %q: from, to, name, version, actor and time are required", p.Origin)
	case p.From == p.To:
		return invalid("promotion import %q: from and to are the same repository", p.Origin)
	}
	fields := []string{"origin", p.Origin, "from", p.From, "to", p.To, "name", p.Name, "version", p.Version, "actor", p.Actor}
	for _, f := range p.Files {
		if f.Digest.IsZero() || f.Size < 0 {
			return invalid("promotion import %q: file %q needs a digest and a size that is not negative", p.Origin, f.Path)
		}
		fields = append(fields, "file path", f.Path)
	}
	return checkStorable("promotion import", fields...)
}

// importJSON returns a run's counts or options as stored: "{}" for nil.
func importJSON(b []byte) json.RawMessage { return orEmptyObject(b) }

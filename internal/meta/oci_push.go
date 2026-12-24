package meta

import (
	"context"
	"fmt"
	"path"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The write side of oci repositories (M3-OCI-2): blob upload sessions,
// deletion and the referrers API. See OCI for the storage model.

// ErrOCIReferenced is wrapped by the error from DeleteOCIManifest and
// DeleteOCIBlobLink when a manifest of the same image still references
// what would be deleted.
var ErrOCIReferenced = fmt.Errorf("%w: oci content is referenced", ErrConflict)

// OCIReferencedError is the error, wrapping ErrOCIReferenced, naming a
// manifest that references the content a delete would remove.
type OCIReferencedError struct {
	Repo, Name string
	// Digest is the content the delete would remove; By references it.
	Digest, By blob.Digest
}

func (e *OCIReferencedError) Error() string {
	return fmt.Sprintf("oci repository %s: image %q: %s is referenced by manifest %s", e.Repo, e.Name, e.Digest, e.By)
}

// Unwrap makes the error match ErrOCIReferenced (and so ErrConflict).
func (e *OCIReferencedError) Unwrap() error { return ErrOCIReferenced }

// OCITagImmutableError is the error, wrapping ErrConflict, from
// DeleteOCIManifest when a tag pointing at the manifest is immutable.
type OCITagImmutableError struct {
	Repo, Name, Tag string
}

func (e *OCITagImmutableError) Error() string {
	return fmt.Sprintf("oci repository %s: tag %s:%s is immutable", e.Repo, e.Name, e.Tag)
}

// Unwrap makes the error match ErrConflict.
func (e *OCITagImmutableError) Unwrap() error { return ErrConflict }

// OCIUploadOffsetError is the error, wrapping ErrConflict, from
// AppendOCIUpload when the session has received a different number of
// bytes than the chunk starts at: a chunk sent out of order, or again.
type OCIUploadOffsetError struct {
	ID string
	// Size is the number of bytes the session holds.
	Size int64
}

func (e *OCIUploadOffsetError) Error() string {
	return fmt.Sprintf("oci upload %s holds %d bytes", e.ID, e.Size)
}

// Unwrap makes the error match ErrConflict.
func (e *OCIUploadOffsetError) Unwrap() error { return ErrConflict }

// ErrOCIUploadClaimed is wrapped by the error from AppendOCIUpload,
// ClaimOCIUpload and DeleteOCIUpload when another request holds a claim on
// the session: its final PUT is assembling the blob.
var ErrOCIUploadClaimed = fmt.Errorf("%w: oci upload is being completed", ErrConflict)

// ErrOCIUploadLimit is wrapped by the error from CreateOCIUpload when the
// principal already has the most open sessions allowed.
var ErrOCIUploadLimit = fmt.Errorf("%w: too many open oci uploads", ErrConflict)

// MatchOCITag reports whether tag matches one of patterns (path.Match
// syntax): the test of config.OCISettings.ImmutableTags.
func MatchOCITag(patterns []string, tag string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, tag); ok {
			return true
		}
	}
	return false
}

// OCIUpload is one blob upload session of an oci repository: the bytes
// received so far, as an ordered list of chunks each stored as a blob of
// its own.
//
// Invariants: ID, Repo, Name and CreatedBy are non-empty and storable;
// Size is not negative; no chunk is zero; CreatedAt and ExpiresAt are
// non-zero.
type OCIUpload struct {
	ID         string
	Repo, Name string
	// Size is the number of bytes received: the sum of the chunks' sizes.
	Size   int64
	Chunks []blob.Digest
	// CreatedBy is the principal that started the session; only it may
	// continue it.
	CreatedBy string
	CreatedAt time.Time
	// ExpiresAt is when an idle session is forgotten. Each append moves
	// it, and a claim moves it to the claim's end when that is later.
	ExpiresAt time.Time
	// ClaimedUntil, when after the current time, is when the claim of the
	// final PUT completing the session lapses (ClaimOCIUpload). Zero: never
	// claimed, or released. CreateOCIUpload ignores it.
	ClaimedUntil time.Time
}

// Normalize truncates u's times as the stores keep them and checks the
// invariants. It returns an error wrapping ErrInvalid.
func (u OCIUpload) Normalize() (OCIUpload, error) {
	switch {
	case u.ID == "" || u.Repo == "" || u.Name == "" || u.CreatedBy == "":
		return u, invalid("oci upload: id, repo, name and creator are required")
	case u.Size < 0:
		return u, invalid("oci upload %s: negative size %d", u.ID, u.Size)
	case u.CreatedAt.IsZero() || u.ExpiresAt.IsZero():
		return u, invalid("oci upload %s: creation and expiry times are required", u.ID)
	}
	for _, c := range u.Chunks {
		if c.IsZero() {
			return u, invalid("oci upload %s: zero chunk digest", u.ID)
		}
	}
	u.CreatedAt, u.ExpiresAt, u.ClaimedUntil = toDB(u.CreatedAt), toDB(u.ExpiresAt), time.Time{}
	return u, checkStorable("oci upload", "id", u.ID, "repo", u.Repo, "name", u.Name, "creator", u.CreatedBy)
}

// OCIUploadAppend appends one chunk to a session.
//
// Invariants: ID is non-empty; Offset and Size are not negative; Chunk is
// non-zero; ExpiresAt and Now are non-zero.
type OCIUploadAppend struct {
	ID string
	// Offset is where the chunk starts: the session must hold exactly
	// that many bytes.
	Offset int64
	Chunk  blob.Digest
	Size   int64
	// ExpiresAt is the session's new expiry.
	ExpiresAt time.Time
	// Now decides whether the session has expired.
	Now time.Time
	// Pin is the writer's own pin of the chunk's blob (ADR 0038); zero
	// claims an existing reference.
	Pin blob.PinID
}

func (a OCIUploadAppend) validate() error {
	switch {
	case a.ID == "":
		return invalid("oci upload append: id is required")
	case a.Offset < 0 || a.Size < 0:
		return invalid("oci upload append %s: negative offset or size", a.ID)
	case a.Chunk.IsZero():
		return invalid("oci upload append %s: chunk digest is required", a.ID)
	case a.ExpiresAt.IsZero() || a.Now.IsZero():
		return invalid("oci upload append %s: expiry and current times are required", a.ID)
	}
	return nil
}

// OCIUploadClaim claims a session for the final PUT completing it.
//
// Invariants: ID and Token are non-empty and storable; Until is after Now.
type OCIUploadClaim struct {
	ID string
	// Token identifies the claim: ReleaseOCIUpload and DeleteOCIUpload act
	// only for the request holding it.
	Token string
	// Until is when the claim lapses, so a replica that dies holding it
	// does not block the session past then.
	Until time.Time
	// Now decides whether the session has expired and whether an earlier
	// claim has lapsed.
	Now time.Time
}

func (c OCIUploadClaim) validate() error {
	switch {
	case c.ID == "" || c.Token == "":
		return invalid("oci upload claim: id and token are required")
	case c.Now.IsZero() || !c.Until.After(c.Now):
		return invalid("oci upload claim %s: the claim must end after now", c.ID)
	}
	return checkStorable("oci upload claim", "token", c.Token)
}

// OCIManifestDelete deletes one manifest of an image, the tags pointing at
// it and its references.
//
// Invariants: Repo and Name are non-empty; Digest is non-zero.
type OCIManifestDelete struct {
	Repo, Name string
	Digest     blob.Digest
	// Immutable are tag patterns (MatchOCITag): a matching tag pointing at
	// the manifest fails the delete with an *OCITagImmutableError.
	Immutable []string
}

// OCIReferrerFilter selects the referrers of a manifest for
// ListOCIReferrers.
type OCIReferrerFilter struct {
	// Repo, Name and Subject are required.
	Repo, Name string
	Subject    blob.Digest
	// ArtifactType, when set, keeps only referrers of that artifact type.
	ArtifactType string
	// After, when non-zero, keeps only referrers whose digest sorts after
	// it (bytewise): the next page of a listing that ended there.
	After blob.Digest
	// Limit caps the number of referrers returned. Zero or negative means
	// DefaultPackageLimit.
	Limit int
}

// OCIWrites is the write side of OCI.
type OCIWrites interface {
	// CreateOCIUpload records a new session, failing with an error
	// wrapping ErrExists when its ID is taken. When maxOpen is positive and
	// u.CreatedBy already has that many sessions that have not expired by
	// u.CreatedAt, it fails with an error wrapping ErrOCIUploadLimit. The
	// count and the insert are not one atomic step on every store, so
	// concurrent creates may overshoot maxOpen by a few.
	CreateOCIUpload(ctx context.Context, u OCIUpload, maxOpen int) error
	// ClaimOCIName claims c.Name in c.Repo for c.ClaimedBy at c.ClaimedAt
	// unless the name is claimed, and writes nothing else: what a
	// monolithic upload does before it reads its body, which opens no
	// session to hold the name (ADR 0041, as amended). c has
	// ImportHostedClaim's invariants. Like every oci write that claims,
	// it reports the claim it inserts (ReportClaimInserted). It takes no
	// lock on a claim that exists, so a release may follow it at once;
	// the write that then makes the name exist claims it again.
	ClaimOCIName(ctx context.Context, c HostedClaim) error
	// GetOCIUpload returns session id unless it expired before now, or an
	// error wrapping ErrNotFound. A claimed session comes with its
	// ClaimedUntil.
	GetOCIUpload(ctx context.Context, id string, now time.Time) (OCIUpload, error)
	// AppendOCIUpload appends a chunk to a session that has not expired,
	// is not claimed and holds exactly a.Offset bytes, and returns the
	// session after it. A session holding a different number fails with
	// an *OCIUploadOffsetError, a claimed one with an error wrapping
	// ErrOCIUploadClaimed, and an unknown or expired one with an error
	// wrapping ErrNotFound. The check and the append are one atomic step,
	// so of two appends at one offset exactly one succeeds.
	AppendOCIUpload(ctx context.Context, a OCIUploadAppend) (OCIUpload, error)
	// ClaimOCIUpload claims session c.ID for c.Token until c.Until and
	// returns it, so that one request completes it: of two claims of one
	// session exactly one succeeds until the first lapses or is released.
	// The session stays stored (its chunks referenced) until
	// DeleteOCIUpload. It fails with an error wrapping ErrNotFound when the
	// session does not exist or expired before c.Now, and one wrapping
	// ErrOCIUploadClaimed when another claim has not lapsed by c.Now.
	ClaimOCIUpload(ctx context.Context, c OCIUploadClaim) (OCIUpload, error)
	// ReleaseOCIUpload ends claim token of session id, so the client can
	// retry the final PUT. A session no longer claimed by token is left as
	// it is, without an error.
	ReleaseOCIUpload(ctx context.Context, id, token string) error
	// DeleteOCIUpload deletes session id. With a token it deletes the
	// session only while that claim holds it (the final PUT, done); with
	// "" only a session that has not expired by now and is not claimed (a
	// client's cancel). It fails with an error wrapping ErrNotFound when
	// there is no such session (or token does not hold it), and, without a
	// token, one wrapping ErrOCIUploadClaimed when a claim holds it.
	DeleteOCIUpload(ctx context.Context, id, token string, now time.Time) error
	// DeleteExpiredOCIUploads deletes the sessions that expired before now
	// and returns how many. A claim keeps its session from expiring before
	// the claim ends, and a session whose claim is live is never deleted:
	// a final PUT may be reading its chunks (ADR 0038).
	DeleteExpiredOCIUploads(ctx context.Context, now time.Time) (int, error)
	// DeleteOCIManifest deletes the manifest d.Digest of image d.Name, the
	// tags pointing at it and its references, and returns the deleted
	// tags in byte order. It fails, deleting nothing, with an error
	// wrapping ErrNotFound when the image holds no such manifest, an
	// *OCIReferencedError when an index of the image references it, or an
	// *OCITagImmutableError when an immutable tag points at it. Manifests
	// whose subject it is are kept: the referrers API reports them still.
	DeleteOCIManifest(ctx context.Context, d OCIManifestDelete) ([]string, error)
	// DeleteOCITag deletes a tag and returns the manifest it pointed at, or
	// an error wrapping ErrNotFound.
	DeleteOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error)
	// DeleteOCIBlobLink unlinks blob d from image name, failing with an
	// error wrapping ErrNotFound when it is not linked or an
	// *OCIReferencedError when a manifest of the image references it. The
	// blob stays in the blob store for garbage collection.
	DeleteOCIBlobLink(ctx context.Context, repo, name string, d blob.Digest) error
	// ListOCIReferrers returns the manifests of image f.Name whose subject
	// is f.Subject, ordered by digest, starting after f.After. A subject without referrers (or
	// unknown) returns an empty slice and no error.
	ListOCIReferrers(ctx context.Context, f OCIReferrerFilter) ([]OCIManifest, error)
}

// errOCIUploadNotFound returns the ErrNotFound error of session id.
func errOCIUploadNotFound(id string) error {
	return fmt.Errorf("meta: oci upload %q: %w", id, ErrNotFound)
}

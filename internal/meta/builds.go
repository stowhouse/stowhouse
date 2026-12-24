package meta

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"
)

// Build records (ADR 0112) say which hosted artifacts one run of a CI job
// published. A record is written once, pins every artifact by the digests
// stored at that moment, and outlives what it names.

// Audit actions of build records, one event for each artifact in its
// repository.
const (
	ActionBuildRecord = "build_record"
	ActionBuildDelete = "build_delete"
)

// Bounds on one build record.
const (
	MaxBuildArtifacts = 500
	MaxBuildFiles     = 5000
)

// States of a recorded artifact against what its repository holds now.
const (
	// BuildArtifactPresent: exactly what was recorded.
	BuildArtifactPresent = "present"
	// BuildArtifactChanged: the version or file, with other files or bytes.
	BuildArtifactChanged = "changed"
	// BuildArtifactGone: nothing.
	BuildArtifactGone = "gone"
)

// Errors of build records.
var (
	// ErrBuildClaimed is wrapped by the error from PutBuild when the build
	// name belongs to another package than the caller thinks. It wraps
	// ErrConflict.
	ErrBuildClaimed = fmt.Errorf("%w: the build name belongs to another package", ErrConflict)
	// ErrBuildArtifactChanged is wrapped by the error from PutBuild when an
	// artifact is not the one the caller expects, or changed meanwhile. It
	// wraps ErrConflict.
	ErrBuildArtifactChanged = fmt.Errorf("%w: the artifact has other bytes than expected", ErrConflict)
)

// BuildArtifactError is an error from PutBuild about one artifact.
type BuildArtifactError struct {
	// Index is its place in the Build given.
	Index int
	Err   error
}

func (e *BuildArtifactError) Error() string { return fmt.Sprintf("artifact %d: %v", e.Index, e.Err) }

// Unwrap returns the error.
func (e *BuildArtifactError) Unwrap() error { return e.Err }

// BuildArtifact is one hosted artifact of a build, or of a release (Release).
//
// Invariants: Repo, Ecosystem and Name are non-empty; strings are storable;
// Tag is set only with ecosystem oci.
type BuildArtifact struct {
	Repo, Ecosystem string
	// Name is the package as the hosted store keys it, or the path of a
	// generic repository's file.
	Name string
	// Version is the version as the store keys it, "" for a generic file, or
	// "sha256:<hex>" for an image.
	Version string
	// Tag is the tag an image was recorded by, or "".
	Tag string
	// Files are what the version held when it was recorded, by path; none
	// for an image, whose Version says it. For PutBuild, files given are
	// expected to be exactly those stored, sizes left out; ListBuilds leaves
	// them out.
	Files []PromotedFile
	// State is one of the BuildArtifact constants, from GetBuild only.
	State string
}

// Compare orders artifacts as a record lists them.
func (a BuildArtifact) Compare(b BuildArtifact) int {
	return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Tag, b.Tag))
}

// Build is one build record.
//
// Invariants: Name, Number and CreatedBy are non-empty; strings are storable;
// CreatedAt is non-zero; there are 1 to MaxBuildArtifacts Artifacts.
type Build struct {
	// ID is assigned by PutBuild. A higher one was recorded later.
	ID           int64
	Name, Number string
	// StartedAt is when the CI run began, as it says, or zero.
	StartedAt time.Time
	// URL leads to the CI run and Revision names the commit built; either
	// may be "".
	URL, Revision string
	// Artifacts are in Compare's order.
	Artifacts []BuildArtifact
	CreatedAt time.Time
	CreatedBy string
	// Matched are the repositories in which the artifact that
	// BuildFilter.Unit asks for was recorded, sorted; from ListBuilds only.
	Matched []string
}

// BuildClaim says whose a build name is: whoever may publish package Package
// (a path, in a generic repository) to Repo.
type BuildClaim struct{ Repo, Package string }

// BuildUnit names one artifact: Version is "" for a generic file and
// "sha256:<hex>" for an image.
type BuildUnit struct {
	Repo, Ecosystem, Name, Version string
	// Files are what Repo holds for it now. In BuildFilter they also match
	// the same files recorded in another repository: a promoted copy came
	// from the build that made its source.
	Files []PromotedFile
}

// BuildFilter selects builds. Zero fields do not filter.
type BuildFilter struct {
	Name string
	// Unit returns only builds that recorded this artifact in Unit.Repo, or
	// the same content under the same name and version anywhere.
	Unit *BuildUnit
	// BeforeID returns only builds with a smaller ID: the cursor.
	BeforeID int64
	// Readable, unless nil, returns only builds with an artifact (with Unit,
	// a matching one) in one of these repositories; empty, none.
	Readable []string
	// Limit caps the number returned; zero or negative means
	// DefaultAuditLimit.
	Limit int
}

// Builds stores build records.
type Builds interface {
	// BuildNameClaim returns whose the build name is; an error wrapping
	// ErrNotFound when it has no build.
	BuildNameClaim(ctx context.Context, name string) (BuildClaim, error)
	// PutBuild records b and returns it as stored, with created true. claim
	// is whose the caller found the name to be, or for a new name is to
	// make it; when it is another's by now, the error wraps ErrBuildClaimed.
	//
	// When (Name, Number) is recorded already, that record is returned as
	// GetBuild does with created false, and nothing is checked or written.
	// Otherwise every artifact must be stored: its files are read, with the
	// rows locked, into the record. An artifact's Version "" with a Tag is
	// the image the tag names. A *BuildArtifactError names an artifact that
	// is not there (ErrNotFound) or not the one expected
	// (ErrBuildArtifactChanged). More than MaxBuildFiles files are an
	// ErrInvalid.
	PutBuild(ctx context.Context, b Build, claim BuildClaim) (stored Build, created bool, err error)
	// GetBuild returns a build, each artifact with its State; an error
	// wrapping ErrNotFound when there is none.
	GetBuild(ctx context.Context, name, number string) (Build, error)
	// ListBuilds returns the builds f selects, the latest recorded first;
	// empty, not nil, when there are none.
	ListBuilds(ctx context.Context, f BuildFilter) ([]Build, error)
	// DeleteBuild removes a record and, with the last one of a name, the
	// name's claim. What was built stays.
	DeleteBuild(ctx context.Context, name, number string) error
	// RecentBuildUnits returns what the last builds of each build name
	// recorded in repo, sorted by name and version, without Files.
	RecentBuildUnits(ctx context.Context, repo string, last int) ([]BuildUnit, error)
}

// Normalize checks b's invariants and returns it as stores keep it, or an
// error wrapping ErrInvalid. Stores call it; callers need not.
func (b Build) Normalize() (Build, error) {
	switch {
	case b.Name == "" || b.Number == "" || b.CreatedBy == "" || b.CreatedAt.IsZero():
		return b, invalid("build: name, number, creator and time are required")
	case len(b.Artifacts) == 0 || len(b.Artifacts) > MaxBuildArtifacts:
		return b, invalid("build %q %q: %d artifacts, and 1 to %d are taken", b.Name, b.Number, len(b.Artifacts), MaxBuildArtifacts)
	}
	if err := checkStorable("build", "name", b.Name, "number", b.Number, "url", b.URL, "revision", b.Revision, "creator", b.CreatedBy); err != nil {
		return b, err
	}
	if err := validateArtifacts(b.Artifacts); err != nil {
		return b, err
	}
	b.CreatedAt = toDB(b.CreatedAt)
	if !b.StartedAt.IsZero() {
		b.StartedAt = toDB(b.StartedAt)
	}
	return b, nil
}

func validateArtifacts(as []BuildArtifact) error {
	for i, a := range as {
		if a.Repo == "" || a.Ecosystem == "" || a.Name == "" || a.Tag != "" && a.Ecosystem != "oci" {
			return &BuildArtifactError{i, invalid("repository, format and name are required, and only an image has a tag")}
		}
		if err := checkStorable("artifact", "repository", a.Repo, "format", a.Ecosystem, "name", a.Name, "version", a.Version, "tag", a.Tag); err != nil {
			return &BuildArtifactError{i, err}
		}
	}
	return nil
}

// SetStored fills artifact a of a build being recorded with what the
// repository holds for it, and refuses what is not expected. Stores call it
// with the rows locked.
func (a BuildArtifact) SetStored(files []PromotedFile) (BuildArtifact, error) {
	if len(a.Files) > 0 && !slices.EqualFunc(a.Files, files, func(want, got PromotedFile) bool {
		return want.Path == got.Path && want.Digest == got.Digest
	}) {
		return a, ErrBuildArtifactChanged
	}
	a.Files = files
	return a, nil
}

// PromotedFiles returns files as a record of them, in their order.
func PromotedFiles(files []HostedFile) []PromotedFile {
	out := make([]PromotedFile, len(files))
	for i, f := range files {
		out[i] = PromotedFile{Path: f.Path, Digest: f.Digest, Size: f.Size}
	}
	return out
}

// CheckBuildFiles refuses a build whose artifacts have more than
// MaxBuildFiles files, and one that lists an artifact twice; an image may be
// there by several tags. It leaves the artifacts in Compare's order.
func (b Build) CheckBuildFiles() error { return checkArtifactFiles(b.Artifacts, MaxBuildFiles) }

func checkArtifactFiles(as []BuildArtifact, limit int) error {
	n := 0
	slices.SortFunc(as, BuildArtifact.Compare)
	for i, a := range as {
		n += len(a.Files)
		if i > 0 && a.Compare(as[i-1]) == 0 {
			return invalid("%s %s of repository %s is listed twice", a.Name, a.Version, a.Repo)
		}
	}
	if n > limit {
		return invalid("the artifacts have %d files together, and at most %d are taken", n, limit)
	}
	return nil
}

func errBuildNotFound(name, number string) error {
	return fmt.Errorf("meta: build %q %q: %w", name, number, ErrNotFound)
}

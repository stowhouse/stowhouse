package meta

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// A release (ADR 0127) is a named set of hosted versions, pinned by the
// digests stored when it was made and never changed after. Its versions are
// promoted together, in one transaction.

// Audit actions of releases, one event in each repository concerned. Their
// Coordinates are {Ecosystem: AuditEcosystemRelease, Name, Version}.
const (
	ActionReleaseCreate   = "release_create"
	ActionReleasePromote  = "release_promote"
	AuditEcosystemRelease = "release"
)

// Bounds on one release.
const (
	MaxReleaseEntries = 100
	MaxReleaseFiles   = 2000
	// MaxReleaseBlobs is how many different blobs PromoteRelease copies
	// references to: each is an advisory lock of its transaction, and
	// Postgres has room for max_locks_per_transaction (64) times
	// max_connections of them.
	MaxReleaseBlobs = 2000
	// maxReleasePromotions is how many promotions of a release GetRelease
	// returns, the latest.
	maxReleasePromotions = 100
)

// ErrReleaseClaimed is wrapped by the error from PutRelease when the release
// name belongs to another package than the caller thinks. It wraps
// ErrConflict.
var ErrReleaseClaimed = fmt.Errorf("%w: the release name belongs to another package", ErrConflict)

// Release is one release.
//
// Invariants: Name, Version and CreatedBy are non-empty; strings are storable;
// CreatedAt is non-zero; there are 1 to MaxReleaseEntries Entries.
type Release struct {
	// ID is assigned by PutRelease. A higher one was made later.
	ID            int64
	Name, Version string
	// Entries are in BuildArtifact.Compare's order. Every one but an image,
	// whose Version is its digest, has Files.
	Entries   []BuildArtifact
	CreatedAt time.Time
	CreatedBy string
	// Manifest and Signatures are what SealRelease returned; Signatures is
	// nil for a release that was not signed. ListReleases leaves both out.
	Manifest, Signatures []byte
	// Promotions are the latest promotions of the release, the last one
	// first; from GetRelease only.
	Promotions []ReleasePromoted
}

// ReleasePromoted is one promotion of a release.
type ReleasePromoted struct {
	ID    int64
	Time  time.Time
	Actor string
	// Targets say of each of the release's Entries where it went.
	Targets []ReleaseTarget
}

// ReleaseTarget is where a promotion took one entry.
type ReleaseTarget struct {
	To string `json:"to"`
	// PromotionID is the row of the promotions log, or 0 for an entry that To
	// held already.
	PromotionID int64 `json:"promotion_id,omitempty"`
}

// SealRelease writes the manifest of r, whose Entries are as stored, and signs
// it. installID is the installation's. It is called in the transaction, and
// again when that is retried.
type SealRelease func(r Release, installID string) (manifest, signatures []byte, err error)

// ReleaseFilter selects releases. Zero fields do not filter.
type ReleaseFilter struct {
	Name string
	// BeforeID returns only releases with a smaller ID: the cursor.
	BeforeID int64
	// Readable, unless nil, returns only releases with an entry in one of
	// these repositories; empty, none.
	Readable []string
	// Limit caps the number returned; zero or negative means
	// DefaultAuditLimit.
	Limit int
}

// ReleaseUnit is the promotion of one entry: exactly one field is set. It is
// a copy out of a hosted repository, never a Move, a copy out of a Cache or
// one of dist-tags.
type ReleaseUnit struct {
	Hosted *HostedPromotion
	File   *FilePromotion
	OCI    *OCIPromotion
}

// key says where the unit writes: the order PromoteRelease locks in.
func (u ReleaseUnit) key() (from, to, name, version string) {
	switch {
	case u.Hosted != nil:
		return u.Hosted.From, u.Hosted.To, u.Hosted.Name, u.Hosted.Version
	case u.File != nil:
		return u.File.From, u.File.To, u.File.ToPath, ""
	}
	return u.OCI.From, u.OCI.To, u.OCI.Name, u.OCI.Version
}

// To is the repository the unit writes to.
func (u ReleaseUnit) To() string {
	_, to, _, _ := u.key()
	return to
}

// ReleasePromotion promotes the release ReleaseID, for PromoteRelease.
type ReleasePromotion struct {
	ReleaseID int64
	// Units are the promotions of the release's Entries, in their order.
	Units []ReleaseUnit
	Actor string
	Time  time.Time
}

// ReleaseUnitError is an error from PromoteRelease about one unit.
type ReleaseUnitError struct {
	// Index is its place in Units.
	Index int
	Err   error
}

func (e *ReleaseUnitError) Error() string { return fmt.Sprintf("entry %d: %v", e.Index, e.Err) }

// Unwrap returns the error.
func (e *ReleaseUnitError) Unwrap() error { return e.Err }

// ReleaseUnitResult is what PromoteRelease did for one unit.
type ReleaseUnitResult struct {
	// Promotion is the log row written; zero for a unit whose target held
	// the same content already (Unchanged).
	Promotion Promotion
	Unchanged bool
}

// ReleasePromoteResult is what PromoteRelease did.
type ReleasePromoteResult struct {
	// Units are in the order of ReleasePromotion.Units.
	Units []ReleaseUnitResult
	// Record is the row written for the promotion; its ID is 0 when none
	// was: every unit was Unchanged, and a promotion of the release to the
	// same targets is recorded already.
	Record ReleasePromoted
}

// Releases stores releases.
type Releases interface {
	// ReleaseNameClaim returns whose the release name is; an error wrapping
	// ErrNotFound when it has no release.
	ReleaseNameClaim(ctx context.Context, name string) (BuildClaim, error)
	// PutRelease stores r and returns it as GetRelease does, with created
	// true. claim and the errors are as for PutBuild. When (Name, Version) is
	// there already, that release is returned with created false, and nothing
	// is checked or written. An entry without a file is an ErrInvalid: there
	// would be nothing to pin.
	PutRelease(ctx context.Context, r Release, claim BuildClaim, seal SealRelease) (stored Release, created bool, err error)
	// GetRelease returns a release, each entry with its State; an error
	// wrapping ErrNotFound when there is none.
	GetRelease(ctx context.Context, name, version string) (Release, error)
	// ListReleases returns the releases f selects, the latest first; empty,
	// not nil, when there are none.
	ListReleases(ctx context.Context, f ReleaseFilter) ([]Release, error)
	// PromoteRelease carries out every unit of p, as PromoteHosted,
	// PromoteHostedFile and PromoteOCI each would, with a row for the whole:
	// all in one transaction, or none of it. All sources and targets are
	// locked and compared with what was judged before anything is written,
	// so no unit is refused for what another one of p writes, and each quota
	// counts them together. A unit whose target holds the same content
	// already is left as it is, whatever its Redeploy.
	//
	// An error about one unit is a *ReleaseUnitError around that method's. A
	// unit that does not copy what the release pins is an ErrInvalid. A
	// release that is not there is an ErrNotFound.
	// More than MaxReleaseBlobs different blobs are an ErrInvalid.
	PromoteRelease(ctx context.Context, p ReleasePromotion) (ReleasePromoteResult, error)
}

// Normalize checks r's invariants and returns it as stores keep it, or an
// error wrapping ErrInvalid. Stores call it; callers need not.
func (r Release) Normalize() (Release, error) {
	switch {
	case r.Name == "" || r.Version == "" || r.CreatedBy == "" || r.CreatedAt.IsZero():
		return r, invalid("release: name, version, creator and time are required")
	case len(r.Entries) == 0 || len(r.Entries) > MaxReleaseEntries:
		return r, invalid("release %q %q: %d entries, and 1 to %d are taken", r.Name, r.Version, len(r.Entries), MaxReleaseEntries)
	}
	if err := checkStorable("release", "name", r.Name, "version", r.Version, "creator", r.CreatedBy); err != nil {
		return r, err
	}
	if err := validateArtifacts(r.Entries); err != nil {
		return r, err
	}
	r.CreatedAt = toDB(r.CreatedAt)
	return r, nil
}

// CheckReleaseEntries refuses, once their files are set, entries that are too
// many files, listed twice, or without a file. It leaves them in Compare's
// order.
func CheckReleaseEntries(as []BuildArtifact) error {
	if err := checkArtifactFiles(as, MaxReleaseFiles); err != nil {
		return err
	}
	for _, a := range as {
		if a.Ecosystem != "oci" && len(a.Files) == 0 {
			return invalid("%s %s of repository %s has no files, so there is nothing to pin", a.Name, a.Version, a.Repo)
		}
	}
	return nil
}

// Normalize checks p and each unit, and returns it as stores carry it out.
// order is the order to lock and write the units in: by target, name and
// version, as other writers of several rows take theirs. Stores call it;
// callers need not.
func (p ReleasePromotion) Normalize() (out ReleasePromotion, order []int, err error) {
	switch {
	case p.ReleaseID == 0 || p.Actor == "" || p.Time.IsZero():
		return p, nil, invalid("release promotion: release, actor and time are required")
	case len(p.Units) == 0 || len(p.Units) > MaxReleaseEntries:
		return p, nil, invalid("release promotion: %d units, and 1 to %d are taken", len(p.Units), MaxReleaseEntries)
	}
	if err := checkStorable("release promotion", "actor", p.Actor); err != nil {
		return p, nil, err
	}
	units := make([]ReleaseUnit, len(p.Units))
	blobs := map[blob.Digest]bool{}
	for i, u := range p.Units {
		var err error
		n := 0
		if u.Hosted != nil {
			n++
			var h HostedPromotion
			if h, err = u.Hosted.Normalize(); err == nil && (h.Move || h.Cache != nil || h.CopyDistTags) {
				err = invalid("a release copies versions out of hosted repositories, without dist-tags")
			}
			units[i].Hosted = &h
		}
		if u.File != nil {
			n++
			var f FilePromotion
			if f, err = u.File.Normalize(); err == nil && f.Move {
				err = invalid("a release copies files")
			}
			units[i].File = &f
		}
		if u.OCI != nil {
			n++
			var o OCIPromotion
			if o, err = u.OCI.Normalize(); err == nil && o.Cache != nil {
				err = invalid("a release copies images out of hosted repositories")
			}
			units[i].OCI = &o
		}
		switch {
		case n != 1:
			return p, nil, &ReleaseUnitError{i, invalid("exactly one kind of promotion is required")}
		case err != nil:
			return p, nil, &ReleaseUnitError{i, err}
		}
		for _, d := range units[i].digests() {
			blobs[d] = true
		}
		order = append(order, i)
	}
	if len(blobs) > MaxReleaseBlobs {
		return p, nil, invalid("the release has %d different files and image layers, and at most %d are promoted together", len(blobs), MaxReleaseBlobs)
	}
	slices.SortStableFunc(order, func(i, j int) int {
		_, at, an, av := units[i].key()
		_, bt, bn, bv := units[j].key()
		return cmp.Or(cmp.Compare(at, bt), cmp.Compare(an, bn), cmp.Compare(av, bv))
	})
	for n := 1; n < len(order); n++ {
		i, j := order[n-1], order[n]
		af, at, an, av := units[i].key()
		bf, bt, bn, bv := units[j].key()
		if at == bt && an == bn && (av == bv || units[i].OCI != nil && af != bf) {
			return p, nil, &ReleaseUnitError{j, invalid("%s %s goes to %s twice", bn, bv, bt)}
		}
	}
	from := map[string]bool{}
	for _, u := range units {
		f, _, _, _ := u.key()
		from[f] = true
	}
	for i, u := range units {
		if from[u.To()] {
			return p, nil, &ReleaseUnitError{i, invalid("repository %s is a source and a target of one promotion", u.To())}
		}
	}
	p.Units, p.Time = units, toDB(p.Time)
	return p, order, nil
}

func (u ReleaseUnit) digests() []blob.Digest {
	switch {
	case u.Hosted != nil:
		return expectedDigests(*u.Hosted)
	case u.File != nil:
		return []blob.Digest{u.File.Expect.Digest}
	}
	return u.OCI.Digests()
}

// Digests are the different digests of what p copies.
func (p ReleasePromotion) Digests() []blob.Digest {
	seen := map[blob.Digest]bool{}
	var out []blob.Digest
	for _, u := range p.Units {
		for _, d := range u.digests() {
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

// CheckPins refuses a promotion whose units are not, one by one, copies of the
// entries of its release, by the digests pinned.
func (p ReleasePromotion) CheckPins(entries []BuildArtifact) error {
	if len(entries) != len(p.Units) {
		return invalid("release promotion: %d units for %d entries", len(p.Units), len(entries))
	}
	for i, e := range entries {
		if !p.Units[i].copies(e) {
			return &ReleaseUnitError{i, invalid("the promotion does not copy %s %s of repository %s as the release pins it", e.Name, e.Version, e.Repo)}
		}
	}
	return nil
}

func (u ReleaseUnit) copies(e BuildArtifact) bool {
	from, _, name, version := u.key()
	if from != e.Repo || name != e.Name {
		return false
	}
	switch {
	case u.Hosted != nil:
		return version == e.Version && slices.EqualFunc(u.Hosted.Expect, e.Files, func(a HostedFile, b PromotedFile) bool {
			return a.Path == b.Path && a.Digest == b.Digest
		})
	case u.File != nil:
		return e.Version == "" && u.File.Path == e.Name && len(e.Files) == 1 && e.Files[0].Digest == u.File.Expect.Digest
	}
	return slices.ContainsFunc(u.OCI.Manifests, func(m OCIPromotedManifest) bool { return OCIDigestVersion(m.Manifest.Digest) == e.Version }) &&
		(e.Tag == "" || slices.ContainsFunc(u.OCI.Tags, func(t OCIPromotedTag) bool {
			return t.Tag == e.Tag && OCIDigestVersion(t.Digest) == e.Version
		}))
}

// event is the event of the promotion p of r.
func (r Release) event(p ReleasePromotion) StoreEvent {
	e := StoreEvent{Type: EventReleasePromoted, Name: r.Name, Version: r.Version, Actor: p.Actor}
	var from []string
	for _, u := range p.Units {
		f, to, _, _ := u.key()
		e.Repos, from = append(e.Repos, to), append(from, f)
	}
	slices.Sort(e.Repos)
	slices.Sort(from)
	e.Repos = append(slices.Compact(e.Repos), slices.Compact(from)...)
	return e
}

// Record returns the row of p, which did units, without its ID.
func (p ReleasePromotion) Record(units []ReleaseUnitResult) ReleasePromoted {
	rec := ReleasePromoted{Time: p.Time, Actor: p.Actor, Targets: make([]ReleaseTarget, len(units))}
	for i, u := range units {
		rec.Targets[i] = ReleaseTarget{To: p.Units[i].To(), PromotionID: u.Promotion.ID}
	}
	return rec
}

// Recorded reports whether a promotion that did nothing new, to targets, needs
// no row: earlier ones have the same targets.
func Recorded(earlier []ReleasePromoted, targets []ReleaseTarget) bool {
	return !slices.ContainsFunc(targets, func(t ReleaseTarget) bool { return t.PromotionID != 0 }) &&
		slices.ContainsFunc(earlier, func(e ReleasePromoted) bool {
			return slices.EqualFunc(e.Targets, targets, func(a, b ReleaseTarget) bool { return a.To == b.To })
		})
}

// SameFiles reports whether the files a target holds for a version, by path,
// are those p expects of the source.
func (p HostedPromotion) SameFiles(held []HostedFile) bool {
	return len(held) > 0 && slices.EqualFunc(p.Expect, held, func(a, b HostedFile) bool {
		return a.Path == b.Path && a.Digest == b.Digest
	})
}

func decodeReleaseTargets(b []byte) ([]ReleaseTarget, error) {
	var out []ReleaseTarget
	err := json.Unmarshal(b, &out)
	return out, err
}

func errReleaseNotFound(name, version string) error {
	return fmt.Errorf("meta: release %q %q: %w", name, version, ErrNotFound)
}

// ReleaseCoordinates are the coordinates of a release in the audit log.
func ReleaseCoordinates(name, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: AuditEcosystemRelease, Name: name, Version: version}
}

package builds

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
)

// ReleaseStore is what Releases reads and writes.
type ReleaseStore = meta.Releases

// Releases makes, reads and promotes releases (ADR 0127): named sets of hosted
// versions, pinned by the digests stored when the release was made, never
// changed and never deleted, with a manifest that can be signed. The rights
// are those of builds, and a release name belongs to a package as a build name
// does. It is safe for concurrent use.
type Releases struct {
	b     *Service
	store ReleaseStore
	keys  []ed25519.PrivateKey
}

// NewReleases returns a Releases that names versions as b does and signs
// manifests with keys, which may be none.
func NewReleases(b *Service, store ReleaseStore, keys []ed25519.PrivateKey) *Releases {
	if b == nil || store == nil {
		panic("builds: NewReleases needs a Service and a store")
	}
	return &Releases{b: b, store: store, keys: keys}
}

// ReleaseDocument is what a client sends to make a release. An entry is named
// as a build's artifact is.
type ReleaseDocument struct {
	Entries []DocumentArtifact `json:"entries"`
}

// SignContext precedes a release's manifest in the bytes signed.
const SignContext = "stowhouse-release-v1\n"

// ReleaseManifestKind and ReleaseManifestVersion are the only values of these
// fields of a ReleaseManifest.
const (
	ReleaseManifestKind    = "stowhouse.release"
	ReleaseManifestVersion = 1
)

// ReleaseManifest is what is signed of a release. Its bytes are those of
// encode: they are stored, and compared at every promotion, so what encode
// makes of a release must never change.
type ReleaseManifest struct {
	Kind          string `json:"kind"`
	SchemaVersion int    `json:"schema_version"`
	// InstallationID is the installation that made the release.
	InstallationID string          `json:"installation_id"`
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	CreatedAt      time.Time       `json:"created_at"`
	CreatedBy      string          `json:"created_by"`
	Entries        []ManifestEntry `json:"entries"`
}

// ManifestEntry is one version, or one file of a generic repository.
type ManifestEntry struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	// Package and Version, or Path of a generic file. The version of an image
	// is its manifest digest.
	Package string         `json:"package,omitempty"`
	Version string         `json:"version,omitempty"`
	Tag     string         `json:"tag,omitempty"`
	Path    string         `json:"path,omitempty"`
	Files   []ManifestFile `json:"files"`
}

// ManifestFile is one file of an entry; an image has none, its Version pins
// all of it.
type ManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// newManifest is the manifest of r, whose entries are as stored.
func newManifest(r meta.Release, installID string) ReleaseManifest {
	m := ReleaseManifest{Kind: ReleaseManifestKind, SchemaVersion: ReleaseManifestVersion, InstallationID: installID, Name: r.Name, Version: r.Version,
		CreatedAt: r.CreatedAt.UTC(), CreatedBy: r.CreatedBy, Entries: make([]ManifestEntry, len(r.Entries))}
	for i, a := range r.Entries {
		e := ManifestEntry{Repository: a.Repo, Format: a.Ecosystem, Package: a.Name, Version: a.Version, Tag: a.Tag, Files: make([]ManifestFile, len(a.Files))}
		if a.Ecosystem == config.FormatGeneric {
			e.Package, e.Path = "", a.Name
		}
		for j, f := range a.Files {
			e.Files[j] = ManifestFile{Path: f.Path, SHA256: f.Digest.Hex(), Size: f.Size}
		}
		m.Entries[i] = e
	}
	return m
}

func (m ReleaseManifest) encode() ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("builds: release manifest: %w", err)
	}
	return append(b, '\n'), nil
}

// ParseReleaseManifest reads a manifest strictly.
func ParseReleaseManifest(b []byte) (ReleaseManifest, error) {
	var m ReleaseManifest
	if err := decode(b, &m); err != nil {
		return m, err
	}
	if m.Kind != ReleaseManifestKind || m.SchemaVersion != ReleaseManifestVersion {
		return m, fail(ErrInvalid, "not a release manifest of version %d", ReleaseManifestVersion)
	}
	return m, nil
}

// VerifyRelease returns the manifest in the bytes b, and the id of the trusted
// key that signed exactly these.
func VerifyRelease(b, signatures []byte, trusted []ed25519.PublicKey) (m ReleaseManifest, keyID string, err error) {
	if keyID, err = bundle.VerifyDetached(SignContext, b, signatures, trusted); err != nil {
		return m, "", err
	}
	m, err = ParseReleaseManifest(b)
	return m, keyID, err
}

func (s *Releases) seal(r meta.Release, installID string) (manifest, signatures []byte, err error) {
	if manifest, err = newManifest(r, installID).encode(); err != nil {
		return nil, nil, err
	}
	if len(s.keys) > 0 {
		signatures, err = bundle.SignDetached(SignContext, manifest, s.keys)
	}
	return manifest, signatures, err
}

func checkReleaseID(name, version string) error {
	err := checkID(name, version)
	if err == nil {
		return nil
	}
	return fail(ErrInvalid, "%s", strings.NewReplacer("the build name", "the release name", "the build number", "the release version").
		Replace(strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": ")))
}

// Create makes the release name version of what d lists. created is false for
// one that is there already with the same entries, which is returned as it is.
func (s *Releases) Create(ctx context.Context, c Caller, name, version string, d ReleaseDocument) (v ReleaseView, created bool, err error) {
	if err := checkReleaseID(name, version); err != nil {
		return v, false, err
	}
	if n := len(d.Entries); n == 0 || n > meta.MaxReleaseEntries {
		return v, false, fail(ErrInvalid, "the release has %d entries, and 1 to %d are taken", n, meta.MaxReleaseEntries)
	}
	const list = "entries"
	r := meta.Release{Name: name, Version: version, CreatedAt: s.b.o.Now(), CreatedBy: c.Principal}
	if r.Entries, err = s.b.artifacts(ctx, c, list, d.Entries); err != nil {
		return v, false, err
	}
	for i, a := range r.Entries {
		if err := promote.Promotable(a.Ecosystem, a.Version); err != nil {
			return v, false, inItem(list, i, fail(ErrInvalid, "%s", strings.TrimPrefix(err.Error(), promote.ErrInvalid.Error()+": ")))
		}
	}
	asked := slices.Clone(r.Entries) // The store sorts and completes them.
	first := meta.BuildClaim{Repo: asked[0].Repo, Package: asked[0].Name}
	var stored meta.Release
	for range maxClaimAttempts {
		var claim meta.BuildClaim
		claim, err = s.store.ReleaseNameClaim(ctx, name)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			claim = first
		case err != nil:
			return v, false, err
		case !may(c, claim.Repo, auth.ActionWrite, claim.Package):
			return v, false, fail(ErrForbidden, "the release name %s belongs to a package you may not publish; use another name", name)
		}
		stored, created, err = s.store.PutRelease(ctx, r, claim, s.seal)
		if !errors.Is(err, meta.ErrReleaseClaimed) {
			break // Else someone took the name meanwhile.
		}
	}
	var ae *meta.BuildArtifactError
	switch {
	case errors.As(err, &ae) && errors.Is(err, meta.ErrNotFound):
		return v, false, inItem(list, ae.Index, fail(ErrNotFound, "the repository does not hold it"))
	case errors.As(err, &ae) && errors.Is(err, meta.ErrConflict):
		return v, false, inItem(list, ae.Index, fail(ErrConflict, "the repository holds other bytes than the sha256 names, or it changed just now"))
	case errors.Is(err, meta.ErrInvalid):
		return v, false, fail(ErrInvalid, "%s", strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": "))
	case errors.Is(err, meta.ErrReleaseClaimed):
		return v, false, fail(ErrConflict, "the release name %s is being used by another request; retry", name)
	case err != nil:
		return v, false, err
	}
	if !created && !sameArtifacts(asked, stored.Entries) {
		return v, false, fail(ErrConflict, "release %s %s is there already, with other entries; a release does not change", name, version)
	}
	if created {
		s.audited(ctx, c, stored)
	}
	v, _ = releaseView(c, stored)
	return v, created, nil
}

// audited records that r was made, in each repository it takes versions from.
func (s *Releases) audited(ctx context.Context, c Caller, r meta.Release) {
	ctx = audit.WithOwner(ctx, c.Principal, c.OwnerUserID)
	count := map[string]int{}
	var repos []string
	for _, e := range r.Entries {
		if count[e.Repo]++; count[e.Repo] == 1 {
			repos = append(repos, e.Repo)
		}
	}
	for _, repo := range repos {
		if err := s.b.o.Audit.Activity(ctx, audit.Request{Repo: repo, ClientIP: c.ClientIP, Principal: c.Principal},
			audit.Activity{Action: meta.ActionReleaseCreate, Coordinates: meta.ReleaseCoordinates(r.Name, r.Version),
				Reason: fmt.Sprintf("made release %s %s with %d versions of this repository", r.Name, r.Version, count[repo])}); err != nil {
			s.b.o.Logger.LogAttrs(ctx, slog.LevelError, "releases: audit", slog.String("repo", repo), slog.String("release", r.Name+" "+r.Version), slog.String("error", err.Error()))
		}
	}
}

// ReleaseView is a release as one caller sees it.
type ReleaseView struct {
	meta.Release
	// Hidden is how many entries the caller may not read. They are not in
	// Entries, and CreatedBy, Manifest and Signatures are empty when there
	// are any.
	Hidden int
	// Promotions are those of the release, of which the caller sees the
	// targets it may read.
	Promotions []ReleasePromotionView
}

// ReleasePromotionView is one promotion of a release.
type ReleasePromotionView struct {
	ID   int64
	Time time.Time
	// Actor is "" when there are Hidden targets.
	Actor   string
	Targets []ReleaseTargetView
	Hidden  int
}

// ReleaseTargetView is where one entry went.
type ReleaseTargetView struct {
	Entry meta.BuildArtifact
	meta.ReleaseTarget
}

// releaseView returns r as c sees it; false when c may read none of it.
func releaseView(c Caller, r meta.Release) (ReleaseView, bool) {
	all := r.Entries
	v := ReleaseView{Release: r}
	v.Entries = readable(c, all)
	v.Hidden = len(all) - len(v.Entries)
	if v.Hidden > 0 {
		v.CreatedBy, v.Manifest, v.Signatures = "", nil, nil
	}
	for _, p := range r.Promotions {
		pv := ReleasePromotionView{ID: p.ID, Time: p.Time, Actor: p.Actor, Targets: []ReleaseTargetView{}}
		for i, t := range p.Targets {
			if i < len(all) && may(c, all[i].Repo, auth.ActionRead, all[i].Name) && may(c, t.To, auth.ActionRead, all[i].Name) {
				pv.Targets = append(pv.Targets, ReleaseTargetView{all[i], t})
			}
		}
		if pv.Hidden = len(p.Targets) - len(pv.Targets); pv.Hidden > 0 {
			pv.Actor = ""
		}
		if len(pv.Targets) > 0 {
			v.Promotions = append(v.Promotions, pv)
		}
	}
	v.Release.Promotions = nil
	return v, len(v.Entries) > 0
}

// Get returns a release with the state of every entry.
func (s *Releases) Get(ctx context.Context, c Caller, name, version string) (ReleaseView, error) {
	if err := checkReleaseID(name, version); err != nil {
		return ReleaseView{}, err
	}
	r, err := s.store.GetRelease(ctx, name, version)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return ReleaseView{}, err
	}
	v, ok := releaseView(c, r)
	if err != nil || !ok {
		return ReleaseView{}, fail(ErrNotFound, "there is no release %s %s that you may read", name, version)
	}
	return v, nil
}

// Manifest returns the exact bytes of a release's manifest and its signatures,
// nil for a release that was not signed, to a caller who may read all of it.
func (s *Releases) Manifest(ctx context.Context, c Caller, name, version string) (manifest, signatures []byte, err error) {
	v, err := s.Get(ctx, c, name, version)
	if err != nil {
		return nil, nil, err
	}
	if v.Hidden > 0 {
		return nil, nil, fail(ErrForbidden, "the release has versions you may not read, and its manifest names them")
	}
	return v.Manifest, v.Signatures, nil
}

// List returns the releases, of name unless it is "", the latest first and
// without files, states and promotions. next is the cursor (before) of the
// next page, as for Service.List.
func (s *Releases) List(ctx context.Context, c Caller, name string, before int64, limit int) (out []ReleaseView, next int64, err error) {
	if limit <= 0 {
		limit = DefaultListLimit
	}
	f := meta.ReleaseFilter{Name: name, BeforeID: before, Readable: c.Readable, Limit: min(limit, MaxListLimit)}
	out = []ReleaseView{}
	for range maxListPages {
		page, err := s.store.ListReleases(ctx, f)
		if err != nil {
			return nil, 0, err
		}
		for i, r := range page {
			v, ok := releaseView(c, r)
			if !ok {
				continue
			}
			if out = append(out, v); len(out) == f.Limit {
				if i == len(page)-1 && len(page) < f.Limit {
					return out, 0, nil
				}
				return out, r.ID, nil
			}
		}
		if len(page) < f.Limit {
			return out, 0, nil
		}
		f.BeforeID = page[len(page)-1].ID
	}
	return out, f.BeforeID, nil
}

// ReleaseRoutes says where the versions of each of a release's repositories
// go. Every one must be named: a release is promoted whole.
type ReleaseRoutes struct {
	Promotions []Route `json:"promotions"`
}

// Promote promotes every version of a release, or none
// (promote.PromoteRelease). The error of a version that was refused is package
// promote's, and the outcomes then say what stands in the way; with an error
// of this package there are none. id is the promotion's, or 0.
func (s *Releases) Promote(ctx context.Context, c Caller, name, version string, p ReleaseRoutes) (out []Promoted, id int64, err error) {
	v, err := s.Get(ctx, c, name, version)
	if err != nil {
		return nil, 0, err
	}
	if v.Hidden > 0 {
		return nil, 0, fail(ErrForbidden, "the release has versions you may not read, so you cannot promote it")
	}
	if err := sealed(v.Release); err != nil {
		return nil, 0, err
	}
	items, err := s.b.route(c, "release", v.Entries, Promotion{Promotions: p.Promotions})
	if err != nil {
		return nil, 0, err
	}
	for _, r := range p.Promotions {
		if slices.ContainsFunc(p.Promotions, func(o Route) bool { return o.From == r.To }) {
			return nil, 0, fail(ErrInvalid, "repository %s is both a source and a target", r.To)
		}
	}
	outcomes, rec, err := s.b.o.Promote.PromoteRelease(ctx, c, promote.ReleaseRequest{ID: v.ID, Name: name, Version: version, Items: items})
	out = make([]Promoted, len(items))
	for i := range items {
		out[i] = Promoted{items[i], outcomes[i]}
	}
	return out, rec.ID, err
}

// sealed checks that the entries r has in the database are those of its
// manifest, which is what was signed.
func sealed(r meta.Release) error {
	m, err := ParseReleaseManifest(r.Manifest)
	if err != nil {
		return fmt.Errorf("builds: the stored manifest of release %s %s: %w", r.Name, r.Version, errors.New(err.Error()))
	}
	b, err := newManifest(r, m.InstallationID).encode()
	if err != nil {
		return err
	}
	if !bytes.Equal(b, r.Manifest) {
		return fail(ErrConflict, "what the database has of release %s %s is not what its manifest says; it is not promoted", r.Name, r.Version)
	}
	return nil
}

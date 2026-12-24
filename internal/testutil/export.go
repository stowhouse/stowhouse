package testutil

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// ExportSnapshot implements meta.Exporter. It copies every table under
// its own lock and then iterates the copies, so fn sees a fixed state that
// later writes do not change. Unlike Postgres's snapshot the copies are
// taken one table at a time, which is enough for a test double: tests that
// need a consistent snapshot do not write while it is taken.
func (s *Store) ExportSnapshot(ctx context.Context, fn func(meta.ExportSnapshot) error) error {
	snap, err := s.copyTables(ctx)
	if err != nil {
		return err
	}
	snap.info.ChangesSeq = s.syncChanges(snap)
	return fn(snap)
}

// copyTables copies every table ExportSnapshot reads.
func (s *Store) copyTables(ctx context.Context) (*memSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, err := s.GCState(ctx)
	if err != nil {
		return nil, err
	}
	cur, _, err := s.GCSchemaVersion(ctx)
	if err != nil {
		return nil, err
	}
	snap := &memSnapshot{info: meta.ExportInfo{InstallID: st.InstallID, SchemaMigration: cur}}

	s.rt.mu.Lock()
	for _, r := range s.rt.rules {
		r.Spec = slices.Clone(r.Spec)
		snap.rules = append(snap.rules, r)
	}
	for _, r := range s.rt.repos {
		r.Spec = slices.Clone(r.Spec)
		r.RuleRefs = slices.Sorted(slices.Values(r.RuleRefs))
		if r.RuleRefs == nil {
			r.RuleRefs = []string{}
		}
		snap.repos = append(snap.repos, r)
	}
	s.rt.mu.Unlock()

	s.federation.mu.Lock()
	for _, r := range s.federation.rules {
		r.Spec = slices.Clone(r.Spec)
		snap.federation = append(snap.federation, r)
	}
	s.federation.mu.Unlock()

	s.attest.mu.Lock()
	for _, a := range s.attest.rows {
		a = cloneAttestation(a)
		a.ID = 0
		snap.attestations = append(snap.attestations, a)
	}
	s.attest.mu.Unlock()

	s.sboms.mu.Lock()
	for _, sb := range s.sboms.rows {
		comps := cloneComponents(s.sboms.components[sb.ID])
		sb.ID = 0
		snap.sboms = append(snap.sboms, memSBOM{s: sb, components: comps})
	}
	s.sboms.mu.Unlock()

	s.hosted.mu.Lock()
	for _, c := range s.hosted.claims {
		snap.claims = append(snap.claims, c)
	}
	for _, v := range s.hosted.versions {
		snap.versions = append(snap.versions, cloneHostedVersion(v))
	}
	for _, f := range s.hosted.files {
		snap.files = append(snap.files, cloneHostedFile(f))
	}
	for k, tags := range s.hosted.tags {
		repo, name, _ := strings.Cut(k, "\x00")
		for tag, version := range tags {
			snap.distTags = append(snap.distTags, meta.HostedDistTag{Repo: repo, Name: name, Tag: tag, Version: version})
		}
	}
	for _, p := range s.promo.rows {
		snap.promotions = append(snap.promotions, clonePromotion(p))
	}
	s.hosted.mu.Unlock()

	s.oci.mu.Lock()
	for k, m := range s.oci.manifests {
		snap.manifests = append(snap.manifests, memManifest{m: m, refs: slices.Clone(s.oci.refs[k])})
	}
	for _, l := range s.oci.links {
		snap.links = append(snap.links, l)
	}
	for k, d := range s.oci.tags {
		parts := strings.SplitN(k, "\x00", 3)
		snap.ociTags = append(snap.ociTags, meta.OCITag{Repo: parts[0], Name: parts[1], Tag: parts[2], Digest: d, UpdatedAt: s.oci.tagTimes[k]})
	}
	s.oci.mu.Unlock()

	s.MemStore.mu.Lock()
	for _, d := range s.docs {
		if !d.NotFound {
			snap.docs = append(snap.docs, d)
		}
	}
	for _, a := range s.arts {
		snap.arts = append(snap.arts, a)
	}
	for _, f := range s.feeds {
		snap.feeds = append(snap.feeds, f)
	}
	snap.malicious = map[string][]meta.MaliciousRecord{}
	for eco, recs := range s.malicious {
		snap.malicious[eco] = slices.Clone(recs)
	}
	s.MemStore.mu.Unlock()

	snap.sort()
	return snap, nil
}

type memSBOM struct {
	s          meta.SBOM
	components []meta.SBOMComponent
}

type memManifest struct {
	m    meta.OCIManifest
	refs []meta.OCIRef
}

// memSnapshot is a copy of a Store's tables, sorted as meta.ExportSnapshot
// documents.
type memSnapshot struct {
	info         meta.ExportInfo
	rules        []meta.RuntimeRule
	repos        []meta.RuntimeRepository
	federation   []meta.FederationRule
	attestations []meta.Attestation
	sboms        []memSBOM
	claims       []meta.HostedClaim
	versions     []meta.HostedVersion
	files        []meta.HostedFile
	distTags     []meta.HostedDistTag
	promotions   []meta.Promotion
	manifests    []memManifest
	links        []meta.OCIBlobLink
	ociTags      []meta.OCITag
	docs         []meta.Document
	arts         []meta.Artifact
	feeds        []meta.FeedState
	malicious    map[string][]meta.MaliciousRecord
}

func (m *memSnapshot) sort() {
	slices.SortFunc(m.rules, func(a, b meta.RuntimeRule) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(m.repos, func(a, b meta.RuntimeRepository) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(m.federation, func(a, b meta.FederationRule) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(m.attestations, func(a, b meta.Attestation) int {
		return cmp.Or(cmp.Compare(a.Coordinates.Ecosystem, b.Coordinates.Ecosystem), cmp.Compare(a.Coordinates.Name, b.Coordinates.Name),
			cmp.Compare(a.Coordinates.Version, b.Coordinates.Version), cmp.Compare(a.ArtifactDigest, b.ArtifactDigest),
			bytes.Compare(a.BundleDigest[:], b.BundleDigest[:]))
	})
	slices.SortFunc(m.sboms, func(a, b memSBOM) int {
		x, y := a.s, b.s
		return cmp.Or(cmp.Compare(x.Coordinates.Ecosystem, y.Coordinates.Ecosystem), cmp.Compare(x.Coordinates.Name, y.Coordinates.Name),
			cmp.Compare(x.Coordinates.Version, y.Coordinates.Version), bytes.Compare(x.ArtifactDigest[:], y.ArtifactDigest[:]),
			bytes.Compare(x.DocumentDigest[:], y.DocumentDigest[:]))
	})
	slices.SortFunc(m.claims, func(a, b meta.HostedClaim) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name))
	})
	slices.SortFunc(m.versions, func(a, b meta.HostedVersion) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	slices.SortFunc(m.files, func(a, b meta.HostedFile) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Path, b.Path))
	})
	slices.SortFunc(m.distTags, func(a, b meta.HostedDistTag) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Tag, b.Tag))
	})
	slices.SortFunc(m.manifests, func(a, b memManifest) int {
		return cmp.Or(cmp.Compare(a.m.Repo, b.m.Repo), cmp.Compare(a.m.Name, b.m.Name), bytes.Compare(a.m.Digest[:], b.m.Digest[:]))
	})
	for _, mm := range m.manifests {
		slices.SortFunc(mm.refs, func(a, b meta.OCIRef) int {
			return cmp.Or(cmp.Compare(a.Kind, b.Kind), bytes.Compare(a.Digest[:], b.Digest[:]))
		})
	}
	slices.SortFunc(m.links, func(a, b meta.OCIBlobLink) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name), bytes.Compare(a.Digest[:], b.Digest[:]))
	})
	slices.SortFunc(m.ociTags, func(a, b meta.OCITag) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Tag, b.Tag))
	})
	slices.SortFunc(m.docs, func(a, b meta.Document) int { return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Key, b.Key)) })
	slices.SortFunc(m.arts, func(a, b meta.Artifact) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Coordinates.Ecosystem, b.Coordinates.Ecosystem),
			cmp.Compare(a.Coordinates.Name, b.Coordinates.Name), cmp.Compare(a.Coordinates.Version, b.Coordinates.Version),
			cmp.Compare(a.Filename, b.Filename))
	})
	slices.SortFunc(m.feeds, func(a, b meta.FeedState) int { return cmp.Compare(a.Ecosystem, b.Ecosystem) })
	for _, recs := range m.malicious {
		slices.SortFunc(recs, func(a, b meta.MaliciousRecord) int {
			return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
		})
	}
}

// selected reports whether repos (nil: every repository) holds repo.
func selected(repos []string, repo string) bool { return repos == nil || slices.Contains(repos, repo) }

// each calls fn for every element of rows that keep accepts, stopping at
// the first error or a done context.
func each[T any](ctx context.Context, rows []T, keep func(T) bool, fn func(T) error) error {
	for _, r := range rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		if keep != nil && !keep(r) {
			continue
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return nil
}

func (m *memSnapshot) Info(ctx context.Context) (meta.ExportInfo, error) { return m.info, ctx.Err() }

func (m *memSnapshot) RuntimeRules(ctx context.Context, fn func(meta.RuntimeRule) error) error {
	return each(ctx, m.rules, nil, fn)
}

func (m *memSnapshot) RuntimeRepositories(ctx context.Context, fn func(meta.RuntimeRepository) error) error {
	return each(ctx, m.repos, nil, fn)
}

func (m *memSnapshot) FederationRules(ctx context.Context, fn func(meta.FederationRule) error) error {
	return each(ctx, m.federation, nil, fn)
}

func (m *memSnapshot) Versions(ctx context.Context, repos []string, cache bool, fn func(meta.ExportVersion) error) error {
	err := each(ctx, m.versions, func(v meta.HostedVersion) bool { return selected(repos, v.Repo) }, func(v meta.HostedVersion) error {
		return fn(meta.ExportVersion{Kind: meta.ExportVersionHosted, Repo: v.Repo, Name: v.Name, Version: v.Version})
	})
	if err != nil {
		return err
	}
	err = each(ctx, m.manifests, func(mm memManifest) bool { return selected(repos, mm.m.Repo) }, func(mm memManifest) error {
		return fn(meta.ExportVersion{Kind: meta.ExportVersionOCI, Repo: mm.m.Repo, Name: mm.m.Name, Version: mm.m.Digest.String()})
	})
	if err != nil || !cache {
		return err
	}
	return each(ctx, m.arts, func(a meta.Artifact) bool { return selected(repos, a.Repo) }, func(a meta.Artifact) error {
		return fn(meta.ExportVersion{Kind: meta.ExportVersionArtifact, Repo: a.Repo, Ecosystem: a.Coordinates.Ecosystem,
			Name: a.Coordinates.Name, Version: a.Coordinates.Version})
	})
}

func (m *memSnapshot) Attestations(ctx context.Context, fn func(meta.Attestation) error) error {
	return each(ctx, m.attestations, nil, fn)
}

func (m *memSnapshot) SBOMs(ctx context.Context, fn func(meta.SBOM, []meta.SBOMComponent) error) error {
	return each(ctx, m.sboms, nil, func(s memSBOM) error { return fn(s.s, s.components) })
}

func (m *memSnapshot) HostedClaims(ctx context.Context, repos []string, fn func(meta.HostedClaim) error) error {
	return each(ctx, m.claims, func(c meta.HostedClaim) bool { return selected(repos, c.Repo) }, fn)
}

func (m *memSnapshot) HostedVersions(ctx context.Context, repos []string, fn func(meta.HostedVersion, []meta.HostedFile) error) error {
	return each(ctx, m.versions, func(v meta.HostedVersion) bool { return selected(repos, v.Repo) }, func(v meta.HostedVersion) error {
		files := []meta.HostedFile{}
		for _, f := range m.files {
			if f.Repo == v.Repo && f.Name == v.Name && f.Version == v.Version {
				files = append(files, f)
			}
		}
		return fn(v, files)
	})
}

func (m *memSnapshot) HostedFiles(ctx context.Context, repos []string, fn func(meta.HostedFile) error) error {
	return each(ctx, m.files, func(f meta.HostedFile) bool { return f.Version == "" && selected(repos, f.Repo) }, fn)
}

func (m *memSnapshot) HostedDistTags(ctx context.Context, repos []string, fn func(meta.HostedDistTag) error) error {
	return each(ctx, m.distTags, func(t meta.HostedDistTag) bool { return selected(repos, t.Repo) }, fn)
}

func (m *memSnapshot) OCIBlobLinks(ctx context.Context, repos []string, fn func(meta.OCIBlobLink) error) error {
	return each(ctx, m.links, func(l meta.OCIBlobLink) bool { return selected(repos, l.Repo) }, fn)
}

func (m *memSnapshot) OCIManifests(ctx context.Context, repos []string, fn func(meta.OCIManifest, []meta.OCIRef) error) error {
	return each(ctx, m.manifests, func(mm memManifest) bool { return selected(repos, mm.m.Repo) }, func(mm memManifest) error {
		refs := mm.refs
		if refs == nil {
			refs = []meta.OCIRef{}
		}
		return fn(mm.m, refs)
	})
}

func (m *memSnapshot) OCITags(ctx context.Context, repos []string, fn func(meta.OCITag) error) error {
	return each(ctx, m.ociTags, func(t meta.OCITag) bool { return selected(repos, t.Repo) }, fn)
}

func (m *memSnapshot) Promotions(ctx context.Context, repos []string, fn func(meta.Promotion) error) error {
	return each(ctx, m.promotions, func(p meta.Promotion) bool {
		return p.Version != "" && (selected(repos, p.From) || selected(repos, p.To))
	}, fn)
}

func (m *memSnapshot) Documents(ctx context.Context, repos []string, fn func(meta.Document) error) error {
	return each(ctx, m.docs, func(d meta.Document) bool { return selected(repos, d.Repo) }, fn)
}

func (m *memSnapshot) Artifacts(ctx context.Context, repos []string, fn func(meta.Artifact) error) error {
	return each(ctx, m.arts, func(a meta.Artifact) bool { return selected(repos, a.Repo) }, fn)
}

func (m *memSnapshot) FeedStates(ctx context.Context, fn func(meta.FeedState) error) error {
	return each(ctx, m.feeds, nil, fn)
}

func (m *memSnapshot) Malicious(ctx context.Context, ecosystem string, fn func(meta.MaliciousRecord) error) error {
	return each(ctx, m.malicious[ecosystem], nil, fn)
}

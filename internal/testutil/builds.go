package testutil

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// builds are the in-memory build records of Store. The mutex is taken after
// the content's (hosted, then oci), as the conditional deletes of retention
// take it.
type builds struct {
	mu     sync.Mutex
	nextID int64
	rows   []meta.Build // In ID order.
	claims map[string]meta.BuildClaim
}

func cloneBuild(b meta.Build) meta.Build {
	b.Artifacts = cloneArtifacts(b.Artifacts)
	b.Environment = maps.Clone(b.Environment)
	b.Issues = slices.Clone(b.Issues)
	b.Dependencies = slices.Clone(b.Dependencies)
	return b
}

func cloneArtifacts(as []meta.BuildArtifact) []meta.BuildArtifact {
	as = slices.Clone(as)
	for i := range as {
		as[i].Files = slices.Clone(as[i].Files)
	}
	return as
}

// lockBuilds locks the content and the builds and returns the unlock.
func (s *Store) lockBuilds() func() {
	s.hosted.mu.Lock()
	s.hosted.init()
	s.oci.mu.Lock()
	s.oci.init()
	s.builds.mu.Lock()
	return func() {
		s.builds.mu.Unlock()
		s.oci.mu.Unlock()
		s.hosted.mu.Unlock()
	}
}

// BuildNameClaim implements meta.Builds.
func (s *Store) BuildNameClaim(_ context.Context, name string) (meta.BuildClaim, error) {
	s.builds.mu.Lock()
	defer s.builds.mu.Unlock()
	c, ok := s.builds.claims[name]
	if !ok {
		return c, notFound("build name %q", name)
	}
	return c, nil
}

// storedBuildFiles returns what a's repository holds for it, false when
// nothing. The caller holds the content's mutexes.
func (s *Store) storedBuildFiles(a meta.BuildArtifact) ([]meta.PromotedFile, bool) {
	if a.Ecosystem == config.FormatOCI {
		_, ok := s.oci.manifests[ociKey(a.Repo, a.Name, a.Version)]
		return nil, ok
	}
	var files []meta.HostedFile
	for _, f := range s.hosted.files {
		if f.Repo == a.Repo && f.Name == a.Name && f.Version == a.Version {
			files = append(files, f)
		}
	}
	slices.SortFunc(files, func(a, b meta.HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	ok := len(files) > 0
	if a.Version != "" {
		_, ok = s.hosted.versions[hostedKey(a.Repo, a.Name, a.Version)]
	}
	return meta.PromotedFiles(files), ok
}

// PutBuild implements meta.Builds.
func (s *Store) PutBuild(_ context.Context, b meta.Build, claim meta.BuildClaim) (meta.Build, bool, error) {
	b, err := b.Normalize()
	if err != nil {
		return meta.Build{}, false, err
	}
	if claim.Repo == "" || claim.Package == "" {
		return meta.Build{}, false, fmt.Errorf("build claim: %w", meta.ErrInvalid)
	}
	defer s.lockBuilds()()
	bs := &s.builds
	if held, ok := bs.claims[b.Name]; ok && held != claim {
		return meta.Build{}, false, meta.ErrBuildClaimed
	}
	for _, old := range bs.rows {
		if old.Name == b.Name && old.Number == b.Number {
			return s.withBuildStates(old), false, nil
		}
	}
	b = cloneBuild(b)
	if err := s.setStored(b.Artifacts); err != nil {
		return meta.Build{}, false, err
	}
	if err := b.CheckBuildFiles(); err != nil {
		return meta.Build{}, false, err
	}
	bs.nextID++
	b.ID = bs.nextID
	bs.rows = append(bs.rows, cloneBuild(b))
	if bs.claims == nil {
		bs.claims = map[string]meta.BuildClaim{}
	}
	bs.claims[b.Name] = claim
	return s.withBuildStates(b), true, nil
}

// setStored fills as with what is stored. The caller holds the content's
// mutexes.
func (s *Store) setStored(as []meta.BuildArtifact) error {
	for i, a := range as {
		if a.Ecosystem == config.FormatOCI && a.Tag != "" {
			d, ok := s.oci.tags[ociKey(a.Repo, a.Name, a.Tag)]
			if !ok {
				return &meta.BuildArtifactError{Index: i, Err: notFound("oci tag %q", a.Tag)}
			}
			a.Version = meta.OCIDigestVersion(d)
		}
		files, ok := s.storedBuildFiles(a)
		if !ok {
			return &meta.BuildArtifactError{Index: i, Err: notFound("artifact %q %q", a.Name, a.Version)}
		}
		a, err := a.SetStored(files)
		if err != nil {
			return &meta.BuildArtifactError{Index: i, Err: err}
		}
		as[i] = a
	}
	return nil
}

func (s *Store) withBuildStates(b meta.Build) meta.Build {
	b = cloneBuild(b)
	s.setStates(b.Artifacts)
	return b
}

// setStates sets the State of each of as, under the content's mutexes.
func (s *Store) setStates(as []meta.BuildArtifact) {
	for i, a := range as {
		files, ok := s.storedBuildFiles(a)
		switch {
		case !ok:
			as[i].State = meta.BuildArtifactGone
		case a.Ecosystem == config.FormatOCI || slices.Equal(files, a.Files):
			as[i].State = meta.BuildArtifactPresent
		default:
			as[i].State = meta.BuildArtifactChanged
		}
	}
}

// GetBuild implements meta.Builds.
func (s *Store) GetBuild(_ context.Context, name, number string) (meta.Build, error) {
	defer s.lockBuilds()()
	for _, b := range s.builds.rows {
		if b.Name == name && b.Number == number {
			return s.withBuildStates(b), nil
		}
	}
	return meta.Build{}, notFound("build %q %q", name, number)
}

// ListBuilds implements meta.Builds.
func (s *Store) ListBuilds(_ context.Context, f meta.BuildFilter) ([]meta.Build, error) {
	s.builds.mu.Lock()
	defer s.builds.mu.Unlock()
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultAuditLimit
	}
	readable := func(repo string) bool { return f.Readable == nil || slices.Contains(f.Readable, repo) }
	out := []meta.Build{}
	for _, b := range slices.Backward(s.builds.rows) {
		if len(out) == limit {
			break
		}
		if f.Name != "" && b.Name != f.Name || f.BeforeID != 0 && b.ID >= f.BeforeID {
			continue
		}
		b = cloneBuild(b)
		b.BuildDetails = meta.BuildDetails{} // As Postgres: GetBuild reads them.
		b.Matched = []string{}
		found := false
		for i, a := range b.Artifacts {
			if u := f.Unit; u == nil {
				found = found || readable(a.Repo)
			} else if a.Name == u.Name && a.Version == u.Version && a.Ecosystem == u.Ecosystem && readable(a.Repo) &&
				(a.Repo == u.Repo || a.Ecosystem == config.FormatOCI || len(a.Files) > 0 && slices.Equal(a.Files, u.Files)) {
				b.Matched, found = append(b.Matched, a.Repo), true
			}
			b.Artifacts[i].Files = nil
		}
		if found {
			slices.Sort(b.Matched)
			b.Matched = slices.Compact(b.Matched)
			out = append(out, b)
		}
	}
	return out, nil
}

// DeleteBuild implements meta.Builds.
func (s *Store) DeleteBuild(_ context.Context, name, number string) error {
	bs := &s.builds
	bs.mu.Lock()
	defer bs.mu.Unlock()
	named := func(b meta.Build) bool { return b.Name == name }
	i := slices.IndexFunc(bs.rows, func(b meta.Build) bool { return named(b) && b.Number == number })
	if i < 0 {
		return notFound("build %q %q", name, number)
	}
	bs.rows = slices.Delete(bs.rows, i, i+1)
	if !slices.ContainsFunc(bs.rows, named) {
		delete(bs.claims, name)
	}
	return nil
}

// RecentBuildUnits implements meta.Builds.
func (s *Store) RecentBuildUnits(_ context.Context, repo string, last int) ([]meta.BuildUnit, error) {
	s.builds.mu.Lock()
	defer s.builds.mu.Unlock()
	out := []meta.BuildUnit{}
	newer := map[string]int{}
	for _, b := range slices.Backward(s.builds.rows) {
		if newer[b.Name]++; newer[b.Name] > last {
			continue
		}
		for _, a := range b.Artifacts {
			if a.Repo == repo {
				out = append(out, meta.BuildUnit{Repo: repo, Ecosystem: a.Ecosystem, Name: a.Name, Version: a.Version})
			}
		}
	}
	slices.SortFunc(out, func(a, b meta.BuildUnit) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Ecosystem, b.Ecosystem))
	})
	return slices.CompactFunc(out, func(a, b meta.BuildUnit) bool {
		return a.Name == b.Name && a.Version == b.Version && a.Ecosystem == b.Ecosystem
	}), nil
}

// inRecentBuild is meta's check of KeepBuilds; the caller holds the content's
// mutex.
func (s *Store) inRecentBuild(repo, name, version string, last int) bool {
	us, _ := s.RecentBuildUnits(context.Background(), repo, last)
	return slices.ContainsFunc(us, func(u meta.BuildUnit) bool { return u.Name == name && u.Version == version })
}

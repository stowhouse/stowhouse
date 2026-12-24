package testutil

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// heldVersion is one version a repository stores, for the SBOM index.
type heldVersion struct{ name, version string }

// heldFile is one file of a stored version.
type heldFile struct {
	path   string
	digest blob.Digest
}

// sbomContent returns what repository r holds, by version: a hosted
// repository's versioned files, a proxy's cached artifacts, or an oci
// repository's stored or cached manifests (version "sha256:<hex>", path
// ""), with whether each counts as a version (a stored manifest with no
// subject and no cosign fallback tag naming another; any cached one).
func (s *Store) sbomContent(r meta.SBOMRepo) (files map[heldVersion][]heldFile, counted map[heldVersion]bool) {
	files, counted = map[heldVersion][]heldFile{}, map[heldVersion]bool{}
	switch r.Content {
	case meta.SBOMContentHosted:
		h := &s.hosted
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, f := range h.files {
			if f.Repo == r.Name && f.Version != "" {
				v := heldVersion{f.Name, f.Version}
				files[v], counted[v] = append(files[v], heldFile{f.Path, f.Digest}), true
			}
		}
	case meta.SBOMContentCached:
		s.MemStore.mu.Lock()
		defer s.MemStore.mu.Unlock()
		for _, a := range s.arts {
			if a.Repo == r.Name && a.Coordinates.Ecosystem == r.Ecosystem {
				v := heldVersion{a.Coordinates.Name, a.Coordinates.Version}
				files[v], counted[v] = append(files[v], heldFile{a.Filename, a.Digest}), true
			}
		}
	case meta.SBOMContentOCI:
		o := &s.oci
		o.mu.Lock()
		defer o.mu.Unlock()
		// Manifests a cosign fallback tag attaches to another manifest.
		attached := map[string]bool{}
		for k, d := range o.tags {
			if parts := strings.Split(k, "\x00"); len(parts) == 3 && parts[0] == r.Name {
				if subject, ok := meta.FallbackTagSubject(parts[2]); ok && subject != d {
					attached[ociKey(parts[0], parts[1], d.String())] = true
				}
			}
		}
		for k, m := range o.manifests {
			if m.Repo == r.Name {
				v := heldVersion{m.Name, m.Digest.String()}
				files[v] = append(files[v], heldFile{"", m.Digest})
				counted[v] = m.Subject.IsZero() && !attached[k]
			}
		}
	case meta.SBOMContentCachedOCI:
		s.MemStore.mu.Lock()
		defer s.MemStore.mu.Unlock()
		for _, a := range s.arts {
			if a.Repo == r.Name && a.Coordinates.Ecosystem == r.Ecosystem && a.Filename == meta.OCICachedManifestFilename &&
				a.Coordinates.Version == a.Digest.String() {
				v := heldVersion{a.Coordinates.Name, a.Coordinates.Version}
				files[v], counted[v] = append(files[v], heldFile{"", a.Digest}), true
			}
		}
	}
	for _, fs := range files {
		slices.SortFunc(fs, func(a, b heldFile) int { return strings.Compare(a.path, b.path) })
	}
	return files, counted
}

// sbomRows returns a copy of every stored SBOM, in ID order.
func (s *Store) sbomRows() []meta.SBOM {
	s.sboms.mu.Lock()
	defer s.sboms.mu.Unlock()
	return slices.Clone(s.sboms.rows)
}

// heldPath returns the path of the first of files x describes.
func heldPath(files []heldFile, x meta.SBOM) (string, bool) {
	for _, f := range files {
		if f.digest == x.ArtifactDigest {
			return f.path, true
		}
	}
	return "", false
}

// ListRepositorySBOMs implements meta.SBOMIndex.
func (s *Store) ListRepositorySBOMs(_ context.Context, f meta.RepositorySBOMFilter) ([]meta.RepositorySBOM, error) {
	out := []meta.RepositorySBOM{}
	if err := checkSort(f.Sort, meta.SBOMSorts); err != nil {
		return nil, err
	}
	if !storableAll(f.Format, f.Source) {
		return out, nil
	}
	rows := s.sbomRows()
	for _, r := range f.Repos {
		if r.Name == "" || !storableAll(r.Name, r.Ecosystem) {
			continue
		}
		files, _ := s.sbomContent(r)
		for _, x := range rows {
			if x.Coordinates.Ecosystem != r.Ecosystem || f.Format != "" && x.Format != f.Format || f.Source != "" && x.Source != f.Source {
				continue
			}
			if path, ok := heldPath(files[heldVersion{x.Coordinates.Name, x.Coordinates.Version}], x); ok {
				out = append(out, meta.RepositorySBOM{SBOM: x, Repo: r.Name, Path: path})
			}
		}
	}
	slices.SortFunc(out, func(a, b meta.RepositorySBOM) int {
		first := 0
		switch f.Sort {
		case meta.SortName:
			first = strings.Compare(a.Coordinates.Name, b.Coordinates.Name)
		case meta.SortVersion:
			first = strings.Compare(a.Coordinates.Version, b.Coordinates.Version)
		case meta.SortRepository:
			first = strings.Compare(a.Repo, b.Repo)
		case meta.SortCreated:
			first = cmp.Compare(a.ID, b.ID)
		}
		return cmp.Or(reversed(first, f.Desc), cmp.Compare(b.ID, a.ID), strings.Compare(a.Repo, b.Repo))
	})
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultSBOMLimit
	}
	out = out[min(max(f.Offset, 0), len(out)):]
	return out[:min(len(out), limit)], nil
}

// SBOMCoverage implements meta.SBOMIndex.
func (s *Store) SBOMCoverage(_ context.Context, repos []meta.SBOMRepo) ([]meta.SBOMCoverage, error) {
	out := []meta.SBOMCoverage{}
	rows := s.sbomRows()
	for _, r := range repos {
		switch r.Content {
		case meta.SBOMContentHosted, meta.SBOMContentCached, meta.SBOMContentOCI, meta.SBOMContentCachedOCI:
		default:
			continue
		}
		if r.Name == "" || !storableAll(r.Name, r.Ecosystem) {
			continue
		}
		files, counted := s.sbomContent(r)
		c := meta.SBOMCoverage{Repo: r.Name}
		for v, fs := range files {
			if !counted[v] {
				continue
			}
			c.Versions++
			if slices.ContainsFunc(rows, func(x meta.SBOM) bool {
				if x.Coordinates.Ecosystem != r.Ecosystem || x.Coordinates.Name != v.name || x.Coordinates.Version != v.version {
					return false
				}
				_, ok := heldPath(fs, x)
				return ok
			}) {
				c.WithSBOM++
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// ListRepositoryComponents implements meta.SBOMIndex.
func (s *Store) ListRepositoryComponents(_ context.Context, f meta.RepositoryComponentFilter) ([]meta.RepositoryComponent, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	out := []meta.RepositoryComponent{}
	for _, h := range s.heldSBOMs(f.Repos) {
		s.sboms.mu.Lock()
		cs := cloneComponents(s.sboms.components[h.sbom.ID])
		s.sboms.mu.Unlock()
		type identity struct{ name, version, purl string }
		seen := map[identity]bool{}
		for i, c := range cs {
			k := identity{c.Name, c.Version, c.PURL}
			if !f.Matches(c) || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, meta.RepositoryComponent{RepositorySBOM: meta.RepositorySBOM{SBOM: h.sbom, Repo: h.repo, Path: h.path}, Ordinal: i, Component: c})
		}
	}
	slices.SortFunc(out, func(a, b meta.RepositoryComponent) int {
		first := 0
		switch f.Sort {
		case meta.SortName:
			first = strings.Compare(a.Component.Name, b.Component.Name)
		case meta.SortVersion:
			first = strings.Compare(a.Component.Version, b.Component.Version)
		case meta.SortRepository:
			first = strings.Compare(a.Repo, b.Repo)
		case meta.SortCreated:
			first = cmp.Compare(a.ID, b.ID)
		}
		return cmp.Or(reversed(first, f.Desc), cmp.Compare(b.ID, a.ID), cmp.Compare(a.Ordinal, b.Ordinal), strings.Compare(a.Repo, b.Repo))
	})
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultSBOMLimit
	}
	out = out[min(max(f.Offset, 0), meta.MaxComponentOffset, len(out)):]
	return out[:min(len(out), limit)], nil
}

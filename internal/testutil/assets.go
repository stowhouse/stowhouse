package testutil

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// heldAssets returns every asset repository r holds, under its own name;
// blobs reports which are found by checksum only.
func (s *Store) heldAssets(r meta.SBOMRepo) (out []meta.Asset, blobs map[string]bool) {
	blobs = map[string]bool{}
	switch r.Content {
	case meta.SBOMContentHosted:
		s.hosted.mu.Lock()
		defer s.hosted.mu.Unlock()
		for _, f := range s.hosted.files {
			if f.Repo == r.Name {
				a := meta.Asset{Name: f.Name, Version: f.Version, Path: f.Path, Digest: f.Digest, Size: f.Size, CreatedAt: f.CreatedAt}
				copy(a.SHA1[:], f.SHA1)
				out = append(out, a)
			}
		}
	case meta.SBOMContentCached, meta.SBOMContentCachedOCI:
		s.MemStore.mu.Lock()
		defer s.MemStore.mu.Unlock()
		for _, x := range s.arts {
			if x.Repo != r.Name || x.Coordinates.Ecosystem != r.Ecosystem {
				continue
			}
			a := meta.Asset{Name: x.Coordinates.Name, Version: x.Coordinates.Version, Path: x.Filename, Digest: x.Digest, SHA1: x.SHA1, Size: x.Size, CreatedAt: x.CreatedAt}
			if r.Ecosystem == "generic" && a.Version == "-" {
				a.Version = ""
			}
			blobs[assetKey(a)] = r.Content == meta.SBOMContentCachedOCI && x.Filename != meta.OCICachedManifestFilename
			out = append(out, a)
		}
	case meta.SBOMContentOCI:
		s.oci.mu.Lock()
		defer s.oci.mu.Unlock()
		for _, m := range s.oci.manifests {
			if m.Repo == r.Name {
				out = append(out, meta.Asset{Name: m.Name, Version: m.Digest.String(), Path: meta.OCICachedManifestFilename, Digest: m.Digest, Size: m.Size, CreatedAt: m.CreatedAt})
			}
		}
		for _, l := range s.oci.links {
			if l.Repo == r.Name {
				a := meta.Asset{Name: l.Name, Version: l.Digest.String(), Path: meta.OCICachedBlobFilename, Digest: l.Digest, Size: l.Size, CreatedAt: l.CreatedAt}
				blobs[assetKey(a)] = true
				out = append(out, a)
			}
		}
	}
	for i := range out {
		out[i].Repo, out[i].Ecosystem, out[i].CreatedAt = r.Name, r.Ecosystem, dbTime(out[i].CreatedAt)
	}
	return out, blobs
}

func assetKey(a meta.Asset) string { return a.Name + "\x00" + a.Version + "\x00" + a.Path }

// tagged reports whether tag of image name in r points at a's manifest.
func (s *Store) tagged(r meta.SBOMRepo, a meta.Asset, tag string) bool {
	switch {
	case a.Path != meta.OCICachedManifestFilename || tag == "":
		return false
	case r.Content == meta.SBOMContentOCI:
		s.oci.mu.Lock()
		defer s.oci.mu.Unlock()
		return s.oci.tags[ociKey(r.Name, a.Name, tag)] == a.Digest
	case r.Content == meta.SBOMContentCachedOCI:
		s.MemStore.mu.Lock()
		defer s.MemStore.mu.Unlock()
		d, ok := s.docs[r.Name+"\x00manifests/"+a.Name+":"+tag]
		return ok && !d.NotFound && d.Digest == a.Digest
	}
	return false
}

// hostedAssetName reports whether hosted repository repo claims or stores
// name.
func (s *Store) hostedAssetName(repo, ecosystem, name string) bool {
	norm := func(n string) string {
		if ecosystem == "cargo" {
			return strings.ReplaceAll(meta.SearchFold(n), "_", "-")
		}
		return n
	}
	s.hosted.mu.Lock()
	defer s.hosted.mu.Unlock()
	for _, c := range s.hosted.claims {
		if c.Repo == repo && (c.Name == name || c.Name == meta.SearchFold(name) || norm(c.Name) == norm(name)) {
			return true
		}
	}
	for _, f := range s.hosted.files {
		if f.Repo == repo && (f.Name == name || f.Name == meta.SearchFold(name)) {
			return true
		}
	}
	return false
}

// hasProperties reports whether the version of a in hosted repository r, or
// a itself when it has none, has every property of want.
func (s *Store) hasProperties(r meta.SBOMRepo, a meta.Asset, want meta.Properties) bool {
	if len(want) == 0 {
		return true
	}
	if r.Content != meta.SBOMContentHosted {
		return false
	}
	s.hosted.mu.Lock()
	defer s.hosted.mu.Unlock()
	have := s.hosted.versions[hostedKey(r.Name, a.Name, a.Version)].Properties
	if a.Version == "" {
		have = s.hosted.files[hostedKey(r.Name, a.Path)].Properties
	}
	for k, v := range want {
		if got, ok := have[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// SearchAssets implements meta.Assets.
func (s *Store) SearchAssets(_ context.Context, q meta.AssetQuery) ([]meta.Asset, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	checksum := !q.SHA256.IsZero() || !q.SHA1.IsZero()
	find := func(r meta.SBOMRepo) (out, held []meta.Asset) {
		held, blobs := s.heldAssets(r)
		byTag := q
		byTag.Version = ""
		for _, a := range held {
			if blobs[assetKey(a)] && !checksum || !s.hasProperties(r, a, q.Properties) {
				continue
			}
			if q.Matches(a) || !q.VersionPrefix && q.Version != "" && byTag.Matches(a) && s.tagged(r, a, q.Version) {
				out = append(out, a)
			}
		}
		return out, held
	}
	out := []meta.Asset{}
	for _, r := range q.Repos {
		if r.Name != "" {
			found, _ := find(r)
			out = append(out, found...)
		}
	}
	for _, g := range q.Groups {
		if g.Name == "" {
			continue
		}
		// The files of the members before, whether or not q selects them.
		seen := map[string]bool{}
		for _, m := range g.Members {
			file := func(a meta.Asset) string {
				if m.Content == meta.SBOMContentHosted {
					return m.Content + "\x00" + a.Path // One path is one file.
				}
				return m.Content + "\x00" + assetKey(a)
			}
			found, held := find(m)
			for _, a := range found {
				proxied := m.Content == meta.SBOMContentCached || m.Content == meta.SBOMContentCachedOCI
				if seen[file(a)] || proxied && slices.ContainsFunc(g.Members, func(h meta.SBOMRepo) bool {
					return (h.Content == meta.SBOMContentHosted || h.Content == meta.SBOMContentOCI) && s.hostedAssetName(h.Name, m.Ecosystem, a.Name)
				}) {
					continue
				}
				a.Repo, a.Member = g.Name, m.Name
				out = append(out, a)
			}
			for _, a := range held {
				seen[file(a)] = true
			}
		}
	}
	order := func(a, b meta.AssetCursor) int {
		c := 0
		switch q.Sort {
		case meta.AssetSortVersion:
			c = strings.Compare(a.Version, b.Version)
		case meta.AssetSortRepository:
			c = strings.Compare(a.Repo, b.Repo)
		case meta.AssetSortCreated:
			c = dbTime(a.CreatedAt).Compare(dbTime(b.CreatedAt))
		case meta.AssetSortSize:
			c = cmp.Compare(a.Size, b.Size)
		}
		c = cmp.Or(c, strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.Repo, b.Repo), strings.Compare(a.Path, b.Path))
		if q.Desc {
			return -c
		}
		return c
	}
	if q.After != nil {
		out = slices.DeleteFunc(out, func(a meta.Asset) bool { return order(a.Cursor(), *q.After) <= 0 })
	}
	slices.SortFunc(out, func(a, b meta.Asset) int { return order(a.Cursor(), b.Cursor()) })
	limit := q.Limit
	if limit <= 0 {
		limit = meta.DefaultAssetLimit
	}
	return out[:min(len(out), limit)], nil
}

// ListUnindexedPackages implements meta.Search.
func (s *Store) ListUnindexedPackages(_ context.Context, repo, ecosystem, after string, limit int) ([]string, error) {
	if !storableAll(repo, ecosystem, after) {
		return []string{}, nil
	}
	names := map[string]bool{}
	s.MemStore.mu.Lock()
	for _, a := range s.arts {
		if a.Repo == repo && a.Coordinates.Ecosystem == ecosystem && a.Coordinates.Name > after {
			names[a.Coordinates.Name] = true
		}
	}
	s.MemStore.mu.Unlock()
	s.search.mu.Lock()
	maps.DeleteFunc(names, func(n string, _ bool) bool { _, ok := s.search.entries[searchKey(repo, n)]; return ok })
	s.search.mu.Unlock()
	return firstNames(names, limit), nil
}

// firstNames are the first limit of names in byte order.
func firstNames(names map[string]bool, limit int) []string {
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	out := slices.AppendSeq([]string{}, maps.Keys(names))
	slices.Sort(out)
	return out[:min(len(out), limit)]
}

// ListUnindexedHosted implements meta.Search.
func (s *Store) ListUnindexedHosted(_ context.Context, repo, after string, limit int) ([]string, error) {
	if !storableAll(repo, after) {
		return []string{}, nil
	}
	newest := map[string]time.Time{}
	note := func(r, name string, at time.Time) {
		if r == repo && name > after && !at.Before(newest[name]) {
			newest[name] = at
		}
	}
	s.hosted.mu.Lock()
	for _, v := range s.hosted.versions {
		note(v.Repo, v.Name, v.CreatedAt)
	}
	for _, f := range s.hosted.files {
		if f.Version == "" {
			note(f.Repo, f.Name, f.CreatedAt)
		}
	}
	s.hosted.mu.Unlock()
	names := map[string]bool{}
	s.search.mu.Lock()
	for name, at := range newest {
		if e, ok := s.search.entries[searchKey(repo, name)]; !ok || at.After(e.UpdatedAt) {
			names[name] = true
		}
	}
	s.search.mu.Unlock()
	return firstNames(names, limit), nil
}

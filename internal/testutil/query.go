package testutil

import (
	"context"
	"fmt"
	"slices"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// queryArtifacts returns every file repository r holds as a query reads it.
func (s *Store) queryArtifacts(r meta.QueryRepo) []meta.QueryArtifact {
	var out []meta.QueryArtifact
	switch r.Content {
	case meta.SBOMContentHosted:
		s.hosted.mu.Lock()
		for _, f := range s.hosted.files {
			if f.Repo != r.Name {
				continue
			}
			a := meta.QueryArtifact{Name: f.Name, Version: f.Version, Path: f.Path, Digest: f.Digest, Size: f.Size, CreatedAt: f.CreatedAt, CreatedBy: f.CreatedBy,
				Properties: cloneProperties(f.Properties)}
			if f.Version != "" {
				a.Properties = cloneProperties(s.hosted.versions[hostedKey(r.Name, f.Name, f.Version)].Properties)
			}
			out = append(out, a)
		}
		s.hosted.mu.Unlock()
	case meta.SBOMContentCached, meta.SBOMContentCachedOCI:
		s.MemStore.mu.Lock()
		for _, x := range s.arts {
			if x.Repo != r.Name || x.Coordinates.Ecosystem != r.Ecosystem {
				continue
			}
			out = append(out, meta.QueryArtifact{Name: x.Coordinates.Name, Version: x.Coordinates.Version, Path: x.Filename, Digest: x.Digest, Size: x.Size, CreatedAt: x.CreatedAt})
		}
		s.MemStore.mu.Unlock()
	}
	s.ret.mu.Lock()
	defer s.ret.mu.Unlock()
	for i := range out {
		a := &out[i]
		a.Repo, a.Ecosystem, a.Content, a.CreatedAt = r.Name, r.Ecosystem, r.Content, dbTime(a.CreatedAt)
		// The counts are kept under the version as stored: a generic
		// proxy's "-".
		if d, ok := s.ret.downloads[hostedKey(r.Name, a.Name, a.Version)]; ok && d.Count > 0 {
			a.Downloads, a.LastDownload = d.Count, dbTime(d.Last)
		}
		if r.Ecosystem == "generic" && a.Version == "-" && r.Content != meta.SBOMContentHosted {
			a.Version = ""
		}
	}
	return out
}

// queryWhole are the names of the repositories of q read whole.
func queryWhole(q meta.Query) map[string]bool {
	whole := map[string]bool{}
	for _, r := range q.Repos {
		whole[r.Name] = r.Whole && r.Name != ""
	}
	return whole
}

// QueryArtifacts implements meta.Queries.
func (s *Store) QueryArtifacts(_ context.Context, q meta.Query) ([]meta.QueryArtifact, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	if q.Entity != meta.QueryArtifacts {
		return nil, fmt.Errorf("query: not a query for artifacts: %w", meta.ErrInvalid)
	}
	s.builds.mu.Lock()
	builds := make([]meta.Build, len(s.builds.rows))
	for i, b := range s.builds.rows {
		builds[i] = cloneBuild(b)
	}
	s.builds.mu.Unlock()
	whole := queryWhole(q)
	visible := func(b meta.Build) bool {
		return slices.ContainsFunc(b.Artifacts, func(a meta.BuildArtifact) bool { return whole[a.Repo] })
	}
	sort := q.DefaultSort()
	out := []meta.QueryArtifact{}
	seen := map[string]bool{}
	for _, r := range q.Repos {
		if r.Name == "" || seen[r.Name] {
			continue
		}
		seen[r.Name] = true
		for _, a := range s.queryArtifacts(r) {
			rec := meta.QueryArtifactRecord{QueryArtifact: a}
			for _, b := range slices.Backward(builds) {
				if a.Content == meta.SBOMContentHosted && slices.ContainsFunc(b.Artifacts, func(ba meta.BuildArtifact) bool {
					return ba.Repo == a.Repo && ba.Name == a.Name && ba.Version == a.Version &&
						slices.ContainsFunc(ba.Files, func(f meta.PromotedFile) bool { return f.Path == a.Path && f.Digest == a.Digest })
				}) {
					rec.Recorded = append(rec.Recorded, b)
				}
				if visible(b) && slices.ContainsFunc(b.Dependencies, func(d meta.BuildDependency) bool { return d.Digest == a.Digest }) {
					rec.UsedBy = append(rec.UsedBy, b)
				}
			}
			if q.Where != nil && !q.Where.Matches(meta.QueryArtifacts, rec) {
				continue
			}
			if q.WithBuilds {
				for _, b := range rec.Recorded[:min(len(rec.Recorded), meta.MaxQueryBuildRefs)] {
					a.Builds = append(a.Builds, meta.QueryBuildRef{Name: b.Name, Number: b.Number})
				}
			}
			out = append(out, a)
		}
	}
	return queryPage(q, out, func(a meta.QueryArtifact) meta.QueryCursor { return a.Cursor(sort) }), nil
}

// queryPage orders rows as q asks and returns its page of them.
func queryPage[T any](q meta.Query, rows []T, cursor func(T) meta.QueryCursor) []T {
	sort := q.DefaultSort()
	order := func(a, b meta.QueryCursor) int {
		c := meta.CompareQueryCursors(q.Entity, sort, a, b)
		if q.Desc {
			return -c
		}
		return c
	}
	if q.After != nil {
		rows = slices.DeleteFunc(rows, func(r T) bool { return order(cursor(r), *q.After) <= 0 })
	}
	slices.SortFunc(rows, func(a, b T) int { return order(cursor(a), cursor(b)) })
	return rows[:min(len(rows), q.PageLimit())]
}

// QueryBuilds implements meta.Queries.
func (s *Store) QueryBuilds(_ context.Context, q meta.Query) ([]meta.Build, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	if q.Entity != meta.QueryBuilds {
		return nil, fmt.Errorf("query: not a query for builds: %w", meta.ErrInvalid)
	}
	whole := queryWhole(q)
	sort := q.DefaultSort()
	s.builds.mu.Lock()
	defer s.builds.mu.Unlock()
	out := []meta.Build{}
	for _, b := range s.builds.rows {
		rec := meta.QueryBuildRecord{Build: b}
		for _, a := range b.Artifacts {
			if whole[a.Repo] {
				rec.Visible = append(rec.Visible, a)
			}
		}
		for _, d := range b.Dependencies {
			if d.Repo == "" || whole[d.Repo] {
				rec.Used = append(rec.Used, d)
			}
		}
		if len(rec.Visible) == 0 || q.Where != nil && !q.Where.Matches(meta.QueryBuilds, rec) {
			continue
		}
		b = cloneBuild(b)
		b.Dependencies = nil
		for i := range b.Artifacts {
			b.Artifacts[i].Files = nil
		}
		out = append(out, b)
	}
	return queryPage(q, out, func(b meta.Build) meta.QueryCursor { return meta.QueryCursorOfBuild(b, sort) }), nil
}

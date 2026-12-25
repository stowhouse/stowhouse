package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// retentionMem is the in-memory state of retention (ADR 0040): access
// rows, run history and arming. Its mutex is taken after the content's
// (hosted, oci, artifacts), never before, so the conditional deletes,
// which hold a content mutex while they read access rows, cannot
// deadlock with a touch.
type retentionMem struct {
	mu     sync.Mutex
	since  time.Time
	access map[string]time.Time // by hostedKey(repo, name, version)
	// downloads are the download counts, by hostedKey, and counting is when
	// counting began.
	downloads map[string]meta.Downloads
	counting  time.Time
	// imported is each unit's last import (MarkImported), by hostedKey.
	imported map[string]time.Time
	runs     []meta.RetentionRun // in ID order
	items    []retentionItemRow
	nextSeq  int64
	arming   map[string]armRow
	// trackingOff is whether access tracking was last recorded as off.
	trackingOff bool
	// preRetention is what PreRetentionSessions reports.
	preRetention []string
	initOnce     sync.Once
}

type retentionItemRow struct {
	seq int64
	meta.RetentionItem
}

type armRow struct {
	hash  string
	since time.Time
}

func (r *retentionMem) init() {
	r.initOnce.Do(func() {
		r.since = dbTime(time.Now())
		r.access = map[string]time.Time{}
		r.downloads = map[string]meta.Downloads{}
		r.counting = r.since
		r.imported = map[string]time.Time{}
		r.arming = map[string]armRow{}
	})
}

// SetAccessTrackingSince sets when access tracking began, as the
// migration's time would be in Postgres.
func (s *Store) SetAccessTrackingSince(t time.Time) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.since = dbTime(t)
}

// accessOf returns a unit's last access and the tracking start; the
// caller holds no retention lock.
func (s *Store) accessOf(repo, name, version string) (time.Time, time.Time) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.access[hostedKey(repo, name, version)], r.since
}

func (s *Store) dropAccess(repo, name, version string) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.access, hostedKey(repo, name, version))
	delete(r.downloads, hostedKey(repo, name, version))
	delete(r.imported, hostedKey(repo, name, version))
}

// dropPackageAccess is dropAccess for every unit of a package.
func (s *Store) dropPackageAccess(repo, name string) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	prefix := hostedKey(repo, name, "")
	for k := range r.access {
		if strings.HasPrefix(k, prefix) {
			delete(r.access, k)
			delete(r.downloads, k)
			delete(r.imported, k)
		}
	}
}

// importedOf returns when a bundle import last wrote a unit, zero for
// never; the caller holds no retention lock.
func (s *Store) importedOf(repo, name, version string) time.Time {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.imported[hostedKey(repo, name, version)]
}

// MarkImported implements meta.Imports.
func (s *Store) MarkImported(_ context.Context, touches []meta.AccessTouch, onlyMissing bool) error {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range meta.SortTouches(touches) {
		k, at := hostedKey(t.Repo, t.Name, t.Version), dbTime(t.At)
		if _, ok := r.imported[k]; ok && onlyMissing {
			continue
		}
		if at.After(r.access[k]) {
			r.access[k] = at
		}
		if at.After(r.imported[k]) {
			r.imported[k] = at
		}
	}
	return nil
}

// TouchAccess implements meta.Retention.
func (s *Store) TouchAccess(_ context.Context, touches []meta.AccessTouch, resolution time.Duration) (int64, error) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for _, t := range meta.SortTouches(touches) {
		k := hostedKey(t.Repo, t.Name, t.Version)
		old, ok := r.access[k]
		due := !ok || old.Before(t.At.Add(-resolution))
		if due {
			r.access[k] = t.At
		}
		if t.Downloads > 0 {
			d := r.downloads[k]
			d.Name, d.Version, d.Count = t.Name, t.Version, d.Count+t.Downloads
			if t.DownloadedAt.After(d.Last) {
				d.Last = t.DownloadedAt
			}
			r.downloads[k] = d
		}
		if due || t.Downloads > 0 {
			n++
		}
	}
	return n, nil
}

// PackageDownloads implements meta.DownloadCounts.
func (s *Store) PackageDownloads(_ context.Context, repo, name string, limit int) ([]meta.Downloads, error) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []meta.Downloads{}
	for k, d := range r.downloads {
		if k == hostedKey(repo, name, d.Version) {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b meta.Downloads) int {
		return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Version, b.Version))
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// FileDownloads implements meta.DownloadCounts.
func (s *Store) FileDownloads(_ context.Context, repo string, paths []string) (map[string]meta.Downloads, error) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]meta.Downloads{}
	for _, p := range paths {
		if d, ok := r.downloads[hostedKey(repo, p, "")]; ok {
			out[p] = d
		}
	}
	return out, nil
}

// DownloadsSince implements meta.DownloadCounts.
func (s *Store) DownloadsSince(context.Context) (time.Time, error) {
	_, since := s.accessOf("", "", "")
	s.ret.mu.Lock()
	defer s.ret.mu.Unlock()
	if s.ret.counting.After(since) {
		return s.ret.counting, nil
	}
	return since, nil
}

// SetDownloadsSince sets when counting began, as the migration's time
// would be in Postgres.
func (s *Store) SetDownloadsSince(t time.Time) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.counting = dbTime(t)
}

// AccessTrackingSince implements meta.Retention.
func (s *Store) AccessTrackingSince(context.Context) (time.Time, error) {
	_, since := s.accessOf("", "", "")
	return since, nil
}

// GetAccess implements meta.Retention.
func (s *Store) GetAccess(_ context.Context, repo, name, version string) (time.Time, error) {
	t, _ := s.accessOf(repo, name, version)
	if t.IsZero() {
		return time.Time{}, notFound("access %s %q %q", repo, name, version)
	}
	return t, nil
}

// lastPromotion returns the newest promotion of a version into repo; the
// caller holds the hosted mutex.
func (s *Store) lastPromotion(repo, name, version string) time.Time {
	var t time.Time
	for _, p := range s.promo.rows {
		if p.To == repo && p.Name == name && p.Version == version && p.Time.After(t) {
			t = p.Time
		}
	}
	return t
}

// RetentionHostedVersions implements meta.Retention.
func (s *Store) RetentionHostedVersions(_ context.Context, repo, name string) ([]meta.RetentionVersion, error) {
	out := []meta.RetentionVersion{}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	tags := h.tags[hostedKey(repo, name)]
	for _, v := range h.versions {
		if v.Repo != repo || v.Name != name {
			continue
		}
		rv := meta.RetentionVersion{Name: name, Version: v.Version, CreatedAt: v.CreatedAt,
			PromotedAt: s.lastPromotion(repo, name, v.Version), DistTags: []string{}, Files: []meta.RetentionFile{}}
		rv.LastAccessed, _ = s.accessOf(repo, name, v.Version)
		rv.ImportedAt = s.importedOf(repo, name, v.Version)
		for tag, tv := range tags {
			if tv == v.Version {
				rv.DistTags = append(rv.DistTags, tag)
			}
		}
		slices.Sort(rv.DistTags)
		for _, f := range h.files {
			if f.Repo == repo && f.Name == name && f.Version == v.Version {
				rv.Files = append(rv.Files, meta.RetentionFile{Path: f.Path, Digest: f.Digest, Size: f.Size})
			}
		}
		slices.SortFunc(rv.Files, func(a, b meta.RetentionFile) int { return cmp.Compare(a.Path, b.Path) })
		out = append(out, rv)
	}
	slices.SortFunc(out, func(a, b meta.RetentionVersion) int { return cmp.Compare(a.Version, b.Version) })
	return out, nil
}

// RetentionHostedFiles implements meta.Retention.
func (s *Store) RetentionHostedFiles(_ context.Context, repo, after string, limit int) ([]meta.RetentionHostedFile, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("retention: limit %d: %w", limit, meta.ErrInvalid)
	}
	out := []meta.RetentionHostedFile{}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	for _, f := range h.files {
		if f.Repo != repo || f.Version != "" || f.Path <= after {
			continue
		}
		rf := meta.RetentionHostedFile{RetentionFile: meta.RetentionFile{Path: f.Path, Digest: f.Digest, Size: f.Size}, CreatedAt: f.CreatedAt,
			PromotedAt: s.lastPromotion(repo, f.Path, "")}
		rf.LastAccessed, _ = s.accessOf(repo, f.Path, "")
		rf.ImportedAt = s.importedOf(repo, f.Path, "")
		out = append(out, rf)
	}
	slices.SortFunc(out, func(a, b meta.RetentionHostedFile) int { return cmp.Compare(a.Path, b.Path) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// RetentionCachedVersions implements meta.Retention.
func (s *Store) RetentionCachedVersions(_ context.Context, repo, name string) ([]meta.RetentionCached, error) {
	s.MemStore.mu.Lock()
	var in []meta.RetentionCached
	for _, a := range s.arts {
		if a.Repo != repo || a.Coordinates.Name != name {
			continue
		}
		c := a.Coordinates
		in = append(in, meta.RetentionCached{Ecosystem: c.Ecosystem, Name: name, Version: c.Version, CreatedAt: dbTime(a.CreatedAt),
			Files: []meta.RetentionFile{{Path: a.Filename, Digest: a.Digest, Size: a.Size}}})
	}
	s.MemStore.mu.Unlock()
	out := meta.GroupCached(in)
	for i := range out {
		out[i].LastAccessed, _ = s.accessOf(repo, name, out[i].Version)
		out[i].ImportedAt = s.importedOf(repo, name, out[i].Version)
	}
	return out, nil
}

// ListOCINames implements meta.Retention.
func (s *Store) ListOCINames(_ context.Context, repo, after string, limit int) ([]string, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("retention: limit %d: %w", limit, meta.ErrInvalid)
	}
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	seen := map[string]bool{}
	for _, m := range o.manifests {
		if m.Repo == repo && m.Name > after {
			seen[m.Name] = true
		}
	}
	for _, l := range o.links {
		if l.Repo == repo && l.Name > after {
			seen[l.Name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	slices.Sort(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// imageTags returns the tags of an image by tag; the caller holds o.mu.
func (o *ociContent) imageTags(repo, name string) []meta.RetentionOCITag {
	prefix := ociKey(repo, name, "")
	out := []meta.RetentionOCITag{}
	for k, d := range o.tags {
		if tag, ok := strings.CutPrefix(k, prefix); ok {
			out = append(out, meta.RetentionOCITag{Tag: tag, Digest: d, UpdatedAt: o.tagTimes[k]})
		}
	}
	slices.SortFunc(out, func(a, b meta.RetentionOCITag) int { return cmp.Compare(a.Tag, b.Tag) })
	return out
}

func digestCmp(a, b blob.Digest) int { return slices.Compare(a[:], b[:]) }

// RetentionOCIImage implements meta.Retention.
func (s *Store) RetentionOCIImage(_ context.Context, repo, name string) (meta.RetentionOCIImage, error) {
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	img := meta.RetentionOCIImage{Tags: o.imageTags(repo, name), Manifests: []meta.RetentionOCIManifest{}, Links: []meta.RetentionOCILink{}}
	for k, m := range o.manifests {
		if m.Repo != repo || m.Name != name {
			continue
		}
		rm := meta.RetentionOCIManifest{Digest: m.Digest, Subject: m.Subject, Size: m.Size, CreatedAt: m.CreatedAt,
			Children: []blob.Digest{}, Blobs: []blob.Digest{}}
		rm.LastAccessed, _ = s.accessOf(repo, name, meta.OCIDigestVersion(m.Digest))
		for _, r := range o.refs[k] {
			if r.Kind == meta.OCIRefManifest {
				rm.Children = append(rm.Children, r.Digest)
			} else {
				rm.Blobs = append(rm.Blobs, r.Digest)
			}
		}
		slices.SortFunc(rm.Children, digestCmp)
		slices.SortFunc(rm.Blobs, digestCmp)
		img.Manifests = append(img.Manifests, rm)
	}
	slices.SortFunc(img.Manifests, func(a, b meta.RetentionOCIManifest) int { return digestCmp(a.Digest, b.Digest) })
	for _, l := range o.links {
		if l.Repo == repo && l.Name == name {
			img.Links = append(img.Links, meta.RetentionOCILink{Digest: l.Digest, CreatedAt: l.CreatedAt})
		}
	}
	slices.SortFunc(img.Links, func(a, b meta.RetentionOCILink) int { return digestCmp(a.Digest, b.Digest) })
	return img, nil
}

func keptErr(reason string) error { return &meta.RetentionKeptError{Reason: reason} }

// DeleteHostedVersionIf implements meta.Retention.
func (s *Store) DeleteHostedVersionIf(ctx context.Context, c meta.HostedVersionCond) ([]meta.HostedFile, error) {
	if c.Repo == "" || c.Name == "" || c.Version == "" || c.KeepNewer < 1 || c.AgeBefore.IsZero() {
		return nil, fmt.Errorf("retention: hosted version condition: %w", meta.ErrInvalid)
	}
	plan, err := trashPlanOf(ctx)
	if err != nil {
		return nil, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	v, ok := h.versions[hostedKey(c.Repo, c.Name, c.Version)]
	if !ok {
		return nil, notFound("hosted version %s %q %q", c.Repo, c.Name, c.Version)
	}
	st := meta.HostedVersionState{CreatedAt: v.CreatedAt, LastPromotion: s.lastPromotion(c.Repo, c.Name, c.Version),
		Tags: map[string]string{}}
	st.LastAccessed, st.TrackingSince = s.accessOf(c.Repo, c.Name, c.Version)
	st.ImportedAt = s.importedOf(c.Repo, c.Name, c.Version)
	for tag, tv := range h.tags[hostedKey(c.Repo, c.Name)] {
		st.Tags[tag] = tv
	}
	for _, o := range h.versions {
		if o.Repo == c.Repo && o.Name == c.Name {
			st.Versions = append(st.Versions, meta.VersionTime{Version: o.Version, CreatedAt: o.CreatedAt})
		}
	}
	st.InBuild = s.inRecentBuild(c.Repo, c.Name, c.Version, c.KeepBuilds)
	if reason := c.Recheck(st); reason != "" {
		return nil, keptErr(reason)
	}
	delete(h.versions, hostedKey(c.Repo, c.Name, c.Version))
	removed := h.dropTags(c.Repo, c.Name, c.Version)
	files := h.deleteFiles(c.Repo, func(f meta.HostedFile) bool { return f.Name == c.Name && f.Version == c.Version })
	s.dropAccess(c.Repo, c.Name, c.Version)
	h.toTrash(plan, c.Repo, []meta.HostedVersion{v}, true, files, removed)
	return files, nil
}

// DeleteHostedFileIf implements meta.Retention.
func (s *Store) DeleteHostedFileIf(ctx context.Context, c meta.HostedFileCond) (meta.HostedFile, error) {
	if c.Repo == "" || c.Path == "" || c.Digest.IsZero() || c.AgeBefore.IsZero() || c.KeepNewer < 0 {
		return meta.HostedFile{}, fmt.Errorf("retention: hosted file condition: %w", meta.ErrInvalid)
	}
	plan, err := trashPlanOf(ctx)
	if err != nil {
		return meta.HostedFile{}, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	f, ok := h.files[hostedKey(c.Repo, c.Path)]
	if !ok {
		return meta.HostedFile{}, notFound("hosted file %s %q", c.Repo, c.Path)
	}
	st := meta.HostedFileState{Digest: f.Digest, CreatedAt: f.CreatedAt, Version: f.Version, LastPromotion: s.lastPromotion(c.Repo, c.Path, "")}
	st.LastAccessed, st.TrackingSince = s.accessOf(c.Repo, c.Path, "")
	st.ImportedAt = s.importedOf(c.Repo, c.Path, "")
	dir := meta.Dir(c.Path)
	for _, o := range h.files {
		if rest, ok := strings.CutPrefix(o.Path, dir); o.Repo == c.Repo && o.Version == "" && ok && !strings.Contains(rest, "/") {
			st.Siblings = append(st.Siblings, meta.VersionTime{Version: o.Path, CreatedAt: o.CreatedAt})
		}
	}
	st.InBuild = s.inRecentBuild(c.Repo, c.Path, "", c.KeepBuilds)
	if reason := c.Recheck(st); reason != "" {
		return meta.HostedFile{}, keptErr(reason)
	}
	delete(h.files, hostedKey(c.Repo, c.Path))
	h.changed(c.Repo, time.Time{})
	s.dropAccess(c.Repo, c.Path, "")
	var versions []meta.HostedVersion
	if v, ok := h.versions[hostedKey(c.Repo, f.Name, f.Version)]; ok && f.Version != "" {
		versions = append(versions, v)
	}
	h.toTrash(plan, c.Repo, versions, false, []meta.HostedFile{f}, nil)
	return cloneHostedFile(f), nil
}

// DeleteSnapshotBuildIf implements meta.Retention.
func (s *Store) DeleteSnapshotBuildIf(ctx context.Context, c meta.SnapshotBuildCond) ([]meta.HostedFile, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	plan, err := trashPlanOf(ctx)
	if err != nil {
		return nil, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	v, ok := h.versions[hostedKey(c.Repo, c.Name, c.Version)]
	if !ok {
		return nil, notFound("hosted version %s %q %q", c.Repo, c.Name, c.Version)
	}
	var st meta.SnapshotBuildState
	for _, f := range h.files {
		if f.Repo == c.Repo && f.Name == c.Name && f.Version == c.Version {
			st.Files = append(st.Files, f)
			if slices.Contains(c.Newer, f.Path) {
				st.NewerStored++
			}
		}
	}
	st.ImportedAt = s.importedOf(c.Repo, c.Name, c.Version)
	if reason := c.Recheck(st); reason != "" {
		return nil, keptErr(reason)
	}
	build := make(map[string]bool, len(c.Files))
	for _, f := range c.Files {
		build[f.Path] = true
	}
	files := h.deleteFiles(c.Repo, func(f meta.HostedFile) bool { return f.Name == c.Name && f.Version == c.Version && build[f.Path] })
	h.toTrash(plan, c.Repo, []meta.HostedVersion{v}, false, files, nil)
	return files, nil
}

// DeleteArtifactsIf implements meta.Retention.
func (s *Store) DeleteArtifactsIf(_ context.Context, c meta.CachedCond) ([]meta.Artifact, error) {
	if c.Repo == "" || c.Ecosystem == "" || c.Name == "" || c.Version == "" || c.CreatedBefore.IsZero() || c.UnusedBefore.IsZero() {
		return nil, fmt.Errorf("retention: cached version condition: %w", meta.ErrInvalid)
	}
	m := s.MemStore
	m.mu.Lock()
	defer m.mu.Unlock()
	want := coord.Coordinates{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version}
	var keys []string
	var st meta.CachedState
	for k, a := range m.arts {
		if a.Repo == c.Repo && a.Coordinates == want {
			keys = append(keys, k)
			if t := dbTime(a.CreatedAt); t.After(st.CreatedAt) {
				st.CreatedAt = t
			}
		}
	}
	if len(keys) == 0 {
		return nil, notFound("cached %s %s", c.Repo, want)
	}
	st.LastAccessed, st.TrackingSince = s.accessOf(c.Repo, c.Name, c.Version)
	st.ImportedAt = s.importedOf(c.Repo, c.Name, c.Version)
	if c.NameWide {
		r := &s.ret
		r.mu.Lock()
		prefix := hostedKey(c.Repo, c.Name, "")
		for k, t := range r.access {
			if strings.HasPrefix(k, prefix) && t.After(st.LastAccessed) {
				st.LastAccessed = t
			}
		}
		r.mu.Unlock()
	}
	if reason := c.Recheck(st); reason != "" {
		return nil, keptErr(reason)
	}
	out := make([]meta.Artifact, 0, len(keys))
	for _, k := range keys {
		out = append(out, m.arts[k])
		delete(m.arts, k)
	}
	if meta.CachedFileIsDocument(c.Ecosystem) {
		delete(m.docs, c.Repo+"\x00"+c.Name)
	}
	slices.SortFunc(out, func(a, b meta.Artifact) int { return cmp.Compare(a.Filename, b.Filename) })
	s.dropAccess(c.Repo, c.Name, c.Version)
	return out, nil
}

// DeleteOCITagIf implements meta.Retention.
func (s *Store) DeleteOCITagIf(_ context.Context, c meta.OCITagCond) error {
	if c.Repo == "" || c.Name == "" || c.Tag == "" || c.Digest.IsZero() || c.UpdatedBefore.IsZero() || c.KeepNewer < 1 {
		return fmt.Errorf("retention: oci tag condition: %w", meta.ErrInvalid)
	}
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	k := ociKey(c.Repo, c.Name, c.Tag)
	d, ok := o.tags[k]
	if !ok {
		return notFound("oci tag %s %s:%s", c.Repo, c.Name, c.Tag)
	}
	st := meta.OCITagState{Digest: d, UpdatedAt: o.tagTimes[k], Tags: o.imageTags(c.Repo, c.Name)}
	st.InBuild = s.inRecentBuild(c.Repo, c.Name, meta.OCIDigestVersion(d), c.KeepBuilds)
	if reason := c.Recheck(st); reason != "" {
		return keptErr(reason)
	}
	delete(o.tags, k)
	return nil
}

// DeleteOCIManifestIf implements meta.Retention.
func (s *Store) DeleteOCIManifestIf(_ context.Context, c meta.OCIManifestCond) ([]string, error) {
	if c.Repo == "" || c.Name == "" || c.Digest.IsZero() || c.CreatedBefore.IsZero() || c.UnusedBefore.IsZero() {
		return nil, fmt.Errorf("retention: oci manifest condition: %w", meta.ErrInvalid)
	}
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	key := ociKey(c.Repo, c.Name, c.Digest.String())
	m, ok := o.manifests[key]
	if !ok {
		return nil, notFound("oci manifest %s %q %s", c.Repo, c.Name, c.Digest)
	}
	version := meta.OCIDigestVersion(c.Digest)
	st := meta.OCIManifestState{CreatedAt: m.CreatedAt, Tags: []string{}}
	st.LastAccessed, st.TrackingSince = s.accessOf(c.Repo, c.Name, version)
	for _, t := range o.imageTags(c.Repo, c.Name) {
		if t.Digest == c.Digest {
			st.Tags = append(st.Tags, t.Tag)
		}
	}
	st.ReferencedBy = o.countRefs(c.Repo, c.Name, meta.OCIRefManifest, c.Digest)
	for _, sd := range meta.OCISubjects(m.Subject, st.Tags) {
		if s.ociLive(c, sd, st.TrackingSince, meta.MaxOCISubjectDepth) {
			st.SubjectLive = true
			break
		}
	}
	st.InBuild = s.inRecentBuild(c.Repo, c.Name, version, c.KeepBuilds)
	if reason := c.Recheck(st); reason != "" {
		return nil, keptErr(reason)
	}
	for _, t := range st.Tags {
		delete(o.tags, ociKey(c.Repo, c.Name, t))
	}
	delete(o.manifests, key)
	delete(o.refs, key)
	s.dropAccess(c.Repo, c.Name, version)
	return st.Tags, nil
}

// ociLive reports whether manifest d of c's image is held and kept alive:
// tagged (other than by a fallback tag), referenced as a child, used since
// c.UnusedBefore, or itself a referrer of a live manifest, following at
// most depth hops. The caller holds s.oci.mu.
func (s *Store) ociLive(c meta.OCIManifestCond, d blob.Digest, since time.Time, depth int) bool {
	o := &s.oci
	m, ok := o.manifests[ociKey(c.Repo, c.Name, d.String())]
	if !ok {
		return false
	}
	if depth == 0 {
		// A chain longer than the bound is assumed live: keep.
		return true
	}
	var tags []string
	for _, t := range o.imageTags(c.Repo, c.Name) {
		if t.Digest == d {
			if !meta.IsFallbackTag(t.Tag) || meta.MatchOCITag(c.Immutable, t.Tag) {
				return true
			}
			tags = append(tags, t.Tag)
		}
	}
	if s.inRecentBuild(c.Repo, c.Name, meta.OCIDigestVersion(d), c.KeepBuilds) || o.countRefs(c.Repo, c.Name, meta.OCIRefManifest, d) > 0 {
		return true
	}
	acc, _ := s.accessOf(c.Repo, c.Name, meta.OCIDigestVersion(d))
	if !meta.LastUse(acc, m.CreatedAt, since).Before(c.UnusedBefore) {
		return true
	}
	for _, sd := range meta.OCISubjects(m.Subject, tags) {
		if s.ociLive(c, sd, since, depth-1) {
			return true
		}
	}
	return false
}

// countRefs counts the manifests of an image referencing d as kind; the
// caller holds o.mu.
func (o *ociContent) countRefs(repo, name, kind string, d blob.Digest) int {
	n := 0
	for k, refs := range o.refs {
		m, ok := o.manifests[k]
		if !ok || m.Repo != repo || m.Name != name {
			continue
		}
		for _, r := range refs {
			if r.Kind == kind && r.Digest == d {
				n++
			}
		}
	}
	return n
}

// DeleteOCIBlobLinkIf implements meta.Retention.
func (s *Store) DeleteOCIBlobLinkIf(_ context.Context, c meta.OCILinkCond) error {
	if c.Repo == "" || c.Name == "" || c.Digest.IsZero() || c.CreatedBefore.IsZero() {
		return fmt.Errorf("retention: oci blob link condition: %w", meta.ErrInvalid)
	}
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	k := ociKey(c.Repo, c.Name, c.Digest.String())
	l, ok := o.links[k]
	if !ok {
		return notFound("oci blob link %s %q %s", c.Repo, c.Name, c.Digest)
	}
	if reason := c.Recheck(l.CreatedAt, o.countRefs(c.Repo, c.Name, meta.OCIRefBlob, c.Digest)); reason != "" {
		return keptErr(reason)
	}
	delete(o.links, k)
	delete(o.unsized, k)
	return nil
}

// unitExists reports whether the unit an access row names exists.
func (s *Store) unitExists(repo, kind, name, version string) bool {
	switch kind {
	case meta.RetentionKindVersion:
		h := &s.hosted
		h.mu.Lock()
		defer h.mu.Unlock()
		_, ok := h.versions[hostedKey(repo, name, version)]
		return ok
	case meta.RetentionKindFile:
		h := &s.hosted
		h.mu.Lock()
		defer h.mu.Unlock()
		_, ok := h.files[hostedKey(repo, name)]
		return ok && version == ""
	case meta.RetentionKindCached:
		m := s.MemStore
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, a := range m.arts {
			if a.Repo == repo && a.Coordinates.Name == name && a.Coordinates.Version == version {
				return true
			}
		}
		return false
	default:
		o := &s.oci
		o.mu.Lock()
		defer o.mu.Unlock()
		for _, m := range o.manifests {
			if m.Repo == repo && m.Name == name && meta.OCIDigestVersion(m.Digest) == version {
				return true
			}
		}
		return false
	}
}

// SweepOrphanAccess implements meta.Retention.
func (s *Store) SweepOrphanAccess(_ context.Context, repo, kind string, before time.Time, limit int) (int64, error) {
	if limit < 1 || limit > 10000 {
		return 0, fmt.Errorf("retention: limit %d: %w", limit, meta.ErrInvalid)
	}
	switch kind {
	case meta.RetentionKindVersion, meta.RetentionKindFile, meta.RetentionKindCached, meta.RetentionKindManifest:
	default:
		return 0, fmt.Errorf("retention: unit kind %q: %w", kind, meta.ErrInvalid)
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	type key struct{ k, name, version string }
	var cands []key
	prefix := hostedKey(repo, "")
	for k, t := range r.access {
		if rest, ok := strings.CutPrefix(k, prefix); ok && t.Before(before) {
			name, version, _ := strings.Cut(rest, "\x00")
			cands = append(cands, key{k, name, version})
		}
	}
	r.mu.Unlock()
	slices.SortFunc(cands, func(a, b key) int { return cmp.Compare(a.k, b.k) })
	var n int64
	for _, c := range cands {
		if n == int64(limit) {
			break
		}
		if s.unitExists(repo, kind, c.name, c.version) {
			continue
		}
		r.mu.Lock()
		if t, ok := r.access[c.k]; ok && t.Before(before) {
			delete(r.access, c.k)
			delete(r.downloads, c.k)
			n++
		}
		r.mu.Unlock()
	}
	return n, nil
}

// SweepOrphanFacts implements meta.Retention.
func (s *Store) SweepOrphanFacts(_ context.Context, before time.Time) (int64, error) {
	// The coordinates are collected first, so factsHeld takes the other
	// locks with no fact lock held.
	facts := map[coord.Coordinates]bool{}
	s.attest.mu.Lock()
	for _, a := range s.attest.rows {
		facts[a.Coordinates] = true
	}
	s.attest.mu.Unlock()
	s.sboms.mu.Lock()
	for _, b := range s.sboms.rows {
		facts[b.Coordinates] = true
	}
	s.sboms.mu.Unlock()
	s.vex.mu.Lock()
	for _, d := range s.vex.rows {
		facts[d.Coordinates] = true
	}
	s.vex.mu.Unlock()
	s.inspect.mu.Lock()
	for k := range s.inspect.rows {
		facts[k.c] = true
	}
	s.inspect.mu.Unlock()
	var n int64
	for c := range facts {
		if s.factsHeld(c) {
			continue
		}
		n += s.inspect.deleteOlder(c, dbTime(before))
		n += s.attest.deleteOlder(c, dbTime(before))
		if d := s.sboms.deleteOlder(c, dbTime(before)); d > 0 {
			n += d
			s.scans.bump()
		}
		if d := s.vex.deleteOlder(c, dbTime(before)); d > 0 {
			n += d
			s.scans.bump()
		}
	}
	return n, nil
}

// factsHeld reports whether any repository still holds coordinates c.
func (s *Store) factsHeld(c coord.Coordinates) bool {
	h := &s.hosted
	h.mu.Lock()
	for _, v := range h.versions {
		if v.Name == c.Name && v.Version == c.Version {
			h.mu.Unlock()
			return true
		}
	}
	h.mu.Unlock()
	m := s.MemStore
	m.mu.Lock()
	for _, a := range m.arts {
		if a.Coordinates == c {
			m.mu.Unlock()
			return true
		}
	}
	m.mu.Unlock()
	o := &s.oci
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, mf := range o.manifests {
		if meta.OCIDigestVersion(mf.Digest) == c.Version {
			return true
		}
	}
	return false
}

// StartRetentionRun implements meta.Retention.
func (s *Store) StartRetentionRun(_ context.Context, run meta.RetentionRun) (int64, error) {
	if err := checkRetentionRun(run, true); err != nil {
		return 0, err
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	run.ID = int64(len(r.runs) + 1)
	run.StartedAt, _ = s.GCClock(context.Background())
	run.State = meta.RetentionRunning
	run.FinishedAt = time.Time{}
	r.runs = append(r.runs, run)
	return run.ID, nil
}

func checkRetentionRun(run meta.RetentionRun, starting bool) error {
	switch {
	case run.Mode != meta.RetentionModeDryRun && run.Mode != meta.RetentionModeDelete:
		return fmt.Errorf("retention run: mode %q: %w", run.Mode, meta.ErrInvalid)
	case run.Trigger == "" || run.Principal == "":
		return fmt.Errorf("retention run: trigger and principal are required: %w", meta.ErrInvalid)
	case !starting && run.State != meta.RetentionRunning && run.State != meta.RetentionDone && run.State != meta.RetentionFailed:
		return fmt.Errorf("retention run: state %q: %w", run.State, meta.ErrInvalid)
	}
	return nil
}

// FinishRetentionRun implements meta.Retention.
func (s *Store) FinishRetentionRun(_ context.Context, run meta.RetentionRun) error {
	if err := checkRetentionRun(run, false); err != nil {
		return err
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	if run.ID < 1 || run.ID > int64(len(r.runs)) || r.runs[run.ID-1].ID != run.ID {
		return notFound("retention run %d", run.ID)
	}
	old := r.runs[run.ID-1]
	run.StartedAt, run.Mode, run.Trigger, run.Principal = old.StartedAt, old.Mode, old.Trigger, old.Principal
	run.FinishedAt, _ = s.GCClock(context.Background())
	r.runs[run.ID-1] = run
	return nil
}

// AddRetentionItems implements meta.Retention.
func (s *Store) AddRetentionItems(_ context.Context, items []meta.RetentionItem) error {
	for _, it := range items {
		if it.RunID <= 0 || it.Repo == "" || it.Kind == "" || it.Name == "" || it.Action == "" || it.Bytes < 0 ||
			!storableAll(it.Repo, it.Ecosystem, it.Kind, it.Name, it.Version, it.Action, it.Reason) {
			return fmt.Errorf("retention item %s %q: %w", it.Repo, it.Name, meta.ErrInvalid)
		}
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, it := range items {
		r.nextSeq++
		it.Age, it.LastUsed = dbTime(it.Age), dbTime(it.LastUsed)
		r.items = append(r.items, retentionItemRow{seq: r.nextSeq, RetentionItem: it})
	}
	return nil
}

// ListRetentionRuns implements meta.Retention.
func (s *Store) ListRetentionRuns(_ context.Context, limit int) ([]meta.RetentionRun, error) {
	if limit < 1 || limit > 10000 {
		return nil, fmt.Errorf("retention: limit %d: %w", limit, meta.ErrInvalid)
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []meta.RetentionRun{}
	for i := len(r.runs) - 1; i >= 0 && len(out) < limit; i-- {
		if r.runs[i].ID != 0 {
			out = append(out, r.runs[i])
		}
	}
	return out, nil
}

// GetRetentionRun implements meta.Retention.
func (s *Store) GetRetentionRun(_ context.Context, id int64) (meta.RetentionRun, error) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	if id < 1 || id > int64(len(r.runs)) || r.runs[id-1].ID == 0 {
		return meta.RetentionRun{}, notFound("retention run %d", id)
	}
	return r.runs[id-1], nil
}

// ListRetentionItems implements meta.Retention.
func (s *Store) ListRetentionItems(_ context.Context, f meta.RetentionItemFilter) (meta.RetentionItemPage, error) {
	page := meta.RetentionItemPage{Items: []meta.RetentionItem{}, Seqs: []int64{}}
	if f.Limit < 1 || f.Limit > 10000 {
		return page, fmt.Errorf("retention: limit %d: %w", f.Limit, meta.ErrInvalid)
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, it := range r.items {
		if it.RunID != f.RunID || it.seq <= f.After || (f.Repo != "" && it.Repo != f.Repo) || (f.Action != "" && it.Action != f.Action) {
			continue
		}
		page.Items, page.Seqs = append(page.Items, it.RetentionItem), append(page.Seqs, it.seq)
		if len(page.Items) == f.Limit {
			break
		}
	}
	return page, nil
}

// PurgeRetentionHistory implements meta.Retention.
func (s *Store) PurgeRetentionHistory(_ context.Context, before time.Time) error {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	gone := map[int64]bool{}
	for i, run := range r.runs {
		if run.ID != 0 && run.StartedAt.Before(before) &&
			(run.State != meta.RetentionRunning || run.StartedAt.Before(before.Add(-meta.RetentionRunningGrace))) {
			gone[run.ID] = true
			r.runs[i] = meta.RetentionRun{}
		}
	}
	r.items = slices.DeleteFunc(r.items, func(it retentionItemRow) bool { return gone[it.RunID] })
	return nil
}

// ArmRetention implements meta.Retention.
func (s *Store) ArmRetention(_ context.Context, repo, hash string, now time.Time) (time.Time, error) {
	if repo == "" || hash == "" {
		return time.Time{}, fmt.Errorf("retention: arming needs a repository and a hash: %w", meta.ErrInvalid)
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	if a, ok := r.arming[repo]; ok && a.hash == hash {
		return a.since, nil
	}
	r.arming[repo] = armRow{hash: hash, since: dbTime(now)}
	return dbTime(now), nil
}

// SetPreRetentionSessions sets what PreRetentionSessions reports.
func (s *Store) SetPreRetentionSessions(names ...string) {
	s.ret.mu.Lock()
	defer s.ret.mu.Unlock()
	s.ret.preRetention = names
}

// PreRetentionSessions implements meta.Retention.
func (s *Store) PreRetentionSessions(context.Context) ([]string, error) {
	s.ret.mu.Lock()
	defer s.ret.mu.Unlock()
	return append([]string{}, s.ret.preRetention...), nil
}

// SetAccessTracking implements meta.Retention.
func (s *Store) SetAccessTracking(_ context.Context, enabled bool) (time.Time, error) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	if enabled && r.trackingOff {
		r.since = dbTime(time.Now())
	}
	r.trackingOff = !enabled
	return r.since, nil
}

// PruneRetentionArmingSuffix implements meta.Retention.
func (s *Store) PruneRetentionArmingSuffix(_ context.Context, suffix string, keep []string) error {
	if suffix == "" {
		return fmt.Errorf("retention: pruning arming by suffix needs a suffix: %w", meta.ErrInvalid)
	}
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	for repo := range r.arming {
		if strings.HasSuffix(repo, suffix) && !slices.Contains(keep, repo) {
			delete(r.arming, repo)
		}
	}
	return nil
}

// PruneRetentionArming implements meta.Retention.
func (s *Store) PruneRetentionArming(_ context.Context, repos []string) error {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	for repo := range r.arming {
		if !slices.Contains(repos, repo) {
			delete(r.arming, repo)
		}
	}
	return nil
}

// touchAccess records a use of a unit at at unless a later one is
// recorded, as a write that counts as a use does in its transaction (an
// OCI promotion); the caller holds no retention lock.
func (s *Store) touchAccess(repo, name, version string, at time.Time) {
	r := &s.ret
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	if k := hostedKey(repo, name, version); r.access[k].Before(at) {
		r.access[k] = dbTime(at)
	}
}

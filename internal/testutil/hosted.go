package testutil

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// hosted is the in-memory meta.Hosted of Store, with the documented
// semantics (atomic publishes, redeploy checks, cascading deletes), so
// that Servers sharing one Store share hosted content like replicas
// sharing a database. One mutex makes every publish atomic, so of two
// racing publishes of the same version exactly one wins.
type hosted struct {
	mu       sync.Mutex
	versions map[string]meta.HostedVersion // by hostedKey(repo, name, version)
	files    map[string]meta.HostedFile    // by hostedKey(repo, path)
	tags     map[string]map[string]string  // by hostedKey(repo, name): tag to version
	claims   map[string]meta.HostedClaim   // by hostedKey(repo, name)
	// revisions are the repositories' revision markers
	// (meta.Hosted.HostedRevision), advanced by changed.
	revisions map[string]time.Time
	// trash are the entries of the trash can (trash.go), by id, and
	// trashSeq the last id given.
	trash    map[int64]meta.TrashEntry
	trashSeq int64
}

// changed advances repo's revision marker as a statement that changed
// its files does in Postgres (migration 0037): to the latest of what it
// held, the clock and at, the newest time a written file carries (zero
// for a deletion). h.mu is held.
func (h *hosted) changed(repo string, at time.Time) {
	if h.revisions == nil {
		h.revisions = map[string]time.Time{}
	}
	rev := h.revisions[repo]
	for _, t := range []time.Time{time.Now(), at} {
		if t = dbTime(t); t.After(rev) {
			rev = t
		}
	}
	h.revisions[repo] = rev
}

// HostedRevision implements meta.Hosted.
func (s *Store) HostedRevision(_ context.Context, repo string) (time.Time, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.revisions[repo], nil
}

func (h *hosted) init() {
	if h.versions == nil {
		h.versions = map[string]meta.HostedVersion{}
		h.files = map[string]meta.HostedFile{}
		h.tags = map[string]map[string]string{}
		h.claims = map[string]meta.HostedClaim{}
	}
}

func hostedKey(parts ...string) string { return strings.Join(parts, "\x00") }

func cloneHostedFile(f meta.HostedFile) meta.HostedFile {
	f.SHA1, f.SHA512 = bytes.Clone(f.SHA1), bytes.Clone(f.SHA512)
	f.Properties = cloneProperties(f.Properties)
	return f
}

func cloneHostedVersion(v meta.HostedVersion) meta.HostedVersion {
	v.Metadata = bytes.Clone(v.Metadata)
	v.Properties = cloneProperties(v.Properties)
	return v
}

// cloneProperties is p as Postgres gives it back: nil for none.
func cloneProperties(p meta.Properties) meta.Properties {
	if len(p) == 0 {
		return nil
	}
	return maps.Clone(p)
}

func notFound(format string, args ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), meta.ErrNotFound)
}

// PutHosted implements meta.Hosted.
func (s *Store) PutHosted(ctx context.Context, p meta.HostedPublish) (meta.HostedPutResult, error) {
	res, forget, err := s.putHosted(ctx, p)
	if err == nil && len(forget) > 0 {
		// Outside the hosted lock, as a promotion forgets them.
		s.forgetDecisions(forget)
	}
	return res, err
}

// putHosted is PutHosted under the hosted lock. forget are the
// coordinates whose decisions a publish that creates or replaces a version
// drops: p.Forget and the other versions of the files it replaced
// (meta.HostedPublish.ForgetMoved).
func (s *Store) putHosted(_ context.Context, p meta.HostedPublish) (meta.HostedPutResult, []coord.Coordinates, error) {
	return s.putHostedWith(p, nil, nil)
}

// putHostedWith is putHosted with two steps of a restore from the trash,
// both under the hosted lock: before runs first and its error fails the
// publish, after runs once everything is written.
func (s *Store) putHostedWith(p meta.HostedPublish, before func(*hosted) error, after func(*hosted)) (_ meta.HostedPutResult, _ []coord.Coordinates, err error) {
	p, err = p.Normalize()
	if err != nil {
		return meta.HostedPutResult{}, nil, err
	}
	refs := make([]meta.BlobRef, len(p.Files))
	for i, f := range p.Files {
		refs[i] = meta.BlobRef{Digest: f.Digest, Pin: f.Pin}
		p.Files[i].Pin = 0
	}
	release, err := s.guardRefs(refs...)
	if err != nil {
		return meta.HostedPutResult{}, nil, fmt.Errorf("hosted publish %s %q: %w", p.Repo, p.Name, err)
	}
	defer release()
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	if before != nil {
		if err := before(h); err != nil {
			return meta.HostedPutResult{}, nil, err
		}
	}
	if after != nil {
		defer func() {
			if err == nil {
				after(h)
			}
		}()
	}
	var res meta.HostedPutResult
	created := false
	if v := p.Version; v != nil {
		stored, ok := h.versions[hostedKey(p.Repo, p.Name, v.Version)]
		if ok && p.CheckVersion != nil {
			if err := p.CheckVersion(cloneHostedVersion(stored)); err != nil {
				return meta.HostedPutResult{}, nil, fmt.Errorf("hosted publish %s %q: version %q: %w", p.Repo, p.Name, v.Version, err)
			}
		}
		if ok && !p.AddToVersion {
			if !p.Redeploy {
				return meta.HostedPutResult{}, nil, &meta.ExistsError{Repo: p.Repo, Name: p.Name, Version: v.Version}
			}
			res.Replaced = true
		}
		var existing []meta.HostedFile
		for _, f := range h.files {
			if f.Repo == p.Repo && f.Name == p.Name && f.Version == v.Version {
				existing = append(existing, f)
			}
		}
		res.Superseded = p.Supersedes(existing)
		if len(res.Superseded) > 0 {
			if !p.Redeploy {
				e := res.Superseded[0]
				return meta.HostedPutResult{}, nil, &meta.ExistsError{Repo: p.Repo, Name: p.Name, Version: e.Version, Path: e.Path}
			}
			res.Replaced = true
		}
		if res.Replaced {
			res.Removed = p.Unlisted(existing)
		}
	}
	for _, f := range p.Files {
		if _, ok := h.files[hostedKey(p.Repo, f.Path)]; ok {
			if !p.Redeploy {
				return meta.HostedPutResult{}, nil, &meta.ExistsError{Repo: p.Repo, Name: p.Name, Version: f.Version, Path: f.Path}
			}
			res.Replaced = true
		}
	}
	// nsDelta is what the publish adds to its own namespace: a replaced or
	// superseded file of another namespace frees bytes there, not here.
	ns := meta.HostedNamespace(p.Name)
	var delta, nsDelta int64
	for _, f := range p.Files {
		delta += f.Size
		nsDelta += f.Size
		if old, ok := h.files[hostedKey(p.Repo, f.Path)]; ok {
			delta -= old.Size
			if meta.HostedNamespace(old.Name) == ns {
				nsDelta -= old.Size
			}
		}
	}
	for _, f := range append(slices.Clone(res.Superseded), res.Removed...) {
		delta -= f.Size
		if meta.HostedNamespace(f.Name) == ns {
			nsDelta -= f.Size
		}
	}
	if err := overQuota(p.Repo, h.bytes(p.Repo), delta, p.MaxBytes); err != nil {
		return meta.HostedPutResult{}, nil, err
	}
	if err := overNamespaceQuota(p.Repo, ns, h.namespaceBytes, nsDelta, p.NamespaceMaxBytes); err != nil {
		return meta.HostedPutResult{}, nil, err
	}
	// Every check passed: write it all.
	if k := hostedKey(p.Repo, p.Name); p.Claim {
		if _, ok := h.claims[k]; !ok {
			h.claims[k] = meta.HostedClaim{Repo: p.Repo, Name: p.Name, ClaimedAt: p.Time, ClaimedBy: p.Actor}
		}
	}
	// keep is whether a version published again keeps its properties if its
	// files are the same.
	keep := false
	if v := p.Version; v != nil {
		k := hostedKey(p.Repo, p.Name, v.Version)
		held, exists := h.versions[k]
		created = !exists
		if !exists || !p.AddToVersion {
			next := cloneHostedVersion(*v)
			if keep = exists && v.Properties == nil; keep {
				next.Properties = held.Properties
			}
			h.versions[k] = next
		}
	}
	rebuilt := len(res.Superseded) > 0
	changed := len(res.Removed) > 0
	replaced := append(slices.Clone(res.Superseded), res.Removed...)
	for _, f := range replaced {
		delete(h.files, hostedKey(p.Repo, f.Path))
	}
	var newest time.Time
	for _, f := range p.Files {
		if old, ok := h.files[hostedKey(p.Repo, f.Path)]; ok {
			replaced = append(replaced, old)
			rebuilt = rebuilt || old.Digest != f.Digest
			f.Properties = f.CarriedProperties(old)
			if p.KeepNewerFileTimes && old.CreatedAt.After(f.CreatedAt) {
				f.CreatedAt = old.CreatedAt
			}
		} else {
			changed = true
		}
		h.files[hostedKey(p.Repo, f.Path)] = cloneHostedFile(f)
		if f.CreatedAt.After(newest) {
			newest = f.CreatedAt
		}
	}
	if v := p.Version; rebuilt && p.AddToVersion || keep && (rebuilt || changed) {
		k := hostedKey(p.Repo, p.Name, v.Version)
		held := h.versions[k]
		held.Properties = cloneProperties(v.Properties)
		h.versions[k] = held
	}
	if len(replaced) > 0 || len(p.Files) > 0 {
		h.changed(p.Repo, newest)
	}
	if len(p.DistTags) > 0 {
		k := hostedKey(p.Repo, p.Name)
		if h.tags[k] == nil {
			h.tags[k] = map[string]string{}
		}
		maps.Copy(h.tags[k], p.DistTags)
	}
	if !res.Replaced && !created && !p.ForgetAdded {
		return res, nil, nil
	}
	return res, p.ForgetMoved(replaced), nil
}

// GetHostedVersion implements meta.Hosted.
func (s *Store) GetHostedVersion(_ context.Context, repo, name, version string) (meta.HostedVersion, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.versions[hostedKey(repo, name, version)]
	if !ok {
		return meta.HostedVersion{}, notFound("hosted version %s %q %q", repo, name, version)
	}
	return cloneHostedVersion(v), nil
}

// ListHostedVersions implements meta.Hosted.
func (s *Store) ListHostedVersions(_ context.Context, repo, name string) ([]meta.HostedVersion, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []meta.HostedVersion{}
	for _, v := range h.versions {
		if v.Repo == repo && v.Name == name {
			out = append(out, cloneHostedVersion(v))
		}
	}
	slices.SortFunc(out, func(a, b meta.HostedVersion) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.Version, b.Version))
	})
	return out, nil
}

// ListHostedVersionSummaries implements meta.Hosted.
func (s *Store) ListHostedVersionSummaries(ctx context.Context, repo, name string) ([]meta.HostedVersionSummary, error) {
	vs, err := s.ListHostedVersions(ctx, repo, name)
	if err != nil {
		return nil, err
	}
	out := make([]meta.HostedVersionSummary, len(vs))
	for i, v := range vs {
		out[i] = meta.HostedVersionSummary{Version: v.Version, Deprecated: v.Deprecated, CreatedAt: v.CreatedAt}
	}
	return out, nil
}

// ListHostedVersionSummariesOf implements meta.Hosted.
func (s *Store) ListHostedVersionSummariesOf(ctx context.Context, repo string, names []string) (map[string][]meta.HostedVersionSummary, error) {
	out := map[string][]meta.HostedVersionSummary{}
	for _, n := range names {
		vs, err := s.ListHostedVersionSummaries(ctx, repo, n)
		if err != nil {
			return nil, err
		}
		if len(vs) > 0 {
			out[n] = vs
		}
	}
	return out, nil
}

// ListHostedNames implements meta.Hosted.
func (s *Store) ListHostedNames(_ context.Context, f meta.HostedNameFilter) ([]string, error) {
	out := []string{}
	if f.Repo == "" || !storableAll(f.Repo, f.Prefix, f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	h := &s.hosted
	h.mu.Lock()
	seen := map[string]bool{}
	add := func(repo, name string) {
		if repo == f.Repo && name > f.After && strings.HasPrefix(name, f.Prefix) && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, v := range h.versions {
		add(v.Repo, v.Name)
	}
	for _, x := range h.files {
		add(x.Repo, x.Name)
	}
	h.mu.Unlock()
	slices.Sort(out)
	return out[:min(len(out), limit)], nil
}

// GetHostedFile implements meta.Hosted.
func (s *Store) GetHostedFile(_ context.Context, repo, path string) (meta.HostedFile, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	f, ok := h.files[hostedKey(repo, path)]
	if !ok {
		return meta.HostedFile{}, notFound("hosted file %s %q", repo, path)
	}
	return cloneHostedFile(f), nil
}

// ListHostedFiles implements meta.Hosted.
func (s *Store) ListHostedFiles(_ context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	out := []meta.HostedFile{}
	if f.Repo == "" || !storableAll(f.Repo, f.Name, f.Version, f.Prefix, f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultArtifactLimit
	}
	h := &s.hosted
	h.mu.Lock()
	for _, x := range h.files {
		if x.Repo == f.Repo && (f.Name == "" || x.Name == f.Name) && (f.Version == "" || x.Version == f.Version) && x.Path > f.After && strings.HasPrefix(x.Path, f.Prefix) {
			out = append(out, cloneHostedFile(x))
		}
	}
	h.mu.Unlock()
	slices.SortFunc(out, func(a, b meta.HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	return out[:min(len(out), limit)], nil
}

// ListHostedFolder implements meta.HostedFolders.
func (s *Store) ListHostedFolder(_ context.Context, f meta.HostedFolderFilter) ([]meta.HostedEntry, error) {
	start, err := f.Start()
	if err != nil {
		return nil, err
	}
	out := []meta.HostedEntry{}
	if f.Repo == "" || !storableAll(f.Repo, f.Folder, f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultArtifactLimit
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	below := map[string]int{}
	for _, x := range h.files {
		if x.Repo != f.Repo || !strings.HasPrefix(x.Path, f.Folder) {
			continue
		}
		name, _, folder := strings.Cut(x.Path[len(f.Folder):], "/")
		dir := f.Folder + name + "/"
		if folder {
			below[dir]++
		}
		if x.Path < start {
			continue
		}
		if folder {
			if !slices.ContainsFunc(out, func(e meta.HostedEntry) bool { return e.Path == dir }) {
				out = append(out, meta.HostedEntry{Path: dir, Folder: true})
			}
			continue
		}
		out = append(out, meta.HostedEntry{Path: x.Path, File: cloneHostedFile(x)})
	}
	for i, e := range out {
		if n := below[e.Path]; e.Folder {
			out[i].Files, out[i].More = min(n, meta.MaxFolderCount), n > meta.MaxFolderCount
		}
	}
	slices.SortFunc(out, func(a, b meta.HostedEntry) int { return cmp.Compare(a.Path, b.Path) })
	return out[:min(len(out), limit)], nil
}

// GetHostedDistTags implements meta.Hosted.
func (s *Store) GetHostedDistTags(_ context.Context, repo, name string) (map[string]string, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	out := maps.Clone(h.tags[hostedKey(repo, name)])
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

// SetHostedDistTag implements meta.Hosted.
func (s *Store) SetHostedDistTag(_ context.Context, repo, name, tag, version string) error {
	if err := meta.CheckHostedTag(repo, name, tag, version); err != nil {
		return err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	if _, ok := h.versions[hostedKey(repo, name, version)]; !ok {
		return notFound("set dist-tag %s %q %q: version %q", repo, name, tag, version)
	}
	k := hostedKey(repo, name)
	if h.tags[k] == nil {
		h.tags[k] = map[string]string{}
	}
	h.tags[k][tag] = version
	return nil
}

// DeleteHostedDistTag implements meta.Hosted.
func (s *Store) DeleteHostedDistTag(_ context.Context, repo, name, tag string) error {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	tags := h.tags[hostedKey(repo, name)]
	if _, ok := tags[tag]; !ok {
		return notFound("dist-tag %s %q %q", repo, name, tag)
	}
	delete(tags, tag)
	return nil
}

// SetHostedDeprecated implements meta.Hosted.
func (s *Store) SetHostedDeprecated(_ context.Context, repo, name, version, message string) error {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	k := hostedKey(repo, name, version)
	v, ok := h.versions[k]
	switch {
	case !ok:
		return notFound("hosted version %s %q %q", repo, name, version)
	case !storableAll(message):
		return fmt.Errorf("deprecation message: %w", meta.ErrInvalid)
	}
	v.Deprecated = message
	h.versions[k] = v
	return nil
}

// ChangeHostedProperties implements meta.HostedProperties.
func (s *Store) ChangeHostedProperties(_ context.Context, repo, name, version string, c meta.PropertyChange) (meta.PropertyResult, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	v, isVersion := h.versions[hostedKey(repo, name, version)]
	f, isFile := h.files[hostedKey(repo, name)]
	isVersion, isFile = isVersion && version != "", isFile && version == "" && f.Name == name && f.Version == ""
	if !isVersion && !isFile {
		return meta.PropertyResult{}, notFound("properties of %s %q %q", repo, name, version)
	}
	before := meta.Properties{}
	maps.Copy(before, v.Properties)
	if isFile {
		before = meta.Properties{}
		maps.Copy(before, f.Properties)
	}
	next, changed, err := c.Apply(before)
	if err != nil {
		return meta.PropertyResult{}, err
	}
	res := meta.PropertyResult{Properties: next, Before: before, Changed: changed}
	switch {
	case !changed:
	case isVersion:
		v.Properties = cloneProperties(next)
		h.versions[hostedKey(repo, name, version)] = v
	default:
		f.Properties = cloneProperties(next)
		h.files[hostedKey(repo, name)] = f
		h.changed(repo, time.Time{})
	}
	return res, nil
}

// deleteFiles removes the files of repo match selects and returns them by
// path; h.mu is held.
func (h *hosted) deleteFiles(repo string, match func(meta.HostedFile) bool) []meta.HostedFile {
	out := []meta.HostedFile{}
	for k, f := range h.files {
		if f.Repo == repo && match(f) {
			out = append(out, f)
			delete(h.files, k)
		}
	}
	if len(out) > 0 {
		h.changed(repo, time.Time{})
	}
	slices.SortFunc(out, func(a, b meta.HostedFile) int { return cmp.Compare(a.Path, b.Path) })
	return out
}

// DeleteHostedVersion implements meta.Hosted.
func (s *Store) DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]meta.HostedFile, error) {
	plan, err := trashPlanOf(ctx)
	if err != nil {
		return nil, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	k := hostedKey(repo, name, version)
	v, ok := h.versions[k]
	if !ok {
		return nil, notFound("hosted version %s %q %q", repo, name, version)
	}
	delete(h.versions, k)
	removed := h.dropTags(repo, name, version)
	s.dropAccess(repo, name, version)
	files := h.deleteFiles(repo, func(f meta.HostedFile) bool { return f.Name == name && f.Version == version })
	h.toTrash(plan, repo, []meta.HostedVersion{v}, true, files, removed)
	return files, nil
}

// dropTags removes the dist-tags of the package naming version and
// returns them, tag to version. h.mu is held.
func (h *hosted) dropTags(repo, name, version string) map[string]string {
	removed := map[string]string{}
	tags := h.tags[hostedKey(repo, name)]
	for tag, v := range tags {
		if v == version {
			removed[tag] = v
			delete(tags, tag)
		}
	}
	return removed
}

// DeleteHostedFile implements meta.Hosted.
func (s *Store) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	plan, err := trashPlanOf(ctx)
	if err != nil {
		return meta.HostedFile{}, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	k := hostedKey(repo, path)
	f, ok := h.files[k]
	if !ok {
		return meta.HostedFile{}, notFound("hosted file %s %q", repo, path)
	}
	delete(h.files, k)
	h.changed(repo, time.Time{})
	if f.Version == "" {
		s.dropAccess(repo, path, "")
		h.toTrash(plan, repo, nil, false, []meta.HostedFile{f}, nil)
		return f, nil
	}
	var versions []meta.HostedVersion
	if v, ok := h.versions[hostedKey(repo, f.Name, f.Version)]; ok {
		versions = append(versions, v)
	}
	for _, other := range h.files {
		if other.Repo == repo && other.Name == f.Name && other.Version == f.Version {
			h.toTrash(plan, repo, versions, false, []meta.HostedFile{f}, nil)
			return f, nil
		}
	}
	delete(h.versions, hostedKey(repo, f.Name, f.Version))
	removed := h.dropTags(repo, f.Name, f.Version)
	s.dropAccess(repo, f.Name, f.Version)
	h.toTrash(plan, repo, versions, true, []meta.HostedFile{f}, removed)
	return f, nil
}

// DeleteHostedPackage implements meta.Hosted.
func (s *Store) DeleteHostedPackage(ctx context.Context, repo, name string) ([]meta.HostedFile, error) {
	plan, err := trashPlanOf(ctx)
	if err != nil {
		return nil, err
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	var versions []meta.HostedVersion
	for k, v := range h.versions {
		if v.Repo == repo && v.Name == name {
			delete(h.versions, k)
			versions = append(versions, v)
		}
	}
	files := h.deleteFiles(repo, func(f meta.HostedFile) bool { return f.Name == name })
	if len(versions) == 0 && len(files) == 0 {
		return nil, notFound("hosted package %s %q", repo, name)
	}
	h.toTrash(plan, repo, versions, true, files, h.tags[hostedKey(repo, name)])
	delete(h.tags, hostedKey(repo, name))
	s.dropPackageAccess(repo, name)
	return files, nil
}

// GetHostedClaim implements meta.Hosted.
func (s *Store) GetHostedClaim(_ context.Context, repo, name string) (meta.HostedClaim, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.claims[hostedKey(repo, name)]
	if !ok {
		return meta.HostedClaim{}, notFound("hosted claim %s %q", repo, name)
	}
	return c, nil
}

// ListHostedClaims implements meta.Hosted.
func (s *Store) ListHostedClaims(_ context.Context, f meta.HostedNameFilter) ([]meta.HostedClaim, error) {
	out := []meta.HostedClaim{}
	if f.Repo == "" || !storableAll(f.Repo, f.Prefix, f.After) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultPackageLimit
	}
	h := &s.hosted
	h.mu.Lock()
	for _, c := range h.claims {
		if c.Repo == f.Repo && c.Name > f.After && strings.HasPrefix(c.Name, f.Prefix) {
			out = append(out, c)
		}
	}
	h.mu.Unlock()
	slices.SortFunc(out, func(a, b meta.HostedClaim) int { return cmp.Compare(a.Name, b.Name) })
	return out[:min(len(out), limit)], nil
}

// ListHostedClaimsIn implements meta.Hosted.
func (s *Store) ListHostedClaimsIn(_ context.Context, repos []string) ([]meta.HostedClaim, error) {
	out := []meta.HostedClaim{}
	h := &s.hosted
	h.mu.Lock()
	for _, c := range h.claims {
		if slices.Contains(repos, c.Repo) {
			out = append(out, c)
		}
	}
	h.mu.Unlock()
	slices.SortFunc(out, func(a, b meta.HostedClaim) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Repo, b.Repo))
	})
	return out, nil
}

// DeleteHostedClaim implements meta.Hosted.
func (s *Store) DeleteHostedClaim(_ context.Context, repo, name string) (meta.HostedClaim, error) {
	// Held to the end, as the writes that claim an image name hold it, so
	// a release is ordered with them; hosted.mu is only ever taken after
	// oci.mu.
	s.oci.mu.Lock()
	defer s.oci.mu.Unlock()
	ociInUse := s.oci.inUse(repo, name)
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	k := hostedKey(repo, name)
	c, ok := h.claims[k]
	if !ok {
		return meta.HostedClaim{}, notFound("hosted claim %s %q", repo, name)
	}
	if ociInUse {
		return meta.HostedClaim{}, fmt.Errorf("release hosted claim %s %q: %w", repo, name, meta.ErrClaimInUse)
	}
	for _, v := range h.versions {
		if v.Repo == repo && v.Name == name {
			return meta.HostedClaim{}, fmt.Errorf("release hosted claim %s %q: %w", repo, name, meta.ErrClaimInUse)
		}
	}
	for _, f := range h.files {
		if f.Repo == repo && f.Name == name {
			return meta.HostedClaim{}, fmt.Errorf("release hosted claim %s %q: %w", repo, name, meta.ErrClaimInUse)
		}
	}
	delete(h.claims, k)
	return c, nil
}

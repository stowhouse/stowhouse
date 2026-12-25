package testutil

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The in-memory trash can (ADR 0137), with the semantics of Postgres's
// (held to them by meta's trash conformance suite). Entries live under the
// hosted lock, so a delete moves rows to the trash, and a restore back, in
// one step: the files' digests are referenced by hosted.files or by
// hosted.trash at every moment the GC lock can be taken (gc_refs.go).

// trashPlan is the intent of a delete's context.
type trashPlan struct {
	on     bool
	intent meta.TrashIntent
}

// trashPlanOf reads ctx's intent, before the delete removes anything.
func trashPlanOf(ctx context.Context) (trashPlan, error) {
	intent, on, err := meta.TrashFrom(ctx)
	return trashPlan{on: on, intent: intent}, err
}

// toTrash moves what a delete removed to the trash (meta.NewTrashEntries).
// h.mu is held.
func (h *hosted) toTrash(p trashPlan, repo string, versions []meta.HostedVersion, deleted bool, files []meta.HostedFile, tags map[string]string) {
	if !p.on {
		return
	}
	for i := range versions {
		versions[i] = cloneHostedVersion(versions[i])
	}
	for _, e := range meta.NewTrashEntries(p.intent, repo, versions, deleted, files, tags) {
		for i, f := range e.Content.Files {
			e.Content.Files[i] = cloneHostedFile(f)
		}
		h.trashSeq++
		e.ID = h.trashSeq
		if h.trash == nil {
			h.trash = map[int64]meta.TrashEntry{}
		}
		h.trash[e.ID] = e
	}
}

// trashRefs lists the digests the trash references. h.mu is held.
func (h *hosted) trashRefs() []blob.Digest {
	var out []blob.Digest
	for _, e := range h.trash {
		out = append(out, e.Content.Digests()...)
	}
	return out
}

func cloneTrashEntry(e meta.TrashEntry, content bool) meta.TrashEntry {
	if !content {
		e.Content = meta.TrashContent{}
		return e
	}
	c := e.Content
	if c.Version != nil {
		v := cloneHostedVersion(*c.Version)
		c.Version = &v
	}
	files := make([]meta.HostedFile, len(c.Files))
	for i, f := range c.Files {
		files[i] = cloneHostedFile(f)
	}
	c.Files, c.DistTags = files, slices.Clone(c.DistTags)
	e.Content = c
	return e
}

func trashNotFound(id int64) error { return notFound("trash entry %d", id) }

// ListTrash implements meta.Trash.
func (s *Store) ListTrash(_ context.Context, f meta.TrashFilter) ([]meta.TrashEntry, error) {
	f, err := f.Normalize()
	if err != nil {
		return nil, err
	}
	out := []meta.TrashEntry{}
	if !storableAll(f.Repo, f.Name, f.DeletedBy) {
		return out, nil
	}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.trash {
		if f.Matches(e) && (f.Before == 0 || e.ID < f.Before) {
			out = append(out, cloneTrashEntry(e, false))
		}
	}
	slices.SortFunc(out, func(a, b meta.TrashEntry) int { return cmp.Compare(b.ID, a.ID) })
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// GetTrashEntry implements meta.Trash.
func (s *Store) GetTrashEntry(_ context.Context, id int64) (meta.TrashEntry, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.trash[id]
	if !ok {
		return meta.TrashEntry{}, trashNotFound(id)
	}
	return cloneTrashEntry(e, true), nil
}

// RestoreTrash implements meta.Trash.
func (s *Store) RestoreTrash(ctx context.Context, r meta.TrashRestore) (meta.TrashRestored, error) {
	if r.Actor == "" || !storableAll(r.Actor) {
		return meta.TrashRestored{}, fmt.Errorf("trash restore: an actor is required: %w", meta.ErrInvalid)
	}
	now := r.Now
	if now.IsZero() {
		now = time.Now()
	}
	e, err := s.GetTrashEntry(ctx, r.ID)
	if err != nil {
		return meta.TrashRestored{}, err
	}
	if r.Repo != "" && e.Repo != r.Repo {
		return meta.TrashRestored{}, trashNotFound(r.ID)
	}
	p, err := e.RestorePublish(r)
	if err != nil {
		return meta.TrashRestored{}, err
	}
	res := meta.TrashRestored{Entry: e}
	_, forget, err := s.putHostedWith(p, func(h *hosted) error {
		// Under the hosted lock, before anything is written: the entry is
		// still there, or a purge or another restore took it.
		if _, ok := h.trash[e.ID]; !ok {
			return trashNotFound(e.ID)
		}
		return nil
	}, func(h *hosted) {
		k := hostedKey(e.Repo, e.Name)
		for _, tag := range e.Content.DistTags {
			if _, ok := h.tags[k][tag]; ok {
				res.SkippedDistTags = append(res.SkippedDistTags, tag)
				continue
			}
			if h.tags[k] == nil {
				h.tags[k] = map[string]string{}
			}
			h.tags[k][tag] = e.Version
		}
		delete(h.trash, e.ID)
	})
	if errors.Is(err, meta.ErrBlobUnpinned) {
		// Nothing references a blob of the entry: it went since it was read.
		return meta.TrashRestored{}, trashNotFound(e.ID)
	}
	if err != nil {
		return meta.TrashRestored{}, err
	}
	s.forgetDecisions(forget)
	if err := s.MarkImported(ctx, []meta.AccessTouch{e.RestoreTouch(now)}, false); err != nil {
		return meta.TrashRestored{}, err
	}
	return res, nil
}

// PurgeTrash implements meta.Trash.
func (s *Store) PurgeTrash(_ context.Context, id int64, repo string) (meta.TrashEntry, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.trash[id]
	if !ok || repo != "" && e.Repo != repo {
		return meta.TrashEntry{}, trashNotFound(id)
	}
	delete(h.trash, id)
	return cloneTrashEntry(e, false), nil
}

// PurgeTrashBefore implements meta.Trash.
func (s *Store) PurgeTrashBefore(_ context.Context, repo string, expiresBefore time.Time, limit int) ([]meta.TrashEntry, error) {
	f, err := meta.TrashFilter{Limit: limit}.Normalize()
	if err != nil {
		return nil, err
	}
	out := []meta.TrashEntry{}
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.trash {
		if (repo == "" || e.Repo == repo) && (expiresBefore.IsZero() || e.ExpiresAt.Before(dbTime(expiresBefore))) {
			out = append(out, cloneTrashEntry(e, false))
		}
	}
	slices.SortFunc(out, func(a, b meta.TrashEntry) int { return cmp.Compare(a.ID, b.ID) })
	if len(out) > f.Limit {
		out = out[:f.Limit]
	}
	for _, e := range out {
		delete(h.trash, e.ID)
	}
	return out, nil
}

// TrashUsage implements meta.Trash.
func (s *Store) TrashUsage(_ context.Context) ([]meta.TrashUsage, error) {
	h := &s.hosted
	h.mu.Lock()
	defer h.mu.Unlock()
	by := map[string]*meta.TrashUsage{}
	for _, e := range h.trash {
		u := by[e.Repo]
		if u == nil {
			u = &meta.TrashUsage{Repo: e.Repo}
			by[e.Repo] = u
		}
		u.Entries++
		u.Bytes += e.Size
	}
	out := make([]meta.TrashUsage, 0, len(by))
	for _, u := range by {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(a, b meta.TrashUsage) int { return cmp.Compare(a.Repo, b.Repo) })
	return out, nil
}

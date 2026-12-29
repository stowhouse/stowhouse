package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// This file is the trash can's part of the admin API (ADR 0137): listing
// what deletes left in the trash, restoring an entry, purging one and
// emptying a repository's trash. All four are for who may delete content
// in the repository (admins and its maintainers): what the trash holds was
// theirs to delete, and a restore puts back only what was there.

// Trash is what the admin API does with the trash can. *trash.Service
// implements it.
type Trash interface {
	Enabled(repo string) (time.Duration, bool)
	List(ctx context.Context, f meta.TrashFilter) ([]meta.TrashEntry, error)
	Get(ctx context.Context, repo string, id int64) (meta.TrashEntry, error)
	Usage(ctx context.Context) ([]meta.TrashUsage, error)
	Restore(ctx context.Context, actor, repo string, id int64) (meta.TrashRestored, error)
	Purge(ctx context.Context, actor, repo string, id int64) (meta.TrashEntry, error)
	Empty(ctx context.Context, actor, repo string) (entries int, bytes int64, err error)
}

var (
	// ErrTrashUnavailable is returned by the trash operations of a
	// Service without a trash can.
	ErrTrashUnavailable = errors.New("the trash is not available on this server")
	// ErrTrashOverQuota is wrapped by the error of a restore the
	// repository's storage quota refused.
	ErrTrashOverQuota = errors.New("the restore would take the repository over its storage quota")
)

// SetTrash sets the trash can. Without one the trash operations answer
// ErrTrashUnavailable. It must be called before the Service is used.
func (s *Service) SetTrash(t Trash) { s.trash = t }

// trashMessage is err's text for a caller, without the prefixes of the
// packages it came through.
func trashMessage(err error) string {
	return strings.TrimPrefix(err.Error(), "trash: ")
}

// TrashPage is a page of trash entries, newest first.
type TrashPage struct {
	Entries []meta.TrashEntry
	// Next is the before cursor of the next page, 0 at the end.
	Next int64
}

// authorizeTrash decides whether id may see or change the trash of repo:
// who may delete content everywhere, or in repo. With repo "" it is about
// every repository's trash. Like the audit log's filter, a list by
// repository answers a caller without the role 403 whether or not the
// repository exists.
func (s *Service) authorizeTrash(id session.Identity, repo string, list bool) error {
	if s.trash == nil {
		return ErrTrashUnavailable
	}
	err := Authorize(id, ActionDeleteContent)
	if err == nil || repo == "" {
		return err
	}
	if rerr := AuthorizeRepository(id, ActionDeleteContent, repo); rerr == nil || !list {
		return rerr
	}
	return err
}

// TrashEnabled reports whether deletes in repo go to the trash, and for
// how long. It says nothing to a caller who may not delete there.
func (s *Service) TrashEnabled(id session.Identity, repo string) (time.Duration, bool) {
	if s.authorizeTrash(id, repo, false) != nil {
		return 0, false
	}
	return s.trash.Enabled(repo)
}

// ListTrash returns a page of at most MaxPageLimit entries matching f,
// newest first, without their content. Without f.Repo it lists every repository's and
// is for who may delete content everywhere.
func (s *Service) ListTrash(ctx context.Context, id session.Identity, f meta.TrashFilter) (TrashPage, error) {
	if err := s.authorizeTrash(id, f.Repo, true); err != nil {
		return TrashPage{}, err
	}
	f, err := f.Normalize()
	if err != nil {
		return TrashPage{}, &InvalidError{Field: "filter", Msg: err.Error()}
	}
	// One more than the page says whether there is a next one.
	limit := min(f.Limit, MaxPageLimit)
	f.Limit = limit + 1
	es, err := s.trash.List(ctx, f)
	if err != nil {
		return TrashPage{}, err
	}
	page := TrashPage{Entries: es}
	if len(es) > limit {
		page.Entries = es[:limit]
		page.Next = es[limit-1].ID
	}
	return page, nil
}

// TrashUsage returns what each repository holds in the trash, by name:
// every repository's for who may delete content everywhere, and with repo
// that one's, also for who may delete content there. A repository with
// nothing in the trash is left out.
func (s *Service) TrashUsage(ctx context.Context, id session.Identity, repo string) ([]meta.TrashUsage, error) {
	if err := s.authorizeTrash(id, repo, true); err != nil {
		return nil, err
	}
	us, err := s.trash.Usage(ctx)
	if err != nil || repo == "" {
		return us, err
	}
	return slices.DeleteFunc(us, func(u meta.TrashUsage) bool { return u.Repo != repo }), nil
}

// TrashEntry returns the entry id of repo with its content.
func (s *Service) TrashEntry(ctx context.Context, id session.Identity, repo string, entry int64) (meta.TrashEntry, error) {
	if err := s.authorizeTrash(id, repo, false); err != nil {
		return meta.TrashEntry{}, err
	}
	return s.trash.Get(ctx, repo, entry)
}

// RestoreTrash puts the entry id of repo back.
func (s *Service) RestoreTrash(ctx context.Context, id session.Identity, repo string, entry int64) (meta.TrashRestored, error) {
	if err := s.authorizeTrash(id, repo, false); err != nil {
		return meta.TrashRestored{}, err
	}
	res, err := s.trash.Restore(ctx, id.Principal, repo, entry)
	if qe, ok := errors.AsType[*meta.QuotaError](err); ok {
		return meta.TrashRestored{}, fmt.Errorf("%w: %s", ErrTrashOverQuota, qe.Error())
	}
	return res, err
}

// PurgeTrash deletes the entry id of repo for good.
func (s *Service) PurgeTrash(ctx context.Context, id session.Identity, repo string, entry int64) (meta.TrashEntry, error) {
	if err := s.authorizeTrash(id, repo, false); err != nil {
		return meta.TrashEntry{}, err
	}
	return s.trash.Purge(ctx, id.Principal, repo, entry)
}

// EmptyTrash deletes every entry of repo for good and returns how many
// went and their bytes.
func (s *Service) EmptyTrash(ctx context.Context, id session.Identity, repo string) (entries int, bytes int64, err error) {
	if repo == "" {
		return 0, 0, &InvalidError{Field: "repository", Msg: "is required"}
	}
	if err := s.authorizeTrash(id, repo, false); err != nil {
		return 0, 0, err
	}
	return s.trash.Empty(ctx, id.Principal, repo)
}

// trashEntryJSON is a trash entry. Contents is set by the single-entry
// reads only.
type trashEntryJSON struct {
	ID         int64              `json:"id"`
	Repository string             `json:"repository"`
	Kind       string             `json:"kind"`
	Package    string             `json:"package"`
	Version    string             `json:"version,omitempty"`
	DeletedAt  time.Time          `json:"deleted_at"`
	DeletedBy  string             `json:"deleted_by"`
	Cause      string             `json:"cause"`
	ExpiresAt  time.Time          `json:"expires_at"`
	Files      int                `json:"files"`
	Size       int64              `json:"size"`
	Contents   *trashContentsJSON `json:"contents,omitempty"`
}

type trashContentsJSON struct {
	// VersionDeleted is whether the delete removed the version itself, or
	// only these files of it.
	VersionDeleted bool             `json:"version_deleted"`
	Files          []hostedFileJSON `json:"files"`
	DistTags       []string         `json:"dist_tags"`
}

func toTrashEntryJSON(e meta.TrashEntry, contents bool) trashEntryJSON {
	out := trashEntryJSON{ID: e.ID, Repository: e.Repo, Kind: e.Kind, Package: e.Name, Version: e.Version, DeletedAt: e.DeletedAt,
		DeletedBy: e.DeletedBy, Cause: e.Cause, ExpiresAt: e.ExpiresAt, Files: e.Files, Size: e.Size}
	if contents {
		tags := e.Content.DistTags
		if tags == nil {
			tags = []string{}
		}
		out.Contents = &trashContentsJSON{VersionDeleted: e.Content.VersionDeleted, Files: toHostedFilesJSON(e.Content.Files), DistTags: tags}
	}
	return out
}

// trashFilter reads the list filter of r.
func trashFilter(r *http.Request) (meta.TrashFilter, error) {
	q := r.URL.Query()
	f := meta.TrashFilter{Repo: q.Get("repo"), Name: q.Get("package"), DeletedBy: q.Get("deleted_by"), Cause: q.Get("cause")}
	var err error
	if f.Since, err = ParseAuditTime("since", q.Get("since")); err != nil {
		return f, err
	}
	if f.Until, err = ParseAuditTime("until", q.Get("until")); err != nil {
		return f, err
	}
	if f.Before, err = queryInt(q, "before"); err != nil {
		return f, err
	}
	limit, err := queryInt(q, "limit")
	if err != nil || (q.Has("limit") && (limit < 1 || limit > MaxPageLimit)) {
		return f, &InvalidError{Field: "limit", Msg: "must be between 1 and " + strconv.Itoa(MaxPageLimit)}
	}
	f.Limit = boundedLimit(limit)
	if f.Cause != "" && !slices.Contains(meta.TrashCauses, f.Cause) {
		return f, &InvalidError{Field: "cause", Msg: "must be one of " + strings.Join(meta.TrashCauses, ", ")}
	}
	return f, nil
}

// trashID reads the entry id of r's path.
func trashID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, &InvalidError{Field: "id", Msg: "must be a positive integer"}
	}
	return id, nil
}

// listTrash answers GET /api/v1/trash: a page of entries, newest first
// (repo, package, deleted_by, cause, since, until, before, limit).
func (h *Handler) listTrash(w http.ResponseWriter, r *http.Request, id session.Identity) {
	f, err := trashFilter(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.ListTrash(r.Context(), id, f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	usage, err := h.svc.TrashUsage(r.Context(), id, f.Repo)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	type usageJSON struct {
		Repository string `json:"repository"`
		Entries    int64  `json:"entries"`
		Size       int64  `json:"size"`
	}
	out := struct {
		Entries    []trashEntryJSON `json:"entries"`
		NextBefore int64            `json:"next_before,omitempty"`
		Usage      []usageJSON      `json:"usage"`
	}{Entries: make([]trashEntryJSON, 0, len(page.Entries)), NextBefore: page.Next, Usage: make([]usageJSON, 0, len(usage))}
	for _, e := range page.Entries {
		out.Entries = append(out.Entries, toTrashEntryJSON(e, false))
	}
	for _, u := range usage {
		out.Usage = append(out.Usage, usageJSON{Repository: u.Repo, Entries: u.Entries, Size: u.Bytes})
	}
	writeJSON(w, http.StatusOK, out)
}

// getTrashEntry answers GET /api/v1/trash/{repo}/{id} with the entry and
// what it holds.
func (h *Handler) getTrashEntry(w http.ResponseWriter, r *http.Request, id session.Identity) {
	entry, err := trashID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	e, err := h.svc.TrashEntry(r.Context(), id, r.PathValue("repo"), entry)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toTrashEntryJSON(e, true))
}

// restoreTrash answers POST /api/v1/trash/{repo}/{id}/restore with 200 and
// what was restored.
func (h *Handler) restoreTrash(w http.ResponseWriter, r *http.Request, id session.Identity) {
	entry, err := trashID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	res, err := h.svc.RestoreTrash(r.Context(), id, r.PathValue("repo"), entry)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	skipped := res.SkippedDistTags
	if skipped == nil {
		skipped = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		Restored        trashEntryJSON `json:"restored"`
		SkippedDistTags []string       `json:"skipped_dist_tags"`
	}{toTrashEntryJSON(res.Entry, true), skipped})
}

// purgeTrash answers DELETE /api/v1/trash/{repo}/{id} with 200 and the
// entry purged.
func (h *Handler) purgeTrash(w http.ResponseWriter, r *http.Request, id session.Identity) {
	entry, err := trashID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	e, err := h.svc.PurgeTrash(r.Context(), id, r.PathValue("repo"), entry)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Purged trashEntryJSON `json:"purged"`
	}{toTrashEntryJSON(e, false)})
}

// emptyTrash answers DELETE /api/v1/trash/{repo} with 200 and how much
// went.
func (h *Handler) emptyTrash(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, size, err := h.svc.EmptyTrash(r.Context(), id, r.PathValue("repo"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Repository string `json:"repository"`
		Purged     int    `json:"purged"`
		Size       int64  `json:"size"`
	}{r.PathValue("repo"), n, size})
}

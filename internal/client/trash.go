package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const trashPath = "/api/v1/trash"

func trashEntryPath(repo string, id int64) string {
	return trashPath + "/" + url.PathEscape(repo) + "/" + strconv.FormatInt(id, 10)
}

// TrashEntry is a deleted version, or file of no version, that can still be
// restored (ADR 0137).
type TrashEntry struct {
	ID         int64     `json:"id"`
	Repository string    `json:"repository"`
	Kind       string    `json:"kind"`
	Package    string    `json:"package"`
	Version    string    `json:"version,omitempty"`
	DeletedAt  time.Time `json:"deleted_at"`
	DeletedBy  string    `json:"deleted_by"`
	Cause      string    `json:"cause"`
	ExpiresAt  time.Time `json:"expires_at"`
	Files      int       `json:"files"`
	Size       int64     `json:"size"`
	// Contents is set by TrashEntry, RestoreTrash only.
	Contents *TrashContents `json:"contents,omitempty"`
}

// TrashContents is what an entry restores.
type TrashContents struct {
	VersionDeleted bool `json:"version_deleted"`
	Files          []struct {
		Path   string `json:"path"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
	DistTags []string `json:"dist_tags"`
}

// TrashQuery selects entries; empty fields select all.
type TrashQuery struct {
	Repo, Package, DeletedBy, Cause string
	// Since and Until are RFC 3339 times or dates, as typed.
	Since, Until string
}

// Trash returns the newest entries matching q, at most limit; more is
// whether there are others.
func (c *Client) Trash(ctx context.Context, q TrashQuery, limit int) (out []TrashEntry, more bool, err error) {
	v := url.Values{"limit": {strconv.Itoa(min(max(limit, 1), 500))}}
	for k, s := range map[string]string{"repo": q.Repo, "package": q.Package, "deleted_by": q.DeletedBy, "cause": q.Cause, "since": q.Since, "until": q.Until} {
		if s != "" {
			v.Set(k, s)
		}
	}
	for {
		var page struct {
			Entries    []TrashEntry `json:"entries"`
			NextBefore int64        `json:"next_before"`
		}
		if err := c.Do(ctx, Call{Method: http.MethodGet, Path: trashPath, Query: v, MaxBytes: maxPage}, &page); err != nil {
			return nil, false, err
		}
		out = append(out, page.Entries...)
		if page.NextBefore == 0 || len(out) >= limit {
			return out[:min(len(out), limit)], page.NextBefore != 0 || len(out) > limit, nil
		}
		v.Set("before", strconv.FormatInt(page.NextBefore, 10))
	}
}

// TrashEntry returns an entry with its contents.
func (c *Client) TrashEntry(ctx context.Context, repo string, id int64) (TrashEntry, error) {
	var out TrashEntry
	err := c.Do(ctx, Call{Method: http.MethodGet, Path: trashEntryPath(repo, id), MaxBytes: maxPage}, &out)
	return out, err
}

// RestoreTrash puts an entry back into its repository. skipped are the
// dist-tags that exist again and were left as they are. It is not
// repeated: a second restore finds no entry.
func (c *Client) RestoreTrash(ctx context.Context, repo string, id int64) (restored TrashEntry, skipped []string, err error) {
	var out struct {
		Restored        TrashEntry `json:"restored"`
		SkippedDistTags []string   `json:"skipped_dist_tags"`
	}
	err = c.Do(ctx, Call{Method: http.MethodPost, Path: trashEntryPath(repo, id) + "/restore", MaxBytes: maxPage}, &out)
	return out.Restored, out.SkippedDistTags, err
}

// PurgeTrash deletes an entry for good.
func (c *Client) PurgeTrash(ctx context.Context, repo string, id int64) (TrashEntry, error) {
	var out struct {
		Purged TrashEntry `json:"purged"`
	}
	err := c.Do(ctx, Call{Method: http.MethodDelete, Path: trashEntryPath(repo, id), MaxBytes: maxPage}, &out)
	return out.Purged, err
}

// EmptyTrash deletes every entry of repo for good and returns how many went
// and their bytes.
func (c *Client) EmptyTrash(ctx context.Context, repo string) (entries int, size int64, err error) {
	var out struct {
		Purged int   `json:"purged"`
		Size   int64 `json:"size"`
	}
	err = c.Do(ctx, Call{Method: http.MethodDelete, Path: trashPath + "/" + url.PathEscape(repo), Repeat: true, MaxBytes: maxPage}, &out)
	return out.Purged, out.Size, err
}

package client

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const releasesPath = "/api/v1/releases"

func releasePath(name, version string) string {
	return releasesPath + "/" + url.PathEscape(name) + "/" + url.PathEscape(version)
}

// ReleaseEntry names a version of a release to make, or with Path a generic
// repository's file.
type ReleaseEntry struct {
	Repository string `json:"repository"`
	Package    string `json:"package,omitempty"`
	Version    string `json:"version,omitempty"`
	Path       string `json:"path,omitempty"`
}

// Release is a release (ADR 0127) as the server shows it to the caller.
type Release struct {
	Name       string             `json:"name"`
	Version    string             `json:"version"`
	CreatedAt  time.Time          `json:"created_at"`
	CreatedBy  string             `json:"created_by,omitempty"`
	Signed     *bool              `json:"signed,omitempty"`
	Entries    []ReleaseVersion   `json:"entries"`
	Hidden     int                `json:"hidden_entries,omitempty"`
	Promotions []ReleasePromotion `json:"promotions,omitempty"`
}

// ReleaseVersion is a version of a release. State is "present", "changed" or
// "gone".
type ReleaseVersion struct {
	ReleaseEntry
	Format string         `json:"format"`
	Tag    string         `json:"tag,omitempty"`
	State  string         `json:"state,omitempty"`
	Files  []PromotedFile `json:"files,omitempty"`
}

// ReleasePromotion is an earlier promotion of a release.
type ReleasePromotion struct {
	ID         int64     `json:"id"`
	PromotedAt time.Time `json:"promoted_at"`
	PromotedBy string    `json:"promoted_by,omitempty"`
	Versions   []struct {
		From        string `json:"from"`
		To          string `json:"to"`
		Package     string `json:"package"`
		Version     string `json:"version,omitempty"`
		PromotionID int64  `json:"promotion_id,omitempty"`
	} `json:"versions"`
	Hidden int `json:"hidden_versions,omitempty"`
}

// ReleaseRoute takes a release's versions in From to To.
type ReleaseRoute struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ReleasePromoted is what became of a promotion of a release, a failed one
// too: then no version was promoted.
type ReleasePromoted struct {
	ID       int64                  `json:"id,omitempty"`
	Versions []ReleasePromotionDone `json:"versions"`
}

// ReleasePromotionDone is what became of one version: Status is "promoted",
// "unchanged", "failed" or "not_attempted".
type ReleasePromotionDone struct {
	From           string   `json:"from"`
	To             string   `json:"to"`
	Package        string   `json:"package"`
	Version        string   `json:"version"`
	Status         string   `json:"status"`
	PromotionID    int64    `json:"promotion_id,omitempty"`
	Error          string   `json:"error,omitempty"`
	Code           string   `json:"code,omitempty"`
	Rule           string   `json:"rule,omitempty"`
	DryRunFindings []string `json:"dry_run_findings,omitempty"`
}

// CreateRelease makes a release, or returns the one there is with the same
// entries.
func (c *Client) CreateRelease(ctx context.Context, name, version string, entries []ReleaseEntry) (Release, error) {
	var out Release
	err := c.Do(ctx, Call{Method: http.MethodPut, Path: releasePath(name, version), Repeat: true, MaxBytes: maxPage,
		Body: map[string][]ReleaseEntry{"entries": entries}}, &out)
	return out, err
}

// Release returns a release.
func (c *Client) Release(ctx context.Context, name, version string) (Release, error) {
	var out Release
	err := c.Do(ctx, Call{Method: http.MethodGet, Path: releasePath(name, version), MaxBytes: maxPage}, &out)
	return out, err
}

// Releases returns the latest releases, of name unless it is "", at most
// limit; more is whether there are others.
func (c *Client) Releases(ctx context.Context, name string, limit int) (out []Release, more bool, err error) {
	q := url.Values{"limit": {strconv.Itoa(min(max(limit, 1), 50))}}
	if name != "" {
		q.Set("name", name)
	}
	for {
		var page struct {
			Releases   []Release `json:"releases"`
			NextBefore int64     `json:"next_before"`
		}
		if err := c.Do(ctx, Call{Method: http.MethodGet, Path: releasesPath, Query: q, MaxBytes: maxPage}, &page); err != nil {
			return nil, false, err
		}
		out = append(out, page.Releases...)
		if page.NextBefore == 0 || len(out) >= limit {
			return out[:min(len(out), limit)], page.NextBefore != 0 || len(out) > limit, nil
		}
		q.Set("before", strconv.FormatInt(page.NextBefore, 10))
	}
}

// ReleaseManifest returns the exact bytes of a release's manifest, and its
// signatures, nil for a release that is not signed.
func (c *Client) ReleaseManifest(ctx context.Context, name, version string) (manifest, signatures []byte, err error) {
	path := releasePath(name, version)
	if err := c.Do(ctx, Call{Method: http.MethodGet, Path: path + "/manifest", MaxBytes: maxPage}, &manifest); err != nil {
		return nil, nil, err
	}
	err = c.Do(ctx, Call{Method: http.MethodGet, Path: path + "/signature", MaxBytes: maxPage}, &signatures)
	if hasStatus(err, http.StatusNotFound) {
		return manifest, nil, nil
	}
	return manifest, signatures, err
}

// PromoteRelease promotes every version of a release, or none. It is sent
// once; sending it again is safe. With an error the outcome says what stands
// in the way of each version, when the server got that far.
func (c *Client) PromoteRelease(ctx context.Context, name, version string, routes []ReleaseRoute) (ReleasePromoted, error) {
	var out ReleasePromoted
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: releasePath(name, version) + "/promotions", MaxBytes: maxPage, FailureToo: true,
		Body: map[string][]ReleaseRoute{"promotions": routes}}, &out)
	return out, err
}

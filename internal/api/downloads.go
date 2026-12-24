package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// DownloadCount is what a listing says about the downloads of one version
// or file (ADR 0081).
type DownloadCount struct {
	Count int64
	// Last is the last download counted, zero for none.
	Last time.Time
	// Since is the time from which on the unit's downloads were counted:
	// when counting began, or when the unit was stored if that is later.
	Since time.Time
	// Whole is whether counting began before the unit was stored, so that no
	// earlier download is missing from Count.
	Whole bool
}

// newDownloadCount is the count d of a unit stored at stored, in a
// registry that counts since since.
func newDownloadCount(d meta.Downloads, stored, since time.Time) *DownloadCount {
	c := &DownloadCount{Count: d.Count, Last: d.Last, Since: since}
	if stored.After(since) {
		c.Since, c.Whole = stored, true
	}
	return c
}

// downloadsSince returns when counting began, and false when this replica
// counts nothing (access.enabled is off): a listing then says nothing of
// downloads, since a stored count would be read as still counting.
func (s *Service) downloadsSince(ctx context.Context) (time.Time, bool, error) {
	if !s.cfg.Access.Enabled {
		return time.Time{}, false, nil
	}
	since, err := s.store.DownloadsSince(ctx)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("api: %w", err)
	}
	return since, true, nil
}

// packageDownloads returns the counts of package name's units in repo, by
// version ("" for a generic file).
func (s *Service) packageDownloads(ctx context.Context, repo, name string) (map[string]meta.Downloads, error) {
	ds, err := s.store.PackageDownloads(ctx, repo, name, 0)
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	out := make(map[string]meta.Downloads, len(ds))
	for _, d := range ds {
		out[d.Version] = d
	}
	return out, nil
}

// HostedPackage is a package of a hosted repository with its download
// counts.
type HostedPackage struct {
	admin.HostedPackage
	// DownloadsSince is when counting began, zero when downloads are not
	// counted; the counts are then empty.
	DownloadsSince time.Time
	// Downloads are the counts of Versions, by version.
	Downloads map[string]*DownloadCount
	// FileDownloads are the counts of the generic files among Files, by
	// path. Another format's file without a version (an rpm repository's
	// comps.xml) is metadata, which is not counted.
	FileDownloads map[string]*DownloadCount
}

// countFiles adds to out the count of every file of files, by path, when
// repo is a generic repository.
func (s *Service) countFiles(ctx context.Context, repo string, files []meta.HostedFile, since time.Time, out map[string]*DownloadCount) error {
	if len(files) == 0 {
		return nil
	}
	if r, err := s.admin.Get(ctx, repo); err != nil || r.Config.Format != config.FormatGeneric {
		return err
	}
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	counts, err := s.store.FileDownloads(ctx, repo, paths)
	if err != nil {
		return fmt.Errorf("api: %w", err)
	}
	for _, f := range files {
		out[f.Path] = newDownloadCount(counts[f.Path], f.CreatedAt, since)
	}
	return nil
}

// countVersions sets the download counts of pv, a package of a repository
// of type typ whose versions are byVersion.
func (s *Service) countVersions(ctx context.Context, typ string, pv *PackageVersions, byVersion map[string]*Version) error {
	if typ == config.TypeGroup {
		return nil
	}
	since, on, err := s.downloadsSince(ctx)
	if err != nil || !on {
		return err
	}
	pv.DownloadsSince = since
	if typ == config.TypeHosted {
		if pv.Published, err = s.store.PackageDownloads(ctx, pv.Repo, pv.Package, MaxPageLimit); err != nil {
			return fmt.Errorf("api: %w", err)
		}
		return nil
	}
	counts, err := s.packageDownloads(ctx, pv.Repo, pv.Package)
	if err != nil {
		return err
	}
	for _, v := range byVersion {
		// The layers of an image are cached without a version, and follow
		// its manifests, which are what is counted.
		if len(v.Files) == 0 || (v.Version == "" && v.Files[0].Coordinates.Ecosystem == config.FormatOCI) {
			continue
		}
		stored := v.Files[0].CreatedAt
		for _, f := range v.Files {
			if f.CreatedAt.Before(stored) {
				stored = f.CreatedAt
			}
		}
		v.Downloads = newDownloadCount(counts[v.Version], stored, since)
	}
	return nil
}

// PackageDownloads is how often the units of one package were downloaded
// from one repository.
type PackageDownloads struct {
	Repo, Package string
	// Since is when counting began, zero when downloads are not counted.
	Since time.Time
	// Versions are the units downloaded since, the most recent first.
	Versions []meta.Downloads
	// Truncated is whether there are more than were asked for.
	Truncated bool
}

// Downloads returns the download counts of package pkg in repo, a proxy or
// hosted repository of any format: the only listing with the counts of a
// hosted oci repository's images, whose versions are manifest digests.
func (s *Service) Downloads(ctx context.Context, id session.Identity, repo, pkg string, limit int) (PackageDownloads, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return PackageDownloads{}, err
	}
	if pkg == "" {
		return PackageDownloads{}, &InvalidError{Field: "package", Msg: "required"}
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return PackageDownloads{}, err
	}
	r, err := s.admin.Get(ctx, repo)
	if err != nil {
		return PackageDownloads{}, err
	}
	if r.Config.Type == config.TypeGroup {
		return PackageDownloads{}, &InvalidError{Field: "name", Msg: "is a group repository; a download through it is counted in the member that served it"}
	}
	out := PackageDownloads{Repo: repo, Package: pkg, Versions: []meta.Downloads{}}
	since, on, err := s.downloadsSince(ctx)
	if err != nil || !on {
		return out, err
	}
	out.Since = since
	if out.Versions, err = s.store.PackageDownloads(ctx, repo, pkg, limit+1); err != nil {
		return PackageDownloads{}, fmt.Errorf("api: %w", err)
	}
	if len(out.Versions) > limit {
		out.Versions, out.Truncated = out.Versions[:limit], true
	}
	return out, nil
}

// countsJSON is the download count of a version or file, absent as a whole
// where downloads are not counted.
type countsJSON struct {
	Downloads      *int64     `json:"downloads,omitempty"`
	LastDownloaded *time.Time `json:"last_downloaded,omitempty"`
}

func toCountsJSON(c *DownloadCount) countsJSON {
	if c == nil {
		return countsJSON{}
	}
	return countsJSON{Downloads: &c.Count, LastDownloaded: timePtr(c.Last)}
}

// downloads answers GET /api/v1/repositories/{name}/downloads: the versions
// of a package that were downloaded, with their counts.
func (h *Handler) downloads(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	d, err := h.svc.Downloads(r.Context(), id, r.PathValue("name"), r.URL.Query().Get("package"), limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	type versionDownloads struct {
		Version        string    `json:"version"`
		Downloads      int64     `json:"downloads"`
		LastDownloaded time.Time `json:"last_downloaded"`
	}
	out := struct {
		Repository     string             `json:"repository"`
		Package        string             `json:"package"`
		DownloadsSince *time.Time         `json:"downloads_since,omitempty"`
		Versions       []versionDownloads `json:"versions"`
		Truncated      bool               `json:"truncated"`
	}{d.Repo, d.Package, timePtr(d.Since), make([]versionDownloads, len(d.Versions)), d.Truncated}
	for i, v := range d.Versions {
		out.Versions[i] = versionDownloads{v.Version, v.Count, v.Last}
	}
	writeJSON(w, http.StatusOK, out)
}

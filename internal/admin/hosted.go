package admin

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Hosted content is what clients published to hosted repositories (ADR
// 0018). These operations let automation list it and remove a version or
// file without a format's client: npm cannot unpublish a version its
// policy hides, PyPI clients cannot delete at all. They read and write the
// store directly, so they see every version, policy or not, and every
// delete is audited like one through a format handler.

var (
	// ErrNotHosted is wrapped by errors for a hosted content operation on
	// a repository that does not exist or is not hosted. It wraps
	// ErrNotFound.
	ErrNotHosted error = &kindError{"no hosted repository with that name", ErrNotFound}
	// ErrContentNotFound is wrapped by errors for a package, version or
	// file a hosted repository does not hold. It wraps ErrNotFound.
	ErrContentNotFound error = &kindError{"no such package, version or file in the repository", ErrNotFound}
	// ErrVersionedFile is wrapped by errors for deleting an npm tarball, a
	// Go module's zip or go.mod, or a crate as a file: the version's
	// metadata would then name a file that is gone, so it is deleted with
	// its version.
	ErrVersionedFile = errors.New("an npm tarball, a go module file or a crate is deleted with its version, not as a file")
	// errNoHosted is the error of a hosted content operation on a Service
	// built without a hosted store.
	errNoHosted = errors.New("admin: hosted content is not available")
)

// HostedStore is what the hosted content operations store with.
type HostedStore interface {
	meta.Hosted
	meta.HostedProperties
	meta.HostedFolders
}

// HostedPackage is one package of a hosted repository: its versions (each
// with its files), the files that belong to no version, and npm dist-tags.
type HostedPackage struct {
	Repo, Name string
	// Versions are ordered oldest first, as published.
	Versions []HostedVersion
	// Files are the package's files without a version (a generic file).
	Files []meta.HostedFile
	// DistTags maps npm dist-tags to versions; empty for other formats.
	DistTags map[string]string
}

// HostedVersion is a stored version with its files, by path.
type HostedVersion struct {
	meta.HostedVersion
	Files []meta.HostedFile
}

// hostedRepository returns the hosted repository name, or an error
// wrapping ErrNotHosted.
func (s *Service) hostedRepository(ctx context.Context, name string) (Repository, error) {
	if s.hosted == nil {
		return Repository{}, errNoHosted
	}
	r, err := s.Get(ctx, name)
	switch {
	case errors.Is(err, ErrNotFound):
		return Repository{}, fmt.Errorf("admin: %q: %w", name, ErrNotHosted)
	case err != nil:
		return Repository{}, err
	case r.Config.Type != config.TypeHosted:
		return Repository{}, fmt.Errorf("admin: %q is a %s repository: %w", name, cmp.Or(r.Config.Type, "broken"), ErrNotHosted)
	}
	return r, nil
}

// HostedNames returns up to limit (> 0) names of the packages in the
// hosted repository repo that start with prefix and sort after after, in
// byte order.
func (s *Service) HostedNames(ctx context.Context, repo, prefix, after string, limit int) ([]string, error) {
	if _, err := s.hostedRepository(ctx, repo); err != nil {
		return nil, err
	}
	names, err := s.hosted.ListHostedNames(ctx, meta.HostedNameFilter{Repo: repo, Prefix: prefix, After: after, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("admin: packages of %q: %w", repo, err)
	}
	return names, nil
}

// HostedFiles returns up to limit (> 0) files of the hosted repository
// repo whose paths start with prefix and sort after after, by path.
func (s *Service) HostedFiles(ctx context.Context, repo, prefix, after string, limit int) ([]meta.HostedFile, error) {
	if _, err := s.hostedRepository(ctx, repo); err != nil {
		return nil, err
	}
	files, err := s.hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo, Prefix: prefix, After: after, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("admin: files of %q: %w", repo, err)
	}
	return files, nil
}

// ErrNoFolders is wrapped by the error of browsing an oci repository.
var ErrNoFolders = errors.New("an oci repository holds images by name, tag and digest, not files at paths, so it has no folders")

// HostedFolder returns up to limit (> 0) entries of a folder of the hosted
// repository repo that sort after after: its files and the folders in it, by
// path. folder is "" for the root and needs no "/" at its end. A folder that
// nothing is in does not exist (ErrContentNotFound), except the root and
// past its last entry.
func (s *Service) HostedFolder(ctx context.Context, repo, folder, after string, limit int) ([]meta.HostedEntry, error) {
	r, err := s.hostedRepository(ctx, repo)
	if err != nil {
		return nil, err
	}
	if r.Config.Format == config.FormatOCI {
		return nil, fmt.Errorf("admin: folder %q of %q: %w", folder, repo, ErrNoFolders)
	}
	folder = FolderPath(folder)
	entries, err := s.hosted.ListHostedFolder(ctx, meta.HostedFolderFilter{Repo: repo, Folder: folder, After: after, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("admin: folder %q of %q: %w", folder, repo, err)
	}
	if len(entries) == 0 && folder != "" && after == "" {
		return nil, fmt.Errorf("admin: folder %q of %q: %w", folder, repo, ErrContentNotFound)
	}
	return entries, nil
}

// FolderPath returns folder as paths have it: with a "/" at its end, and ""
// for the root.
func FolderPath(folder string) string {
	if folder == "" || strings.HasSuffix(folder, "/") {
		return folder
	}
	return folder + "/"
}

// HostedPackage returns the package name of the hosted repository repo,
// or an error wrapping ErrContentNotFound when it has neither versions
// nor files.
func (s *Service) HostedPackage(ctx context.Context, repo, name string) (HostedPackage, error) {
	if _, err := s.hostedRepository(ctx, repo); err != nil {
		return HostedPackage{}, err
	}
	versions, err := s.hosted.ListHostedVersions(ctx, repo, name)
	if err != nil {
		return HostedPackage{}, fmt.Errorf("admin: versions of %q in %q: %w", name, repo, err)
	}
	files, err := s.packageFiles(ctx, repo, name)
	if err != nil {
		return HostedPackage{}, err
	}
	if len(versions) == 0 && len(files) == 0 {
		return HostedPackage{}, fmt.Errorf("admin: package %q in %q: %w", name, repo, ErrContentNotFound)
	}
	tags, err := s.hosted.GetHostedDistTags(ctx, repo, name)
	if err != nil {
		return HostedPackage{}, fmt.Errorf("admin: dist-tags of %q in %q: %w", name, repo, err)
	}
	out := HostedPackage{Repo: repo, Name: name, Versions: make([]HostedVersion, len(versions)), Files: []meta.HostedFile{}, DistTags: tags}
	index := make(map[string]int, len(versions))
	for i, v := range versions {
		out.Versions[i] = HostedVersion{HostedVersion: v, Files: []meta.HostedFile{}}
		index[v.Version] = i
	}
	for _, f := range files {
		if i, ok := index[f.Version]; ok && f.Version != "" {
			out.Versions[i].Files = append(out.Versions[i].Files, f)
		} else {
			out.Files = append(out.Files, f)
		}
	}
	return out, nil
}

// packageFiles returns every file of the package, by path, a page at a
// time.
func (s *Service) packageFiles(ctx context.Context, repo, name string) ([]meta.HostedFile, error) {
	var out []meta.HostedFile
	after := ""
	for {
		page, err := s.hosted.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo, Name: name, After: after, Limit: meta.DefaultArtifactLimit})
		if err != nil {
			return nil, fmt.Errorf("admin: files of %q in %q: %w", name, repo, err)
		}
		out = append(out, page...)
		if len(page) < meta.DefaultArtifactLimit {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// DeleteHostedVersion removes the version, its files and the dist-tags
// naming it from the hosted repository repo, whatever the repository's
// deployment policy or the policy's decision on the version, and audits
// it as actor. It returns the files removed. Their blobs stay until blob
// garbage collection (M5). When the trash is on for the repository (ADR
// 0137) the version goes there, restorable until it expires.
func (s *Service) DeleteHostedVersion(ctx context.Context, actor, repo, name, version string) ([]meta.HostedFile, error) {
	r, err := s.hostedRepository(ctx, repo)
	if err != nil {
		return nil, err
	}
	tctx := s.trash.Context(ctx, repo, actor, meta.TrashCauseAdmin)
	files, err := s.hosted.DeleteHostedVersion(tctx, repo, name, version)
	if err != nil {
		return nil, hostedStoreError(err, "delete version %s of %q in %q", version, name, repo)
	}
	c := coord.Coordinates{Ecosystem: r.Config.Ecosystem(), Name: name, Version: version}
	s.auditHostedDelete(ctx, actor, repo, c, files)
	s.trash.Moved(tctx, audit.Request{Repo: repo, Principal: actor}, c, files)
	s.pruneSearch(ctx, repo, name)
	return files, nil
}

// DeleteHostedFile removes the file at path from the hosted repository
// repo and audits it as actor. Its version goes with it when it was the
// version's last file (a PyPI release's last file). An npm tarball, a
// go module's zip or go.mod, a crate, a Helm chart, a Composer zip,
// a pub archive, a Swift source archive, a collection's tarball, a NuGet package and a file of a Conan recipe revision or its binaries
// are refused (ErrVersionedFile): delete the version.
func (s *Service) DeleteHostedFile(ctx context.Context, actor, repo, path string) (meta.HostedFile, error) {
	r, err := s.hostedRepository(ctx, repo)
	if err != nil {
		return meta.HostedFile{}, err
	}
	switch r.Config.Format {
	case config.FormatNPM, config.FormatGo, config.FormatCargo, config.FormatHelm, config.FormatComposer, config.FormatConan, config.FormatNuGet, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex:
		if r.Config.Format == config.FormatHelm && strings.HasSuffix(path, ".prov") {
			break // a chart's provenance file is optional
		}
		if r.Config.Format == config.FormatNuGet && strings.HasSuffix(path, ".snupkg") {
			break // so is a package's symbol package (ADR 0154)
		}
		if _, err := s.hosted.GetHostedFile(ctx, repo, path); err != nil {
			return meta.HostedFile{}, hostedStoreError(err, "delete file %q in %q", path, repo)
		}
		return meta.HostedFile{}, fmt.Errorf("admin: delete file %q in %q: %w", path, repo, ErrVersionedFile)
	}
	tctx := s.trash.Context(ctx, repo, actor, meta.TrashCauseAdmin)
	f, err := s.hosted.DeleteHostedFile(tctx, repo, path)
	if err != nil {
		return meta.HostedFile{}, hostedStoreError(err, "delete file %q in %q", path, repo)
	}
	c := coord.Coordinates{Ecosystem: r.Config.Ecosystem(), Name: f.Name, Version: f.Version}
	s.auditHostedDelete(ctx, actor, repo, c, []meta.HostedFile{f})
	s.trash.Moved(tctx, audit.Request{Repo: repo, Principal: actor}, c, []meta.HostedFile{f})
	s.pruneSearch(ctx, repo, f.Name)
	return f, nil
}

// dropSearch removes every search entry of repository name, which was
// just deleted or created: a repository never shows the packages a
// predecessor of its name indexed (a proxy of another upstream, a deleted
// hosted repository's content, which the search backfill
// indexes again). A failure is logged: the write is done.
func (s *Service) dropSearch(ctx context.Context, name string) {
	if s.search == nil {
		return
	}
	if err := s.search.DeleteSearchEntries(ctx, name); err != nil {
		s.log.ErrorContext(ctx, "admin: search index", "repo", name, "err", err)
	}
}

// pruneSearch removes the search entry of package name in repo when a
// delete left nothing of it. A failure is logged: the delete is done.
func (s *Service) pruneSearch(ctx context.Context, repo, name string) {
	if s.search == nil {
		return
	}
	if err := meta.PruneSearchEntry(ctx, s.hosted, s.search, repo, name); err != nil {
		s.log.ErrorContext(ctx, "admin: search index", "repo", repo, "name", name, "err", err)
	}
}

// ErrClaimInUse is wrapped by the error from ReleaseHostedClaim when the
// package still has versions or files, or the oci image name manifests,
// blob links or upload sessions.
var ErrClaimInUse = errors.New("the name still has versions or files (an image name: manifests, blobs or upload sessions); delete them before releasing the name")

// HostedClaims returns up to limit (> 0) claims of package names in the
// hosted repository repo that start with prefix and sort after after, by
// name (meta.HostedClaim: names published there, kept when their content
// is deleted).
func (s *Service) HostedClaims(ctx context.Context, repo, prefix, after string, limit int) ([]meta.HostedClaim, error) {
	if _, err := s.hostedRepository(ctx, repo); err != nil {
		return nil, err
	}
	claims, err := s.hosted.ListHostedClaims(ctx, meta.HostedNameFilter{Repo: repo, Prefix: prefix, After: after, Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("admin: claims of %q: %w", repo, err)
	}
	return claims, nil
}

// ReleaseHostedClaim releases the hosted repository repo's claim of the
// package name, so that groups ask their proxies about the name again
// (ADR 0019), and audits it as actor. The package must have nothing
// published (ErrClaimInUse); deleting its versions or files never
// releases the name by itself.
func (s *Service) ReleaseHostedClaim(ctx context.Context, actor, repo, name string) (meta.HostedClaim, error) {
	r, err := s.hostedRepository(ctx, repo)
	if err != nil {
		return meta.HostedClaim{}, err
	}
	c, err := s.hosted.DeleteHostedClaim(ctx, repo, name)
	switch {
	case errors.Is(err, meta.ErrClaimInUse):
		return meta.HostedClaim{}, fmt.Errorf("admin: release %q in %q: %w", name, repo, ErrClaimInUse)
	case err != nil:
		return meta.HostedClaim{}, hostedStoreError(err, "release %q in %q", name, repo)
	}
	if s.audit != nil {
		co := coord.Coordinates{Ecosystem: r.Config.Ecosystem(), Name: name}
		err := s.audit.Activity(ctx, audit.Request{Repo: repo, Principal: actor}, audit.Activity{
			Action: meta.ActionHostedClaimRelease, Coordinates: co,
			Reason: "released the claim of " + name + " (claimed " + c.ClaimedAt.UTC().Format(time.RFC3339) + " by " + c.ClaimedBy + ") through the admin API",
		})
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "admin: audit claim release", slog.String("repo", repo),
				slog.String("name", name), slog.String("error", err.Error()))
		}
	}
	return c, nil
}

// hostedStoreError maps the store's not-found (also for a value it cannot
// store, which it cannot hold) to ErrContentNotFound.
func hostedStoreError(err error, format string, args ...any) error {
	if errors.Is(err, meta.ErrNotFound) || errors.Is(err, meta.ErrInvalid) {
		return fmt.Errorf("admin: %s: %w", fmt.Sprintf(format, args...), ErrContentNotFound)
	}
	return fmt.Errorf("admin: %s: %w", fmt.Sprintf(format, args...), err)
}

// auditHostedDelete records one ActionHostedDelete event per file removed,
// or one when there were none, as the format handlers do.
func (s *Service) auditHostedDelete(ctx context.Context, actor, repo string, c coord.Coordinates, files []meta.HostedFile) {
	if s.audit == nil {
		return
	}
	req := audit.Request{Repo: repo, Principal: actor}
	acts := []audit.Activity{{Action: meta.ActionHostedDelete, Coordinates: c, Reason: "deleted " + c.String() + " through the admin API"}}
	if len(files) > 0 {
		acts = acts[:0]
		for _, f := range slices.SortedFunc(slices.Values(files), func(a, b meta.HostedFile) int { return cmp.Compare(a.Path, b.Path) }) {
			acts = append(acts, audit.Activity{Action: meta.ActionHostedDelete, Coordinates: c, Reason: "deleted " + f.Path + " through the admin API",
				Attrs: []slog.Attr{slog.String("path", f.Path), slog.String("digest", f.Digest.String()), slog.Int64("size", f.Size)}})
		}
	}
	for _, a := range acts {
		if err := s.audit.Activity(ctx, req, a); err != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "admin: audit hosted delete", slog.String("repo", repo),
				slog.String("coords", c.String()), slog.String("error", err.Error()))
		}
	}
}

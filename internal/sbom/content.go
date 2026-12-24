package sbom

import (
	"context"
	"errors"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Content is what this package reads about what a repository holds, to tie
// SBOMs, which are recorded per version and artifact digest across every
// repository, to one repository's bytes.
type Content interface {
	ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error)
	ListPackageArtifacts(ctx context.Context, repo, name string, limit int) ([]meta.Artifact, error)
	GetOCIManifest(ctx context.Context, repo, name string, d blob.Digest) (meta.OCIManifest, error)
	GetArtifact(ctx context.Context, k meta.ArtifactKey) (meta.Artifact, error)
}

// ErrNoContent is wrapped by the errors for a repository that holds no
// content of its own (a group) and for a version or file a repository does
// not hold.
var ErrNoContent = errors.New("sbom: no such content")

// Artifact is one file of a version a repository holds.
type Artifact struct {
	// Path is the file's repository path (a hosted file) or name (a cached
	// artifact); "" for an OCI manifest, which is its own version.
	Path   string
	Digest blob.Digest
}

// Artifacts returns the files repository repo holds for each version of
// package name: a hosted repository's stored files, a proxy's cached
// artifacts. An oci repository's version is a manifest digest, which is
// not listed here (see Held). A group holds nothing of its own and is
// ErrNoContent.
func Artifacts(ctx context.Context, c Content, repo config.Repository, name string) (map[string][]Artifact, error) {
	out := map[string][]Artifact{}
	switch {
	case repo.Type == config.TypeGroup:
		return nil, fmt.Errorf("%w: %q is a group, which holds no content of its own; ask a member", ErrNoContent, repo.Name)
	case repo.Format == config.FormatOCI:
		return out, nil
	case repo.Type == config.TypeHosted:
		after := ""
		for {
			page, err := c.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo.Name, Name: name, After: after, Limit: meta.DefaultArtifactLimit})
			if err != nil {
				return nil, fmt.Errorf("sbom: files of %q in %q: %w", name, repo.Name, err)
			}
			for _, f := range page {
				if f.Version != "" {
					out[f.Version] = append(out[f.Version], Artifact{Path: f.Path, Digest: f.Digest})
				}
			}
			if len(page) < meta.DefaultArtifactLimit {
				return out, nil
			}
			after = page[len(page)-1].Path
		}
	}
	arts, err := c.ListPackageArtifacts(ctx, repo.Name, name, 0)
	if err != nil {
		return nil, fmt.Errorf("sbom: artifacts of %q in %q: %w", name, repo.Name, err)
	}
	for _, a := range arts {
		v := a.Coordinates.Version
		out[v] = append(out[v], Artifact{Path: a.Filename, Digest: a.Digest})
	}
	return out, nil
}

// Held returns those of rows (SBOMs of package versions in repo's
// ecosystem) that describe bytes repo holds: a file of the version in arts
// (from Artifacts), or, in an oci repository, the manifest the version
// names, which the image must hold in repo itself (asked of c; for a proxy,
// the manifest it cached): another repository holding the same digest
// does not make its SBOM repo's. Each
// comes with the path of the file it describes.
func Held(ctx context.Context, c Content, repo config.Repository, arts map[string][]Artifact, rows []meta.SBOM) ([]HeldSBOM, error) {
	out := []HeldSBOM{}
	for _, r := range rows {
		if repo.Format == config.FormatOCI {
			if r.ArtifactDigest.String() != r.Coordinates.Version {
				continue
			}
			err := holdsManifest(ctx, c, repo, r)
			switch {
			case errors.Is(err, meta.ErrNotFound):
				continue
			case err != nil:
				return nil, fmt.Errorf("sbom: manifest %s of %q in %q: %w", r.ArtifactDigest, r.Coordinates.Name, repo.Name, err)
			}
			out = append(out, HeldSBOM{SBOM: r})
			continue
		}
		for _, a := range arts[r.Coordinates.Version] {
			if a.Digest == r.ArtifactDigest {
				out = append(out, HeldSBOM{SBOM: r, Path: a.Path})
				break
			}
		}
	}
	return out, nil
}

// holdsManifest reports, as nil or an error wrapping meta.ErrNotFound,
// whether oci repository repo holds the manifest r describes under r's
// image name: a hosted repository's stored manifest, or the manifest a
// proxy cached, which it records as an artifact of that digest
// (meta.OCICachedManifestFilename) and which is read by its key, so an
// image with many cached artifacts is not cut short.
func holdsManifest(ctx context.Context, c Content, repo config.Repository, r meta.SBOM) error {
	if repo.Type == config.TypeHosted {
		_, err := c.GetOCIManifest(ctx, repo.Name, r.Coordinates.Name, r.ArtifactDigest)
		return err
	}
	a, err := c.GetArtifact(ctx, meta.ArtifactKey{Repo: repo.Name, Coordinates: r.Coordinates, Filename: meta.OCICachedManifestFilename})
	if err == nil && a.Digest != r.ArtifactDigest {
		return fmt.Errorf("%w: cached manifest %s of %q", meta.ErrNotFound, r.ArtifactDigest, r.Coordinates.Name)
	}
	return err
}

// HeldSBOM is an SBOM of bytes a repository holds, and the path of the
// file it describes ("" for an OCI manifest).
type HeldSBOM struct {
	meta.SBOM
	Path string
}

// Target finds the artifact of version an upload to the hosted repository
// repo describes: in an oci repository, the manifest the version (a
// digest) names, which the image must hold; otherwise the version's file at
// path, or its only file when path is "".
func Target(ctx context.Context, c Content, repo config.Repository, name, version, path string) (Artifact, error) {
	if repo.Format == config.FormatOCI {
		d, err := blob.ParseDigest(version)
		if err != nil {
			return Artifact{}, fmt.Errorf("%w: an oci version is a manifest digest (sha256:<hex>), not %q", meta.ErrInvalid, version)
		}
		if _, err := c.GetOCIManifest(ctx, repo.Name, name, d); errors.Is(err, meta.ErrNotFound) {
			return Artifact{}, fmt.Errorf("%w: %q holds no manifest %s of %q", ErrNoContent, repo.Name, d, name)
		} else if err != nil {
			return Artifact{}, fmt.Errorf("sbom: manifest %s of %q in %q: %w", d, name, repo.Name, err)
		}
		return Artifact{Digest: d}, nil
	}
	arts, err := Artifacts(ctx, c, repo, name)
	if err != nil {
		return Artifact{}, err
	}
	files := arts[version]
	for _, f := range files {
		if path == "" && len(files) == 1 || f.Path == path {
			return f, nil
		}
	}
	switch {
	case len(files) == 0:
		return Artifact{}, fmt.Errorf("%w: %q holds no version %q of %q", ErrNoContent, repo.Name, version, name)
	case path != "":
		return Artifact{}, fmt.Errorf("%w: version %q of %q has no file %q", ErrNoContent, version, name, path)
	}
	return Artifact{}, fmt.Errorf("%w: version %q of %q has %d files; name the one it is about with ?file=<path>",
		meta.ErrInvalid, version, name, len(files))
}

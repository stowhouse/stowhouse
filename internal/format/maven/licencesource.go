package maven

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// pomFetchError is a POM that the licence rule needed and the proxy could
// not fetch, as artifactFailed is to answer it.
type pomFetchError struct {
	what, algo string
	c          coord.Coordinates
	err        error
}

func (e *pomFetchError) Error() string { return e.err.Error() }
func (e *pomFetchError) Unwrap() error { return e.err }

// licenceOf returns the licence of the version (or build) of rt's file as
// its POM declares it.
func (h *Handler) licenceOf(rt route) func(context.Context) (policy.LicenceDeclaration, error) {
	return func(ctx context.Context) (policy.LicenceDeclaration, error) {
		return declaredLicence(ctx, pomKey{rt.group, rt.artifact, rt.buildVersion()}, func(ctx context.Context, k pomKey, parent bool) (foundPOM, error) {
			if !parent {
				own := rt
				own.file, own.checksum = rt.artifact+"-"+k.version+".pom", ""
				return h.findPOM(ctx, own)
			}
			return h.findParent(ctx, k)
		})
	}
}

// findParent finds the POM of parent k through this proxy, under the terms
// a client gets it on: its upstream patterns and version policy.
func (h *Handler) findParent(ctx context.Context, k pomKey) (foundPOM, error) {
	rt := route{kind: routeFile, group: k.group, artifact: k.artifact, version: k.version, file: k.artifact + "-" + k.version + ".pom"}
	parsed, err := h.parse("/" + rt.filePath(rt.file))
	if err != nil {
		return foundPOM{missing: "is not a version this repository serves"}, nil //nolint:nilerr // Said in missing.
	}
	if reason, refused := h.patterns.Refusal(packageName(rt)); refused {
		return foundPOM{missing: "is kept out by the upstream patterns: " + reason}, nil
	}
	parsed, moving, err := h.resolvePlain(ctx, parsed)
	if errors.Is(err, upstream.ErrNotFound) {
		return foundPOM{missing: "is not in this repository's upstream", moving: true}, nil
	}
	if err != nil {
		return foundPOM{}, &pomFetchError{what: k.String() + " POM", c: coords(k.group, k.artifact, k.version), err: err}
	}
	got, err := h.findPOM(ctx, parsed)
	got.moving = got.moving || moving
	return got, err
}

// findPOM reads the POM rt names, from the cache or else from upstream,
// verified and stored as when a client asks for it, which a build that
// resolves the version does as well.
func (h *Handler) findPOM(ctx context.Context, rt route) (foundPOM, error) {
	c := coords(rt.group, rt.artifact, rt.buildVersion())
	fail := func(algo string, err error) (foundPOM, error) {
		if errors.Is(err, upstream.ErrNotFound) {
			return foundPOM{missing: "is not in this repository's upstream", moving: true}, nil
		}
		return foundPOM{}, &pomFetchError{what: c.Name + ":" + c.Version + " " + rt.file, algo: algo, c: c, err: err}
	}
	areq := upstream.ArtifactRequest{Key: meta.ArtifactKey{Coordinates: c, Filename: rt.file}, URL: rt.filePath(rt.file)}
	// One in the cache was verified when it was fetched: its checksums need
	// not be read again.
	art, err := h.deps.Upstream.Artifact(upstream.CachedOnly(ctx), areq)
	var algo string
	if errors.Is(err, upstream.ErrNotCached) {
		if areq, algo, err = h.verifyRequest(ctx, rt, c); err != nil {
			return fail(algo, err)
		}
		// The rule judges by it, whatever the request may fetch.
		areq.Metadata = true
		art, err = h.deps.Upstream.Artifact(ctx, areq)
	}
	if err != nil {
		return fail(algo, err)
	}
	defer art.Body.Close()
	if art.Result == upstream.CacheMiss {
		h.logFetched(ctx, c, rt.file, algo)
	}
	got, err := h.poms.read(art.Digest, func() (io.ReadCloser, error) { return io.NopCloser(art.Body), nil })
	if err != nil {
		return fail(algo, err)
	}
	return foundPOM{parsedPOM: got}, nil
}

// HostedPOMs finds the POMs of a hosted repository. Its fields are
// required, but for Extra.
type HostedPOMs struct {
	Repo  string
	Files HostedFiles
	Blobs blob.Store
	// Extra are files about to be stored in the repository, which go
	// before what it has.
	Extra []meta.HostedFile
	cache *pomCache
}

// HostedFiles is the part of meta.Hosted that HostedPOMs reads.
type HostedFiles interface {
	GetHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error)
	ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error)
}

// Describe adds to info, the facts a file of a version is judged by, the
// version's licence as its POM declares it, and whether the file is that
// POM. p is the file's path in the repository; one that is not a path of a
// hosted Maven repository changes nothing.
func (s HostedPOMs) Describe(info policy.VersionInfo, p string) policy.VersionInfo {
	rt, err := parseRoute("/" + p)
	if err != nil || rt.kind != routeFile {
		return info
	}
	return s.describe(info, rt)
}

func (s HostedPOMs) describe(info policy.VersionInfo, rt route) policy.VersionInfo {
	v := rt.buildVersion()
	info.IsLicenceDocument = isPOMFile(rt.file, rt.artifact, v)
	info.LicenceDocument = func(ctx context.Context) (policy.LicenceDeclaration, error) {
		return declaredLicence(ctx, pomKey{rt.group, rt.artifact, v}, func(ctx context.Context, k pomKey, parent bool) (foundPOM, error) {
			own := rt
			if parent {
				own = route{kind: routeFile, group: k.group, artifact: k.artifact, version: k.version}
			}
			own.file = k.artifact + "-" + k.version + ".pom"
			got, err := s.find(ctx, own)
			// Any POM may be deleted, and a parent stored or replaced,
			// without a word to the decisions that rest on it.
			got.moving = true
			return got, err
		})
	}
	return info
}

// find reads the POM rt names. The plain name of a SNAPSHOT version's is
// that of its newest build, unless a file has that very name.
func (s HostedPOMs) find(ctx context.Context, rt route) (foundPOM, error) {
	f, err := s.file(ctx, rt.filePath(rt.file))
	if errors.Is(err, meta.ErrNotFound) && isSnapshot(rt.version) && rt.buildVersion() == rt.version {
		f, err = s.newestBuild(ctx, rt)
	}
	if errors.Is(err, meta.ErrNotFound) {
		return foundPOM{missing: "is not in this repository"}, nil
	}
	if err != nil {
		return foundPOM{}, fmt.Errorf("maven: %w", err)
	}
	got, err := s.cache.read(f.Digest, func() (io.ReadCloser, error) {
		rc, _, err := s.Blobs.Get(ctx, f.Digest)
		return rc, err
	})
	return foundPOM{parsedPOM: got}, err
}

func (s HostedPOMs) file(ctx context.Context, p string) (meta.HostedFile, error) {
	for _, f := range s.Extra {
		if f.Path == p {
			return f, nil
		}
	}
	return s.Files.GetHostedFile(ctx, s.Repo, p)
}

func (s HostedPOMs) newestBuild(ctx context.Context, rt route) (meta.HostedFile, error) {
	var newest snapshotFile
	var found *meta.HostedFile
	filter := meta.HostedFileFilter{Repo: s.Repo, Prefix: rt.filePath(rt.artifact + "-"), Limit: listPage}
	consider := func(files []meta.HostedFile) {
		for _, f := range files {
			sf, ok := parseSnapshotFile(path.Base(f.Path), rt.artifact, rt.version)
			if ok && path.Dir(f.Path) == path.Dir(rt.filePath(rt.file)) && sf.classifier == "" && sf.extension == "pom" && (found == nil || sf.newer(newest)) {
				newest, found = sf, &f
			}
		}
	}
	consider(s.Extra)
	for n := 0; n < maxListScan; n += listPage {
		page, err := s.Files.ListHostedFiles(ctx, filter)
		if err != nil {
			return meta.HostedFile{}, err
		}
		consider(page)
		if len(page) < listPage {
			break
		}
		filter.After = page[len(page)-1].Path
	}
	if found == nil {
		return meta.HostedFile{}, meta.ErrNotFound
	}
	return *found, nil
}

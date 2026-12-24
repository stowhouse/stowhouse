package rpm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Promotion out of a proxy's cache (ADR 0035) stores a cached .rpm in a
// hosted repository as an upload of it would be stored.

// ContentType is the media type a stored .rpm is served with.
const ContentType = rpmContentType

// CachedRPM is a cached .rpm as a hosted repository stores it.
type CachedRPM struct {
	// Name is the header's name; Version its
	// [epoch:]version-release.arch, the hosted version's key.
	Name, Version string
	// Path is the file's path in the hosted repository, under the file
	// name the header spells.
	Path string
	// Metadata is the version's stored metadata, as an upload's.
	Metadata []byte
	// Summary is the header's summary.
	Summary string
}

// CachedFilePath splits the artifact file name a proxy caches a package
// file under into its path below the proxy's mount and the checksum its
// primary lists for it ("sha256=<hex>" or "sha1=<hex>"). ok is false for
// a name that is not one, and for a file that is not an .rpm (a delta
// rpm).
func CachedFilePath(filename string) (path, sum string, ok bool) {
	path, sum, ok = strings.Cut(filename, "#")
	return path, sum, ok && sum != "" && validRelPath(path) && strings.HasSuffix(path, ".rpm")
}

// ReadCachedRPM reads the header of the stored .rpm d and returns it as
// a hosted repository stores an upload of it. A file that is not a
// binary rpm a hosted repository takes is an error.
func ReadCachedRPM(ctx context.Context, blobs blob.Store, d blob.Digest) (CachedRPM, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return CachedRPM{}, fmt.Errorf("rpm: reading %s: %w", d, err)
	}
	defer rc.Close()
	p, err := readRPM(rc)
	if err != nil {
		return CachedRPM{}, err
	}
	file := p.name + "-" + p.ver + "-" + p.rel + "." + p.arch + ".rpm"
	name, ver, rel, arch, ok := parseRPMFileName(file)
	if !ok || name != p.name || ver != p.ver || rel != p.rel || arch != p.arch {
		return CachedRPM{}, malformedRPM("package %s cannot be named as a hosted repository names its files", file)
	}
	path := packagePath(p.name, file)
	e := entry{name: p.name, epoch: p.epoch, ver: p.ver, rel: p.rel, arch: p.arch, href: path, digest: d}
	if !e.valid() {
		return CachedRPM{}, malformedRPM("the name, version, release or architecture of %s cannot be served as coordinates", file)
	}
	md, _ := json.Marshal(map[string]string{"summary": p.summary, "license": p.license, "sourcerpm": p.srcRPM})
	return CachedRPM{Name: p.name, Version: e.version(), Path: path, Metadata: md, Summary: p.summary}, nil
}

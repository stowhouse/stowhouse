package apt

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Promotion out of a proxy's cache (ADR 0035) stores a cached .deb in a
// hosted repository as an upload of it would be stored.

// DebContentType is the media type a stored .deb is served with.
const DebContentType = debContentType

// CachedDeb is a cached .deb as a hosted repository stores it.
type CachedDeb struct {
	// Package, Version (with its epoch) and Architecture are the control
	// file's.
	Package, Version, Architecture string
	// Path is the file's pool path in the hosted repository.
	Path string
	// Metadata is the version's stored metadata: the control file.
	Metadata []byte
	// Description is the control file's synopsis.
	Description string
	// Served reports whether the hosted repository indexes the
	// architecture (apt.architectures, or all).
	Served bool
}

// CachedPoolPath splits the artifact file name a proxy caches a .deb
// under into its pool path, which is also its path below the proxy's
// mount, and the SHA-256 its bytes must have, in hex.
func CachedPoolPath(filename string) (path, sha256 string, ok bool) {
	path, sha256, ok = strings.Cut(filename, "#sha256=")
	return path, sha256, ok && path != "" && sha256 != ""
}

// ReadCachedDeb reads the control file of the stored .deb d and returns
// it as target, a hosted apt repository, stores an upload of it. A file
// that is not a usable .deb is an error.
func ReadCachedDeb(ctx context.Context, blobs blob.Store, d blob.Digest, target config.Repository) (CachedDeb, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return CachedDeb{}, fmt.Errorf("apt: reading %s: %w", d, err)
	}
	defer rc.Close()
	b, err := readControlFile(rc)
	if err != nil {
		return CachedDeb{}, err
	}
	ctl, err := parseControl(b)
	if err != nil {
		return CachedDeb{}, err
	}
	if _, _, _, ok := parseDebFileName(debFileName(ctl.Package, ctl.Version, ctl.Architecture)); !ok {
		return CachedDeb{}, debErr("package %s %s (%s) cannot be named as a hosted repository names its files", ctl.Package, ctl.Version, ctl.Architecture)
	}
	component := config.DefaultAptComponent
	var archs []string
	if target.Apt != nil {
		archs = target.Apt.Architectures
		if target.Apt.Component != "" {
			component = target.Apt.Component
		}
	}
	md, _ := json.Marshal(map[string]string{"control": ctl.text})
	return CachedDeb{
		Package: ctl.Package, Version: ctl.Version, Architecture: ctl.Architecture,
		Path:     poolPath(component, ctl.Package, noEpoch(ctl.Version), ctl.Architecture),
		Metadata: md, Description: ctl.Description,
		Served: ctl.Architecture == "all" || slices.Contains(archs, ctl.Architecture),
	}, nil
}

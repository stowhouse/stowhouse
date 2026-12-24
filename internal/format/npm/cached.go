package npm

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/hosted"
)

// Promotion out of a proxy's cache (ADR 0035) builds a hosted version from
// what the proxy serves: the version's manifest, publish time and
// dist-tags in the packument as a client reads it through the proxy, and
// the cached tarball.

// CachedVersion is one version read from a packument a proxy served.
type CachedVersion struct {
	// Found is false when the packument does not list the version: the
	// upstream has none, or the proxy's rules filtered it out.
	Found bool
	// Deprecated is the version's deprecation message, or "".
	Deprecated string
	// Published is the version's "time" entry, zero when it has none.
	Published time.Time
	// DistTags are the dist-tags naming the version that a hosted
	// repository can hold, in byte order.
	DistTags []string

	manifest jsontext.Value
}

// ErrCachedManifest is wrapped by the error of a packument, or of a
// version's manifest in it, that a hosted repository cannot store.
var ErrCachedManifest = errors.New("npm: the packument's manifest cannot be stored")

// ReadCachedVersion streams packument, as a proxy serves name's, for
// version ver. Only that version's manifest is held.
func ReadCachedVersion(packument io.Reader, name, ver string) (CachedVersion, error) {
	var v CachedVersion
	dec := newDecoder(packument)
	err := members(dec, func(field string) error {
		switch field {
		case "versions":
			if dec.PeekKind() != '{' {
				return dec.SkipValue()
			}
			return members(dec, func(k string) error {
				if k != ver {
					return dec.SkipValue()
				}
				raw, err := dec.ReadValue()
				if err != nil {
					return err
				}
				v.Found, v.manifest = true, raw.Clone()
				return nil
			})
		case "time":
			s := &summary{published: map[string]time.Time{}}
			if err := s.scanTime(dec, ver); err != nil {
				return err
			}
			v.Published = s.published[ver]
			return nil
		case "dist-tags":
			if dec.PeekKind() != '{' {
				return dec.SkipValue()
			}
			return members(dec, func(tag string) error {
				if dec.PeekKind() != '"' {
					return dec.SkipValue()
				}
				tok, err := dec.ReadToken()
				if err != nil {
					return err
				}
				if tok.String() == ver && validTag(tag) && !isVersionTag(tag) {
					v.DistTags = append(v.DistTags, tag)
				}
				return nil
			})
		default:
			return dec.SkipValue()
		}
	})
	if err != nil {
		return CachedVersion{}, fmt.Errorf("%w: %w", ErrCachedManifest, err)
	}
	slices.Sort(v.DistTags)
	if v.Found {
		m, _, err := checkManifest(name, ver, v.manifest)
		if err != nil {
			return CachedVersion{}, fmt.Errorf("%w: %w", ErrCachedManifest, err)
		}
		v.Deprecated = m.deprecated
	}
	return v, nil
}

// Manifest is the version's manifest as a hosted repository stores it
// (storedManifest) for a tarball with the digests sha1 and sha512: without
// "deprecated", dist.tarball and dist.attestations, and with dist.shasum
// and dist.integrity those of the cached bytes.
func (v CachedVersion) Manifest(name, ver string, sha1, sha512 []byte) ([]byte, error) {
	b, err := storedManifest(v.manifest, hosted.Stored{SHA1: sha1, SHA512: sha512}, name, ver, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCachedManifest, err)
	}
	return b, nil
}

// CachedPaths are the paths of version ver of package name: packument
// and tarball below a proxy's mount (escaped, without a leading slash),
// file the tarball's artifact file name, and stored the tarball's path in
// a hosted repository.
func CachedPaths(name, ver string) (packument, tarball, file, stored string) {
	file = tarballFile(name, ver)
	return escapedName(name), namePath(name) + "/-/" + url.PathEscape(file), file, tarballPath(name, ver)
}

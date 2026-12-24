package npm

import (
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
)

// Migration (ADR 0074) stores the packages of another registry in a hosted
// repository as promotion stores them out of a proxy's cache
// (ReadCachedVersion), and its dist-tags with them.

// ParseTarballPath reads path, "<package>/-/<file>.tgz" below a registry's
// root, as a tarball of a package a hosted repository takes. The file name
// may repeat the scope as a directory ("@s/p/-/@s/p-1.0.0.tgz"), as
// Artifactory stores a scoped package. ok is false, with the name where the
// path has one, when the file is not named after a version.
func ParseTarballPath(path string) (name, ver string, ok bool) {
	name, file, ok := strings.Cut(path, "/-/")
	if !ok || validName(name) != nil {
		return "", "", false
	}
	if scope, _, scoped := strings.Cut(name, "/"); scoped {
		file = strings.TrimPrefix(file, scope+"/")
	}
	ver, ok = versionFromFile(name, file)
	return name, ver, ok
}

// PackumentPath is the path of the packument of name below a registry's
// root, escaped.
func PackumentPath(name string) string { return escapedName(name) }

// ReadDistTags returns the dist-tags of a packument that a hosted
// repository can hold, and the names of those it cannot.
func ReadDistTags(packument io.Reader) (tags map[string]string, unusable []string, err error) {
	tags = map[string]string{}
	dec := newDecoder(packument)
	err = members(dec, func(field string) error {
		if field != "dist-tags" || dec.PeekKind() != '{' {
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
			if !validTag(tag) || isVersionTag(tag) {
				unusable = append(unusable, tag)
				return nil
			}
			tags[tag] = tok.String()
			return nil
		})
	})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrCachedManifest, err)
	}
	return tags, unusable, nil
}

// Describe describes a version for the package search from its manifest.
func Describe(name, version string, manifest []byte) format.Description {
	return describeManifest(name, version, manifest)
}

package maven

import (
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager. Only
// maven-metadata.xml changes: a version's POM and checksum files are
// cached for good, and the POM's Last-Modified is the publish time a
// min-age rule judges by.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	kind, p, _ := strings.Cut(key, "/")
	fixed = kind != "metadata"
	// Whatever the version policy is now: SNAPSHOT metadata may be left of
	// an earlier one.
	rt, err := parseRoute("/" + p)
	if err != nil {
		return nil, fixed
	}
	return []string{packageName(rt)}, fixed
}

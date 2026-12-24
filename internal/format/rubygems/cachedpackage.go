package rubygems

import (
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager. A gemspec's name may be
// of more than one gem (splits): it is about each.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	if name, ok := strings.CutPrefix(key, infoDir); ok {
		return []string{name}, false
	}
	if rt := parsePath(key); rt.kind == routeQuick {
		for _, g := range splits(rt.full) {
			names = append(names, g.name)
		}
	}
	return names, false
}

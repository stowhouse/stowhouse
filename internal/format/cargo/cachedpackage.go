package cargo

import (
	"path"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	if p, ok := strings.CutPrefix(key, "index/"); ok {
		return []string{path.Base(p)}, false
	}
	return nil, false
}

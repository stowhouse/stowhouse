package npm

import (
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	kind, rest, _ := strings.Cut(key, "/")
	switch kind {
	case "packument":
		return []string{rest}, false
	case "attestations":
		// A scope starts with '@' too: the version follows the last one.
		if i := strings.LastIndexByte(rest, '@'); i > 0 {
			return []string{rest[:i]}, false
		}
	}
	return nil, false
}

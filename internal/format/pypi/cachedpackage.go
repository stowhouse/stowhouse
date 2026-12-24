package pypi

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
	case "simple", "json", "integrity":
		project, _, _ := strings.Cut(rest, "/")
		return []string{project}, false
	}
	return nil, false
}

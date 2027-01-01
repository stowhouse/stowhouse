package goproxy

import (
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager. A canonical version's
// .info, whose time a min-age rule judges by, and the checksum database's
// records and full tiles are kept for good (fetchInfo, sumDB.document).
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	kind, rest, _ := strings.Cut(key, "/")
	switch kind {
	case "list", "latest":
	case "info":
		fixed = true
	case "query":
	case "sumdb":
		_, p, _ := strings.Cut(rest, "/")
		p = "/" + p
		mod, ok := validPassthrough(p)
		fixed = immutableSumDBPath(p)
		if !ok || mod == "" {
			return nil, fixed
		}
		return []string{mod}, fixed
	default:
		return nil, false
	}
	esc, _, _ := strings.Cut(rest, "@")
	mod, err := modulePath(esc)
	if err != nil {
		return nil, fixed
	}
	return []string{mod}, fixed
}

package oci

import (
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.CachedPackager = Format{}

// CachedPackage implements format.CachedPackager. The records of which
// index an image manifest came through ("via/", upstream.Client.Link) are
// not upstream documents but what a min-age rule judges by: fixed.
func (Format) CachedPackage(repo config.Repository, key string) (names []string, fixed bool) {
	kind, rest, _ := strings.Cut(key, "/")
	var end string
	switch kind {
	case "manifests":
		end = ":"
	case "tags":
		end = "?"
	case "referrers", "sboms":
		end = "@"
	case "referrers-api":
	case "via":
		end, fixed = "@", true
	default:
		return nil, false
	}
	name := rest
	if end != "" {
		name, _, _ = strings.Cut(rest, end)
	}
	return imageNames(isDockerHub(repo), name), fixed
}

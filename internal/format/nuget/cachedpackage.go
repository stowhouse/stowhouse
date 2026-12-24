package nuget

import (
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var (
	_ format.CachedPackager = Format{}
	_ format.Describer      = Format{}
)

// CachedPackage implements format.CachedPackager.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	for _, prefix := range []string{registrationKey, pageKey, lastPageKey, catalogKey, nuspecKey} {
		rest, ok := strings.CutPrefix(key, prefix)
		if !ok {
			continue
		}
		id, _, _ := strings.Cut(rest, "/")
		return []string{id}, prefix == nuspecKey
	}
	return nil, false
}

// Describe implements format.Describer for a cached registration: its
// index when that has the versions, else the last page of it. The package
// is described by its newest listed version, a release if there is one.
// The older pages, and an index of nothing but page URLs, say nothing of
// what the package is now.
func (Format) Describe(key string, body func() (io.ReadCloser, error)) (format.Description, bool, error) {
	id, isIndex := strings.CutPrefix(key, registrationKey)
	if !isIndex {
		var ok bool
		if id, ok = strings.CutPrefix(key, lastPageKey); !ok {
			return format.Description{}, false, nil
		}
	}
	rc, err := body()
	if err != nil {
		return format.Description{}, false, err
	}
	defer rc.Close()
	var pages []upstreamPage
	if isIndex {
		if pages, err = parseIndex(rc); err != nil {
			return format.Description{}, false, fmt.Errorf("nuget: describe %s: %w", id, err)
		}
	} else {
		pages = make([]upstreamPage, 1)
		if err := decode(rc, &pages[0]); err != nil {
			return format.Description{}, false, fmt.Errorf("nuget: describe %s: %w", id, err)
		}
	}
	var rels []*release
	for _, p := range pages {
		if !p.inlined() {
			continue
		}
		part, err := parseItems(id, p.Items, &skipped{})
		if err != nil {
			return format.Description{}, false, fmt.Errorf("nuget: describe %s: %w", id, err)
		}
		rels = append(rels, part...)
	}
	d, ok := describe(merge(rels))
	return d, ok, nil
}

// describe is the search entry of a package with versions rels, in order.
// It has the id in lowercase, as every other record of the package does.
func describe(rels []*release) (format.Description, bool) {
	latest := newest(rels)
	if latest == nil {
		return format.Description{}, false
	}
	return format.Description{Name: NormalizeID(latest.ID), Version: latest.parsed.Normalized(), Description: string(latest.Description), Keywords: latest.Tags.words()}, true
}

// newest is the version a client that names none gets: the highest listed
// release, else the highest listed pre-release, else nil.
func newest(rels []*release) *release {
	var pre *release
	for i := len(rels) - 1; i >= 0; i-- {
		switch r := rels[i]; {
		case !r.listed:
		case !r.parsed.Prerelease():
			return r
		case pre == nil:
			pre = r
		}
	}
	return pre
}

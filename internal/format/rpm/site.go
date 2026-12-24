package rpm

import (
	"errors"
	"os"
	"strings"
	"sync"
)

// site is one rpm repository (a directory holding repodata/) below the
// handler's upstream, with everything remembered about it: the verified
// repomd.xml, the replay guard, the parsed primary and prestodelta
// indexes and the filtered primaries. Without rpm.paths a handler has one
// site, at upstream.url itself.
type site struct {
	*Handler
	// prefix is the site's path below upstream.url (and below the mount
	// path), "" for the upstream itself.
	prefix  string
	repomds docCache[*verifiedRepomd]
	guard   replayGuard
	indexes lru[*primaryIndex]
	filters lru[*filtered]
	spools  lru[*spooled]
	deltas  lru[*deltaIndex]
	// confirmed and evicted are guarded by the handler's siteTable.
	confirmed, evicted bool
}

// at is the path of p, a path below the site, below upstream.url.
func (s *site) at(p string) string {
	if s.prefix == "" {
		return p
	}
	return s.prefix + "/" + p
}

// maxSites bounds the sites of one handler. A site whose repomd.xml
// verified is kept for the life of the process, because its replay guard
// must be; one that never verified (a path upstream does not have) gives
// way to a new one.
const maxSites = 64

// errSiteEvicted is returned to a request whose site gave way to others
// before its repomd.xml verified. The client's retry starts a new one.
var errSiteEvicted = errors.New("rpm: too many repositories requested at once below this repository's upstream; retry")

// siteTable holds a handler's sites by prefix.
type siteTable struct {
	mu sync.Mutex
	m  map[string]*site
}

// site returns the site at prefix, making it when there is room. It
// returns nil when maxSites sites have verified and prefix is not one.
func (h *Handler) site(prefix string) *site {
	t := &h.sites
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.m[prefix]; ok {
		return s
	}
	if len(t.m) >= maxSites {
		evicted := false
		for k, s := range t.m {
			if !s.confirmed {
				s.evicted = true
				delete(t.m, k)
				evicted = true
				break
			}
		}
		if !evicted {
			return nil
		}
	}
	s := &site{
		Handler: h,
		prefix:  prefix,
		indexes: lru[*primaryIndex]{max: indexCacheSize},
		filters: lru[*filtered]{max: filterCacheSize},
		spools:  lru[*spooled]{max: spoolCacheSize, evict: func(s *spooled) { _ = os.Remove(s.path) }},
		deltas:  lru[*deltaIndex]{max: deltaCacheSize},
	}
	if t.m == nil {
		t.m = map[string]*site{}
	}
	t.m[prefix] = s
	return s
}

// confirm keeps s for good, once its repomd.xml verified. It fails when
// s was evicted in the meantime, before s holds anything worth keeping.
func (s *site) confirm() error {
	t := &s.sites
	t.mu.Lock()
	defer t.mu.Unlock()
	if s.evicted {
		return errSiteEvicted
	}
	s.confirmed = true
	return nil
}

// route returns the site a request path p (relative to the mount path)
// belongs to and the path below that site. ok is false when p is below
// none of rpm.paths; the site is nil when the handler holds maxSites
// others. Of several matching paths the longest wins, then the first
// listed.
func (h *Handler) route(p string) (st *site, rest string, ok bool) {
	if len(h.paths) == 0 {
		return h.site(""), p, true
	}
	segs := strings.Split(p, "/")
	best := -1
	for _, rp := range h.paths {
		if n := rp.Len(); n > best && n < len(segs) && rp.Match(segs) {
			best = n
		}
	}
	if best < 0 {
		return nil, p, false
	}
	return h.site(strings.Join(segs[:best], "/")), strings.Join(segs[best:], "/"), true
}

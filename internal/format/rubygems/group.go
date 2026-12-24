package rubygems

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/live"
)

// GroupHandler serves one rubygems group repository: its members merged
// into one. It is safe for concurrent use.
//
//   - Hosted members come first, then proxies, each in the group's order.
//     A gem a hosted member holds or has claimed, or that an exclusive
//     pattern matches, is never taken from a proxy.
//   - A gem, with all its versions, comes from the first member that has
//     it. A member whose policy refuses all of it, or whose upstream
//     patterns keep it out, has it too: it is then in no index.
//   - A gem's info file, its gemspecs and its downloads come from that
//     member, whose own policy and audit apply.
//   - A failing member fails the index: a client would take one without
//     its gems for the whole truth.
//   - gem push, gem yank, PUT and DELETE go to writable_member.
type GroupHandler struct {
	g    *group.Group
	repo string
	deps format.Deps

	members    live.Recent[memberState] // by member name
	merged     live.Value[mergedCatalog]
	restricted live.Recent[live.Value[catalog]]
}

// maxMembers is of how many members a group keeps the catalog.
const maxMembers = 64

// memberState is what a member last answered for its versions.
type memberState struct {
	mu  sync.Mutex // held while the member is asked
	cur *memberCatalog
}

type memberCatalog struct {
	etag string
	*catalog
	// has are the gems it lists, or withholds under its policy.
	has      map[string]bool
	patterns format.UpstreamFilter
	// signals are the headers that say what it withholds, for the key of
	// a merge.
	signals string
}

type source struct {
	member format.Member
	*memberCatalog
}

// supplies reports whether the member has name, if only by keeping it out.
func (m *memberCatalog) supplies(name string) bool {
	_, out := m.patterns.Refusal(name)
	return out || m.has[name]
}

type mergedCatalog struct {
	key string
	*catalog
}

// NewGroup returns the handler for repo, a rubygems group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatRubyGems {
		return nil, errors.New("rubygems: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatRubyGems)
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{
		g: g, repo: repo.Name, deps: deps,
		members: live.Recent[memberState]{Max: maxMembers}, restricted: live.Recent[live.Value[catalog]]{Max: maxRestricted},
	}, nil
}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.g.Mount())
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.g.Forward(w, r, "/"+p)
		return
	}
	switch rt := parsePath(p); rt.kind {
	case routeRoot:
		serveRoot(w, r)
	case routeVersions, routeNames, routeSpecs:
		h.serveCatalog(w, r, rt)
	case routeInfo:
		h.serveInfo(w, r, rt.name)
	case routeQuick, routeGem:
		h.serveFile(w, r, rt, p)
	default:
		notServed(w)
	}
}

// claims returns the gem names the hosted members have claimed.
func (h *GroupHandler) claims(r *http.Request, members []format.Member) (map[string]bool, *group.Response) {
	out := map[string]bool{}
	var repos []string
	for _, m := range members {
		if m.Type != config.TypeProxy {
			repos = append(repos, m.Name)
		}
	}
	if h.deps.Hosted == nil || len(repos) == 0 {
		return out, nil
	}
	claims, err := h.deps.Hosted.ListHostedClaimsIn(r.Context(), repos)
	if err != nil {
		return nil, h.internal(r, fmt.Errorf("reading the members' claims: %w", err))
	}
	for _, c := range claims {
		out[c.Name] = true
	}
	return out, nil
}

// internal logs err, a failure of the group's own, and returns the 500 to
// answer.
func (h *GroupHandler) internal(r *http.Request, err error) *group.Response {
	h.g.Log().ErrorContext(r.Context(), "rubygems: group request failed", "repo", h.repo, "err", err)
	return h.g.Failure(format.Member{}, http.StatusInternalServerError, "internal error")
}

// internalName reports whether a proxy must not supply name.
func (h *GroupHandler) internalName(claims map[string]bool, name string) bool {
	return claims[name] || h.g.Exclusive(name)
}

// fetch returns m's catalog, asking for its text only if that changed
// since the last time.
func (h *GroupHandler) fetch(r *http.Request, m format.Member) (*memberCatalog, *group.Response) {
	s := h.members.Get(m.Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	next, fail := h.ask(r, m, s.cur)
	if fail != nil {
		// What it answered before is still good for its next 304.
		h.members.Drop(m.Name)
		return nil, fail
	}
	s.cur = next
	h.members.Keep(m.Name, s)
	return next, nil
}

func (h *GroupHandler) ask(r *http.Request, m format.Member, known *memberCatalog) (*memberCatalog, *group.Response) {
	hdr := http.Header{}
	if known != nil {
		hdr.Set("If-None-Match", known.etag)
	}
	f, err := live.UnnamedFile("rubygems-member")
	if err != nil {
		return nil, h.internal(r, err)
	}
	defer f.Close()
	resp := h.g.Save(r, f, m, "/"+pathVersions, hdr)
	next := &memberCatalog{etag: resp.Header.Get("ETag"), signals: resp.Header.Get(format.HeaderRefusedPackages) + "\x00" + resp.Header.Get(format.HeaderUpstreamPatterns)}
	switch {
	case resp.Status == http.StatusNotModified && known != nil:
		if next.signals == known.signals {
			return known, nil
		}
		// What it withholds may have changed all the same.
		next.catalog = known.catalog
	case resp.Status == http.StatusOK:
		size, err := f.Seek(0, io.SeekEnd)
		if err != nil {
			return nil, h.internal(r, err)
		}
		next.catalog, err = makeCatalog([]io.Reader{io.NewSectionReader(f, 0, size)}, wholly)
		if err != nil {
			return nil, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" served an index this group cannot read: "+err.Error())
		}
	default:
		return nil, resp
	}
	next.read(resp.Header)
	return next, nil
}

// read takes from hdr what the member withholds.
func (m *memberCatalog) read(hdr http.Header) {
	m.has = make(map[string]bool, len(m.names))
	for _, n := range m.names {
		m.has[n] = true
	}
	for name := range format.List(hdr, format.HeaderRefusedPackages) {
		m.has[name] = true
	}
	var up config.Upstream
	for p := range format.List(hdr, format.HeaderUpstreamPatterns) {
		if s, ok := strings.CutPrefix(p, "+"); ok {
			up.Include = append(up.Include, s)
		} else if s, ok := strings.CutPrefix(p, "-"); ok {
			up.Exclude = append(up.Exclude, s)
		}
	}
	m.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatRubyGems, Upstream: up})
}

// serveCatalog answers the merged documents, of the gems the reader may
// see.
func (h *GroupHandler) serveCatalog(w http.ResponseWriter, r *http.Request, rt route) {
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	members := orderMembers(h.g.Members())
	claims, fail := h.claims(r, members)
	if fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	kh := sha256.New()
	sources := make([]source, 0, len(members))
	for _, m := range members {
		c, fail := h.fetch(r, m)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		fmt.Fprintf(kh, "%s\x00%s\x00%s\x00%s\x00", m.Name, m.Type, c.etag, c.signals)
		sources = append(sources, source{m, c})
	}
	names := make([]string, 0, len(claims))
	for n := range claims {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(kh, "%q", names)
	c, err := h.merge(r.Context(), string(kh.Sum(nil)), sources, claims)
	if err == nil {
		c, err = c.restrict(r.Context(), &h.restricted, func(name string) bool { return h.g.CanRead(r, name) })
	}
	if err == nil {
		err = c.serve(w, r, rt)
	}
	if err != nil && r.Context().Err() == nil {
		h.g.Relay(w, r, h.internal(r, err))
	}
}

// merge returns the merged catalog of sources, which key identifies.
func (h *GroupHandler) merge(ctx context.Context, key string, sources []source, claims map[string]bool) (*catalog, error) {
	for {
		x, err := h.merged.Get(ctx, 0, nil, func(ctx context.Context, last *mergedCatalog) (*mergedCatalog, error) {
			if last != nil && last.key == key {
				return last, nil
			}
			next := &mergedCatalog{key: key}
			err := building(ctx, builds, func() (err error) {
				next.catalog, err = h.build(sources, claims)
				return err
			})
			return next, err
		})
		if err != nil {
			return nil, err
		}
		// Another request's merge, of what the members answered it.
		if x.key == key {
			return x.catalog, nil
		}
	}
}

// build writes the lines of each gem from the member it comes from, those
// of the hosted members first: the file of a proxy, which is a hundred
// times larger, grows at its end, and so does the merged one while nothing
// is published to the hosted ones.
func (h *GroupHandler) build(sources []source, claims map[string]bool) (*catalog, error) {
	owners := map[string]int{}
	ownerOf := func(name string) int {
		if i, ok := owners[name]; ok {
			return i
		}
		owners[name] = slices.IndexFunc(sources, func(s source) bool {
			return s.member.Type == config.TypeProxy && h.internalName(claims, name) || s.supplies(name)
		})
		if i := owners[name]; i >= 0 && sources[i].member.Type == config.TypeProxy && h.internalName(claims, name) {
			owners[name] = -1
		}
		return owners[name]
	}
	head := ""
	parts := []io.Reader{nil}
	for _, s := range sources {
		head = max(head, s.head)
		parts = append(parts, s.versions.open())
	}
	parts[0] = strings.NewReader(head + indexHead)
	return makeCatalog(parts, func(part int, l versionsLine, line []byte) []byte {
		if ownerOf(string(l.name)) != part-1 {
			return nil
		}
		return line
	})
}

// owner returns the member that supplies the gem l asks about, whose
// answer is then in l, or nil.
func (h *GroupHandler) owner(r *http.Request, members []format.Member, claims map[string]bool, l *lookup) (*format.Member, *group.Response) {
	buf := h.g.Buffers()
	defer buf.Release()
	for i, m := range members {
		if m.Type == config.TypeProxy && h.internalName(claims, l.gem.name) {
			return nil, nil
		}
		resp := h.g.Fetch(r.WithContext(withLookup(r.Context(), l)), buf, m, http.MethodGet, "/"+infoDir+l.gem.name, nil)
		switch {
		case resp.Status == http.StatusOK:
			return &members[i], nil
		case resp.Result() != group.ResultMiss:
			return nil, resp
		}
	}
	return nil, nil
}

// serveInfo answers a gem's info file from the member that supplies it.
func (h *GroupHandler) serveInfo(w http.ResponseWriter, r *http.Request, name string) {
	if !h.g.AuthorizeRead(w, r, name) {
		return
	}
	h.serveFrom(w, r, []gemRef{{name: name}}, infoDir+name)
}

// serveFile answers a gem or its gemspec from the member that supplies it.
func (h *GroupHandler) serveFile(w http.ResponseWriter, r *http.Request, rt route, p string) {
	var may []gemRef
	for _, g := range rt.refs {
		if h.g.CanRead(r, g.name) {
			may = append(may, g)
		}
	}
	if len(may) == 0 {
		h.g.AuthorizeRead(w, r, rt.refs[0].name) // answers why not
		return
	}
	h.serveFrom(w, r, may, p)
}

// serveFrom answers p, a file of one of refs, from the member that
// supplies that gem: the first that lists the version, or else one that
// has the gem and says why it does not serve it.
func (h *GroupHandler) serveFrom(w http.ResponseWriter, r *http.Request, refs []gemRef, p string) {
	members := orderMembers(h.g.Members())
	claims, fail := h.claims(r, members)
	if fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	var from *format.Member
	for _, g := range refs {
		l := &lookup{gem: g}
		m, fail := h.owner(r, members, claims, l)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		if m != nil && l.lists {
			from = m
			break
		}
		from = cmp.Or(from, m)
	}
	if from == nil {
		h.g.NotFound(w, p)
		return
	}
	if resp, served := h.g.Stream(w, r, *from, "/"+p); !served {
		h.g.Relay(w, r, resp)
	}
}

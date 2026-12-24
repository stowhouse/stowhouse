package helm

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/version"
)

// GroupHandler serves one Helm group repository: its members' indexes
// merged into one. It is safe for concurrent use.
//
//   - Hosted members come first, then proxies, each in the group's order.
//     A chart that a hosted member holds or has claimed, or that an
//     exclusive pattern matches, is never taken from a proxy, whatever
//     its version.
//   - A version comes from the first member that has it. One that a
//     member's policy refuses, or a chart its upstream patterns keep out,
//     is not taken from a later member.
//   - A download goes to the member the merged index took the version
//     from, whose own policy and audit apply.
//   - A failing member fails the index: helm would take one without its
//     charts for the whole truth. A download needs only the members up to
//     the one that answers it.
//   - PUT, POST and DELETE go to writable_member.
type GroupHandler struct {
	g    *group.Group
	repo string
	deps format.Deps

	mu      sync.Mutex
	members map[string]*memberIndex // by member name
	merged  slot[*mergedIndex]
}

// memberIndex is what a member answered for its index.
type memberIndex struct {
	etag    string
	names   []string // in order
	entries map[string][]byte
	tail    indexTail
	// refused are the versions its policy refused, by chart and
	// precedenceKey.
	refused map[string]map[string]bool
	// patterns are the member's upstream patterns.
	patterns format.UpstreamFilter
}

// mergedIndex is a group's index for one set of member answers.
type mergedIndex struct {
	lines []indexLine
	tail  indexTail
	body  *rendered
}

// NewGroup returns the handler for repo, a helm group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatHelm {
		return nil, errors.New("helm: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatHelm)
	}
	g, err := group.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, repo: repo.Name, deps: deps, members: map[string]*memberIndex{}}, nil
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
	if p == indexFile {
		h.serveIndex(w, r)
		return
	}
	c, ok := parseChartPath(p)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: this group serves "+indexFile+" and the charts it lists")
		return
	}
	h.serveChart(w, r, c)
}

// ordered returns the members as they are asked: every one that is not a
// proxy first. One that is not served now counts as hosted, its type being
// unknown.
func (h *GroupHandler) ordered() []format.Member {
	all := h.g.Members()
	slices.SortStableFunc(all, func(a, b format.Member) int {
		pa, pb := a.Type == config.TypeProxy, b.Type == config.TypeProxy
		switch {
		case pa == pb:
			return 0
		case pb:
			return -1
		}
		return 1
	})
	return all
}

// claims returns the chart names the hosted members have claimed.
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
	h.g.Log().ErrorContext(r.Context(), "helm: group request failed", "repo", h.repo, "err", err)
	return h.g.Failure(format.Member{}, http.StatusInternalServerError, "internal error")
}

// fetch returns m's index, asking for it only if it changed since the last
// time. Both results are nil for a member that has none.
func (h *GroupHandler) fetch(r *http.Request, buf *group.Buffers, m format.Member) (*memberIndex, *group.Response) {
	h.mu.Lock()
	known := h.members[m.Name]
	h.mu.Unlock()
	hdr := http.Header{"Accept-Encoding": {"identity"}}
	if known != nil {
		hdr.Set("If-None-Match", known.etag)
	}
	resp := h.g.Fetch(r, buf, m, http.MethodGet, "/"+indexFile, hdr)
	switch {
	case resp.Result() == group.ResultMiss:
		return nil, nil
	case resp.Result() != group.ResultHit:
		return nil, resp
	case resp.Status == http.StatusNotModified && known != nil:
		return known, nil
	}
	mi, err := newMemberIndex(resp)
	if err != nil {
		return nil, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" served an index this group cannot read: "+err.Error())
	}
	h.mu.Lock()
	h.members[m.Name] = mi
	h.mu.Unlock()
	return mi, nil
}

func newMemberIndex(resp *group.Response) (*memberIndex, error) {
	lines, tail, err := splitLines(resp.Body)
	if err != nil {
		return nil, err
	}
	mi := &memberIndex{etag: resp.Header.Get("ETag"), tail: tail, entries: make(map[string][]byte, len(lines)), refused: map[string]map[string]bool{}}
	for _, l := range lines {
		mi.names = append(mi.names, l.name)
		mi.entries[l.name] = l.entries
	}
	for v := range format.List(resp.Header, format.HeaderRefusedVersions) {
		name, vers, _ := strings.Cut(v, "@")
		if mi.refused[name] == nil {
			mi.refused[name] = map[string]bool{}
		}
		if sem, ok := parseVersion(vers); ok {
			mi.refused[name][precedenceKey(sem)] = true
		}
	}
	var up config.Upstream
	for p := range format.List(resp.Header, format.HeaderUpstreamPatterns) {
		if s, ok := strings.CutPrefix(p, "+"); ok {
			up.Include = append(up.Include, s)
		} else if s, ok := strings.CutPrefix(p, "-"); ok {
			up.Exclude = append(up.Exclude, s)
		}
	}
	mi.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatHelm, Upstream: up})
	return mi, nil
}

// excludes reports whether the member's upstream patterns keep name out.
func (mi *memberIndex) excludes(name string) bool {
	_, refused := mi.patterns.Refusal(name)
	return refused
}

// listed is one version of a member's index.
type listed struct {
	raw json.RawMessage
	sem version.SemVer
	key string
}

// versions returns the versions of chart name that mi lists.
func (mi *memberIndex) versions(name string) ([]listed, error) {
	raw, ok := mi.entries[name]
	if !ok {
		return nil, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	out := make([]listed, 0, len(entries))
	for _, e := range entries {
		var v struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(e, &v); err != nil {
			return nil, err
		}
		sem, ok := parseVersion(v.Version)
		if !ok {
			return nil, fmt.Errorf("version %q of %s is not SemVer 2", v.Version, name)
		}
		out = append(out, listed{raw: e, sem: sem, key: precedenceKey(sem)})
	}
	return out, nil
}

// serveIndex answers the merged index, of the charts the reader may see.
func (h *GroupHandler) serveIndex(w http.ResponseWriter, r *http.Request) {
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	members := h.ordered()
	claims, fail := h.claims(r, members)
	if fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	kh := sha256.New()
	var hostedIdx, proxyIdx []*memberIndex
	for _, m := range members {
		mi, fail := h.fetch(r, buf, m)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		if mi == nil {
			continue
		}
		fmt.Fprintf(kh, "%s\x00%s\x00", m.Name, mi.etag)
		if m.Type == config.TypeProxy {
			proxyIdx = append(proxyIdx, mi)
		} else {
			hostedIdx = append(hostedIdx, mi)
		}
	}
	names := make([]string, 0, len(claims))
	for n := range claims {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(kh, "\x00%q", names)
	x, err := h.merged.get(string(kh.Sum(nil)), func() (*mergedIndex, error) { return h.merge(hostedIdx, proxyIdx, claims) })
	if err != nil {
		h.g.Relay(w, r, h.internal(r, err))
		return
	}
	body, err := readable(x.lines, x.tail, x.body, func(name string) bool { return h.g.CanRead(r, name) })
	if err != nil {
		h.g.Relay(w, r, h.internal(r, err))
		return
	}
	serveIndex(w, r, body, "")
}

// merge merges the members' indexes, in their order.
func (h *GroupHandler) merge(hostedIdx, proxyIdx []*memberIndex, claims map[string]bool) (*mergedIndex, error) {
	x := &mergedIndex{}
	sources := map[string][]*memberIndex{}
	for _, mi := range hostedIdx {
		for _, n := range mi.names {
			sources[n] = append(sources[n], mi)
		}
	}
	internal := make(map[string]bool, len(sources))
	for n := range sources {
		internal[n] = true
	}
	for i, mi := range proxyIdx {
		for _, n := range mi.names {
			if internal[n] || claims[n] || h.g.Exclusive(n) ||
				slices.ContainsFunc(proxyIdx[:i], func(earlier *memberIndex) bool { return earlier.excludes(n) }) {
				continue
			}
			sources[n] = append(sources[n], mi)
		}
	}
	all := slices.Concat(hostedIdx, proxyIdx)
	for _, mi := range all {
		x.tail.Generated = later(x.tail.Generated, mi.tail.Generated)
	}
	if h.g.HasWritable() {
		x.tail.ServerInfo = &serverInfo{ContextPath: contextPath(h.deps.BaseURL, h.repo)}
	}
	for n, from := range sources {
		entries, err := mergeChart(n, from, all)
		if err != nil {
			return nil, err
		}
		if entries != nil {
			x.lines = append(x.lines, indexLine{name: n, entries: entries})
		}
	}
	slices.SortFunc(x.lines, func(a, b indexLine) int { return strings.Compare(a.name, b.name) })
	var err error
	x.body, err = render(x.lines, x.tail)
	return x, err
}

// mergeChart merges the entries of chart name of the members in from, or
// returns nil when nothing is left. A version refused by a member of all
// that comes before the one listing it is left out.
func mergeChart(name string, from, all []*memberIndex) ([]byte, error) {
	if len(from) == 1 && !slices.ContainsFunc(all, func(mi *memberIndex) bool { return mi != from[0] && len(mi.refused[name]) > 0 }) {
		return from[0].entries[name], nil
	}
	taken := map[string]bool{}
	var kept []listed
	for _, mi := range all {
		if slices.Contains(from, mi) {
			versions, err := mi.versions(name)
			if err != nil {
				return nil, err
			}
			for _, v := range versions {
				if !taken[v.key] {
					kept = append(kept, v)
				}
			}
			for _, v := range versions {
				taken[v.key] = true
			}
		}
		for key := range mi.refused[name] {
			taken[key] = true
		}
	}
	if len(kept) == 0 {
		return nil, nil
	}
	slices.SortStableFunc(kept, func(a, b listed) int { return b.sem.Compare(a.sem) })
	raw := make([][]byte, len(kept))
	for i, v := range kept {
		raw[i] = v.raw
	}
	return newLine(name, raw).entries, nil
}

// serveChart answers a chart from the first member that lists the version
// or whose policy or patterns refuse it, which is the one the merged
// index takes it from.
func (h *GroupHandler) serveChart(w http.ResponseWriter, r *http.Request, c chartRef) {
	if !h.g.AuthorizeRead(w, r, c.name) {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	members := h.ordered()
	claims, fail := h.claims(r, members)
	if fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	sem, _ := parseVersion(c.version)
	key := precedenceKey(sem)
	internal := claims[c.name] || h.g.Exclusive(c.name)
	for _, m := range members {
		if m.Type == config.TypeProxy && internal {
			break
		}
		mi, fail := h.fetch(r, buf, m)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		if mi == nil {
			continue
		}
		versions, err := mi.versions(c.name)
		if err != nil {
			h.g.Relay(w, r, h.internal(r, err))
			return
		}
		internal = internal || len(versions) > 0 && m.Type != config.TypeProxy
		if mi.excludes(c.name) || mi.refused[c.name][key] || slices.ContainsFunc(versions, func(v listed) bool { return v.key == key }) {
			if resp, served := h.g.Stream(w, r, m, "/"+c.path()); !served {
				h.g.Relay(w, r, resp)
			}
			return
		}
	}
	h.g.NotFound(w, c.path())
}

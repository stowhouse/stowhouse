package nuget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// GroupHandler serves one NuGet group repository: its members behind one
// service index. It is safe for concurrent use.
//
//   - A package's metadata is merged from the members that have it: hosted
//     members first, then proxies, each in the group's order. The proxies
//     are not asked for an id that a hosted member has or has claimed, or
//     that an exclusive pattern matches, whatever the version.
//   - A version comes from the first member that lists it. One that a
//     member's policy refuses is not taken from a later member.
//   - A download goes to the first member that has the version, whose own
//     policy and audit apply.
//   - Search covers all members, with the same rule for internal ids, and
//     the vulnerability data is that of every proxy that has some.
//   - Pushes, unlists and deletes go to writable_member.
type GroupHandler struct {
	g    *group.Group
	deps format.Deps
}

// NewGroup returns the handler for repo, a nuget group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatNuGet {
		return nil, wrongFormat(repo)
	}
	g, err := group.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, deps: deps}, nil
}

// plain asks a member for a document as it is: a merge reads it.
var plain = http.Header{"Accept-Encoding": {"identity"}}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.g.Mount())
	if !ok {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	rt := parseRoute(p)
	if r.Method != http.MethodGet && r.Method != http.MethodHead || rt.kind == routePublish || rt.kind == routeSymbolPublish {
		h.g.Forward(w, r, "/"+p)
		return
	}
	if rt.kind == routeNone {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if !h.g.AuthorizeRead(w, r, rt.id) {
		return
	}
	switch rt.kind {
	case routeService:
		body, err := renderService(h.base(r), h.g.HasWritable(), len(h.vulnerabilities(r)) > 0)
		h.serveJSON(w, r, body, err)
	case routeRegistration, routeVersions:
		buf := h.g.Buffers()
		defer buf.Release()
		m, ok := h.merged(w, r, buf, rt.id)
		if !ok {
			return
		}
		body, err := renderAllowed(urls{h.base(r)}, rt, m.rels, nil)
		h.serveJSON(w, r, body, err)
	case routeLeaf:
		h.serveLeaf(w, r, rt)
	case routePackage, routeNuspec, routeSymbols:
		sub := "/" + HostedPackagePath(rt.id, rt.version)
		if rt.kind == routeSymbols {
			sub = "/" + HostedSymbolsPath(rt.id, rt.version)
		}
		if rt.kind == routeNuspec {
			sub = "/" + flatDir + rt.id + "/" + rt.version + "/" + rt.id + ".nuspec"
		}
		h.g.Serve(w, r, sub, &group.Probe{Name: rt.id, Sub: registrationSub(rt.id), Header: plain})
	case routeSearch:
		h.searcher(r).serve(w, r, h.base(r), h.g.Log())
	case routeVulnerabilities:
		h.serveVulnerabilities(w, r, rt.file)
	}
}

func registrationSub(id string) string { return "/" + registrationDir + id + "/index.json" }

func (h *GroupHandler) base(r *http.Request) string { return h.g.URL(r) + "/" }

func (h *GroupHandler) serveJSON(w http.ResponseWriter, r *http.Request, body []byte, err error) {
	if err != nil {
		h.g.Log().ErrorContext(r.Context(), "nuget: group request failed", "repo", h.g.Name(), "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	serveDocument(w, r, h.deps.BaseURL, h.deps.TrustedProxies, jsonContentType, body)
}

// mergedPackage is a package as its members have it.
type mergedPackage struct {
	rels []*release
	// from is the member each version comes from, by canonical version.
	from map[string]format.Member
}

// merged collects package id from the members. ok is false when the
// request has been answered.
func (h *GroupHandler) merged(w http.ResponseWriter, r *http.Request, buf *group.Buffers, id string) (m mergedPackage, ok bool) {
	hits, fail := h.g.Collect(r, buf, id, http.MethodGet, registrationSub(id), plain)
	if len(hits) == 0 {
		if fail == nil {
			writeError(w, http.StatusNotFound, "not found: "+id)
			return m, false
		}
		h.g.Relay(w, r, fail)
		return m, false
	}
	m.from = map[string]format.Member{}
	refused := map[string]bool{}
	for _, resp := range hits {
		rels, err := memberReleases(id, resp)
		resp.Body = nil // decoded
		if err != nil {
			// Without it the group would show another version as the newest.
			h.g.Log().ErrorContext(r.Context(), "nuget: group: member metadata does not decode", "repo", h.g.Name(), "member", resp.Member.Name, "id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return m, false
		}
		for _, rel := range rels {
			if _, taken := m.from[rel.key]; taken || refused[rel.key] {
				continue
			}
			m.from[rel.key] = resp.Member
			m.rels = append(m.rels, rel)
		}
		for v := range format.List(resp.Header, format.HeaderRefusedVersions) {
			refused[v] = true
		}
	}
	m.rels = merge(m.rels)
	return m, true
}

// memberReleases reads a registration index as a member wrote it.
func memberReleases(id string, resp *group.Response) ([]*release, error) {
	pages, err := parseIndex(strings.NewReader(string(resp.Body)))
	if err != nil {
		return nil, err
	}
	var out []*release
	for _, p := range pages {
		var skip skipped
		rels, err := parseItems(id, p.Items, &skip)
		if err != nil {
			return nil, err
		}
		if skip.n > 0 {
			return nil, errors.New(skip.first)
		}
		out = append(out, rels...)
	}
	return out, nil
}

// serveLeaf answers one version's document: that of the member the merge
// takes the version from, with this group's URLs.
func (h *GroupHandler) serveLeaf(w http.ResponseWriter, r *http.Request, rt route) {
	buf := h.g.Buffers()
	defer buf.Release()
	m, ok := h.merged(w, r, buf, rt.id)
	if !ok {
		return
	}
	rel := find(m.rels, rt.version)
	if rel == nil {
		// The member that refuses the version says why, as for a download.
		h.g.Serve(w, r, "/"+registrationDir+rt.id+"/"+rt.version+".json", &group.Probe{Name: rt.id, Sub: registrationSub(rt.id), Header: plain})
		return
	}
	resp := h.g.Fetch(r, buf, m.from[rel.key], http.MethodGet, "/"+registrationDir+rt.id+"/"+rt.version+".json", plain)
	if resp.Result() != group.ResultHit {
		h.g.Relay(w, r, resp)
		return
	}
	var l servedLeaf
	if err := json.Unmarshal(resp.Body, &l); err != nil {
		h.serveJSON(w, r, nil, fmt.Errorf("member %s: %w", resp.Member.Name, err))
		return
	}
	u := urls{h.base(r)}
	l.URL, l.CatalogEntry, l.PackageContent, l.Registration = u.leaf(rel), u.leaf(rel), u.content(rel), u.index(rt.id)
	body, err := json.Marshal(l)
	h.serveJSON(w, r, body, err)
}

// searcher is the search of the group for r's principal. A member not
// served now counts as hosted, as for every read.
func (h *GroupHandler) searcher(r *http.Request) *searcher {
	s := &searcher{index: h.deps.Search, canRead: func(id string) bool { return h.g.CanRead(r, id) }}
	var repos []string
	for _, m := range h.g.Members() {
		s.members = append(s.members, searchMember{name: m.Name, hosted: m.Type != config.TypeProxy, patterns: m.Patterns})
		if m.Type != config.TypeProxy {
			repos = append(repos, m.Name)
		}
	}
	s.internal = func(ctx context.Context, ids []string) (map[string]bool, error) {
		var claims []meta.HostedClaim
		if h.deps.Hosted != nil && len(repos) > 0 {
			var err error
			if claims, err = h.deps.Hosted.ListHostedClaimsIn(ctx, repos); err != nil {
				return nil, fmt.Errorf("nuget: the members' claims: %w", err)
			}
		}
		internal := map[string]bool{}
		for _, c := range claims {
			internal[c.Name] = true
		}
		for _, id := range ids {
			internal[id] = internal[id] || h.g.Exclusive(id)
		}
		return internal, nil
	}
	return s
}

// vulnerabilities returns the pages of every proxy member that has
// vulnerability data, at their paths in this group. A member that fails is
// left out: the data warns, it decides nothing.
func (h *GroupHandler) vulnerabilities(r *http.Request) []vulnerabilityPage {
	buf := h.g.Buffers()
	defer buf.Release()
	var out []vulnerabilityPage
	for _, m := range h.g.Members() {
		if m.Type != config.TypeProxy {
			continue
		}
		resp := h.g.Fetch(r, buf, m, http.MethodGet, "/"+vulnerabilitiesDir+"index.json", plain)
		if resp.Result() != group.ResultHit {
			continue
		}
		pages, err := parseVulnerabilityIndex(resp.Body)
		if err != nil {
			continue
		}
		for _, p := range pages {
			p.URL = joinURL(h.base(r)+vulnerabilitiesDir, m.Name, p.Name+".json")
			out = append(out, p)
		}
	}
	return out
}

// serveVulnerabilities answers the vulnerability index, or the page file
// names, as "<member>/<page>.json".
func (h *GroupHandler) serveVulnerabilities(w http.ResponseWriter, r *http.Request, file string) {
	if file == "" {
		pages := h.vulnerabilities(r)
		if len(pages) == 0 {
			writeError(w, http.StatusNotFound, "not found: no member has vulnerability data")
			return
		}
		body, err := json.Marshal(pages)
		h.serveJSON(w, r, body, err)
		return
	}
	name, page, _ := strings.Cut(file, "/")
	for _, m := range h.g.Members() {
		if m.Name != name || m.Type != config.TypeProxy || !validID(strings.TrimSuffix(page, ".json")) {
			continue
		}
		if resp, served := h.g.Stream(w, r, m, "/"+vulnerabilitiesDir+page); !served {
			h.g.Relay(w, r, resp)
		}
		return
	}
	writeError(w, http.StatusNotFound, "not found")
}

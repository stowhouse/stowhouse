package cran

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// maxMemberDirs bounds the members' indexes a group keeps parsed.
const maxMemberDirs = 48

// GroupHandler serves a cran group repository: one index of its members'
// indexes, in which a package comes from one member only, the first that
// has it, a hosted member before a proxy. A package that a hosted member
// has, has claimed, or that group.exclusive names never comes from a
// proxy. A package file is served by the member its package comes from.
type GroupHandler struct {
	g    *group.Group
	repo string
	deps format.Deps

	mu      sync.Mutex
	members map[string]*memberDir // by member name and path
	merged  map[string]*mergedIndex
}

// memberDir is a member's index of one directory as it last answered.
type memberDir struct {
	mu  sync.Mutex // held while the member is asked
	cur *memberIndex
}

type memberIndex struct {
	etag string
	idx  *index
	// withheld are the packages the member's policy keeps out, and
	// patterns its upstream patterns: neither comes from a later member.
	withheld map[string]bool
	patterns format.UpstreamFilter
}

// supplies reports whether the member is where name comes from, if from
// anywhere: it lists it, or keeps it out on purpose.
func (mi *memberIndex) supplies(name string) bool {
	if mi == nil {
		return false
	}
	if _, out := mi.patterns.Refusal(name); out {
		return true
	}
	return mi.withheld[name] || mi.idx.find(name) != nil
}

type source struct {
	member format.Member
	index  *memberIndex
}

type mergedIndex struct {
	key    string
	kept   []*record
	served *served
}

// NewGroup returns the handler of a cran group repository.
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatCRAN {
		return nil, wrongFormat(repo)
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, repo: repo.Name, deps: deps, members: map[string]*memberDir{}, merged: map[string]*mergedIndex{}}, nil
}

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
	switch f := parsePath(p); f.kind {
	case kindIndex:
		h.serveIndex(w, r, f)
	case kindRDS:
		format.WriteTextError(w, http.StatusNotFound, rdsMessage)
	case kindFile, kindArchive:
		h.servePackage(w, r, f)
	default:
		notServed(w, p)
	}
}

// orderMembers puts hosted members before proxies, each kind in the
// configured order.
func orderMembers(all []format.Member) []format.Member {
	rank := func(m format.Member) int {
		if m.Type == config.TypeProxy {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(all, func(a, b format.Member) int { return rank(a) - rank(b) })
	return all
}

// claims returns the package names the hosted members have claimed.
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

func (h *GroupHandler) internal(r *http.Request, err error) *group.Response {
	h.g.Log().ErrorContext(r.Context(), "cran: group request failed", "repo", h.repo, "err", err)
	return h.g.Failure(format.Member{}, http.StatusInternalServerError, "internal error")
}

func (h *GroupHandler) memberDir(key string) *memberDir {
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.members[key]
	if d == nil {
		if len(h.members) >= maxMemberDirs {
			clear(h.members)
		}
		d = &memberDir{}
		h.members[key] = d
	}
	return d
}

// fetch returns member m's index of d, nil when it has none. The member is
// asked every time, with the ETag of what is kept, so that its own policy
// and freshness decide.
func (h *GroupHandler) fetch(r *http.Request, m format.Member, d dir) (*memberIndex, *group.Response) {
	sub := "/" + d.path + "/" + indexFile
	md := h.memberDir(m.Name + sub)
	md.mu.Lock()
	defer md.mu.Unlock()
	hdr := http.Header{"Accept-Encoding": {"identity"}}
	if md.cur != nil {
		hdr.Set("If-None-Match", md.cur.etag)
	}
	var body bytes.Buffer
	resp := h.g.Save(r, &body, m, sub, hdr)
	switch {
	case resp.Status == http.StatusOK:
		idx, err := readIndex(body.Bytes())
		if err != nil {
			md.cur = nil
			return nil, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" served an index this group cannot read: "+err.Error())
		}
		mi := &memberIndex{etag: resp.Header.Get("ETag"), idx: idx, withheld: format.List(resp.Header, format.HeaderRefusedPackages)}
		var up config.Upstream
		for p := range format.List(resp.Header, format.HeaderUpstreamPatterns) {
			if s, ok := strings.CutPrefix(p, "+"); ok {
				up.Include = append(up.Include, s)
			} else if s, ok := strings.CutPrefix(p, "-"); ok {
				up.Exclude = append(up.Exclude, s)
			}
		}
		mi.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatCRAN, Upstream: up})
		md.cur = mi
	case resp.Status == http.StatusNotModified && md.cur != nil:
	case resp.Result() == group.ResultMiss:
		md.cur = nil
		return nil, nil
	default:
		md.cur = nil
		return nil, resp
	}
	return md.cur, nil
}

func (h *GroupHandler) internalName(claims map[string]bool, name string) bool {
	return claims[name] || h.g.Exclusive(name)
}

func (h *GroupHandler) serveIndex(w http.ResponseWriter, r *http.Request, f ref) {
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
		mi, fail := h.fetch(r, m, f.dir)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		etag := ""
		if mi != nil {
			etag = mi.etag
		}
		fmt.Fprintf(kh, "%s\x00%s\x00%s\x00", m.Name, m.Type, etag)
		sources = append(sources, source{member: m, index: mi})
	}
	if !slices.ContainsFunc(sources, func(s source) bool { return s.index != nil }) {
		h.g.NotFound(w, f.dir.path+"/"+indexFile)
		return
	}
	names := make([]string, 0, len(claims))
	for n := range claims {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(kh, "%q", names)
	m, err := h.merge(f.dir.path, string(kh.Sum(nil)), sources, claims)
	var s *served
	if err == nil {
		s, err = m.served.restrict(m.kept, func(name string) bool { return h.g.CanRead(r, name) })
	}
	if err != nil {
		h.g.Relay(w, r, h.internal(r, err))
		return
	}
	s.serve(w, r, f.gz, "")
}

// merge writes the group's index of one directory, or returns the one it
// wrote of the same members' indexes and claims.
func (h *GroupHandler) merge(path, key string, sources []source, claims map[string]bool) (*mergedIndex, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.merged[path]; m != nil && m.key == key {
		return m, nil
	}
	owners := map[string]int{}
	owner := func(name string) int {
		if o, known := owners[name]; known {
			return o
		}
		o := -1
		for i, s := range sources {
			if s.member.Type == config.TypeProxy && h.internalName(claims, name) {
				break
			}
			if s.index.supplies(name) {
				o = i
				break
			}
		}
		owners[name] = o
		return o
	}
	next := &mergedIndex{key: key}
	for i, s := range sources {
		if s.index == nil {
			continue
		}
		for j := range s.index.idx.records {
			if r := &s.index.idx.records[j]; owner(r.name) == i {
				next.kept = append(next.kept, r)
			}
		}
	}
	var err error
	if next.served, err = newServed(next.kept); err != nil {
		return nil, err
	}
	if len(h.merged) >= maxDirs {
		clear(h.merged)
	}
	h.merged[path] = next
	return next, nil
}

// servePackage serves a package file from the member its package comes
// from: the first whose index of the file's directory has the package or
// keeps it out, and for an internal name never a proxy.
func (h *GroupHandler) servePackage(w http.ResponseWriter, r *http.Request, f ref) {
	if !h.g.AuthorizeRead(w, r, f.name) {
		return
	}
	members := orderMembers(h.g.Members())
	claims, fail := h.claims(r, members)
	if fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	for _, m := range members {
		if m.Type == config.TypeProxy && h.internalName(claims, f.name) {
			break
		}
		mi, fail := h.fetch(r, m, f.dir)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		if !mi.supplies(f.name) {
			continue
		}
		if resp, served := h.g.Stream(w, r, m, "/"+f.asked()); !served {
			h.g.Relay(w, r, resp)
		}
		return
	}
	if f.kind != kindArchive {
		h.g.NotFound(w, f.asked())
		return
	}
	// A package no index lists any more has only archived versions: they
	// come from the first member that has the file, and for an internal
	// name from no proxy.
	for _, m := range members {
		if m.Type == config.TypeProxy && h.internalName(claims, f.name) {
			break
		}
		resp, served := h.g.Stream(w, r, m, "/"+f.asked())
		if served {
			return
		}
		if resp.Result() != group.ResultMiss {
			h.g.Relay(w, r, resp)
			return
		}
	}
	h.g.NotFound(w, f.asked())
}

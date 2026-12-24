package apk

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/live"
)

const (
	// maxMemberDirs is how many indexes of members a group keeps.
	maxMemberDirs = 32
	// memberTTL is how long a download trusts what a proxy member listed
	// without asking it again. A hosted member is always asked.
	memberTTL = time.Minute
)

// GroupHandler serves one apk group repository: its members' indexes merged
// into one, signed with the group's own keys. It is safe for concurrent
// use.
//
//   - A hosted member, which has no directories, is part of the index of
//     every directory; a proxy, of those its upstream has. A directory that
//     none of the group's proxies has is not found.
//   - Hosted members come first, then proxies, each in the group's order.
//     A package a hosted member holds or has claimed, or that an exclusive
//     pattern matches, is never taken from a proxy, and neither is one that
//     says it provides such a package.
//   - A package, with all its versions, comes from the first member that
//     has it. A member whose policy refuses all of it, or whose upstream
//     patterns keep it out, has it too: it is then in no index.
//   - A download goes to that member, whose own policy and audit apply.
//   - A failing member fails the index: a client would take one without
//     its packages for the whole truth. A download needs only the members
//     up to the one that answers it.
//   - PUT and DELETE go to writable_member.
type GroupHandler struct {
	g       *group.Group
	repo    string
	deps    format.Deps
	signers *apksign.Signers

	members    live.Recent[memberDir] // by member name and path
	merged     live.Recent[live.Value[mergedIndex]]
	restricted live.Recent[live.Value[served]]
}

// memberDir is what a member last answered for a directory.
type memberDir struct {
	mu  sync.Mutex // held while the member is asked
	cur *memberIndex
	at  time.Time
}

type memberIndex struct {
	etag string
	idx  *index
	// withheld are the packages it keeps out under its policy.
	withheld map[string]bool
	patterns format.UpstreamFilter
}

// supplies reports whether the member supplies name, if only by keeping it
// out. It is false for nil, a member without the directory.
func (mi *memberIndex) supplies(name string) bool {
	if mi == nil {
		return false
	}
	_, out := mi.patterns.Refusal(name)
	return out || mi.withheld[name] || len(mi.idx.byName[name]) > 0
}

type source struct {
	member format.Member
	index  *memberIndex
}

type mergedIndex struct {
	key    string
	served *served
}

// NewGroup returns the handler for repo, an apk group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
// It reads the keys the repository signs with, so a missing or unusable one
// fails here, at startup.
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatAPK {
		return nil, wrongFormat(repo)
	}
	signers, err := deps.RSASigners(repo)
	if err != nil {
		return nil, err
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{
		g: g, repo: repo.Name, deps: deps, signers: signers,
		members: live.Recent[memberDir]{Max: maxMemberDirs}, merged: live.Recent[live.Value[mergedIndex]]{Max: maxDirs}, restricted: live.Recent[live.Value[served]]{Max: maxRestricted},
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
	if strings.HasPrefix(p, keysDir+"/") {
		if h.g.AuthorizeRead(w, r, "") {
			serveKeys(w, r, p, h.signers)
		}
		return
	}
	if dir, arch, ok := parseIndexPath(p); ok {
		h.serveIndex(w, r, dir, arch)
		return
	}
	pkg, ok := parsePackagePath(p)
	if !ok {
		notServed(w, p)
		return
	}
	h.servePackage(w, r, pkg)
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

// internal logs err, a failure of the group's own, and returns the 500 to
// answer.
func (h *GroupHandler) internal(r *http.Request, err error) *group.Response {
	h.g.Log().ErrorContext(r.Context(), "apk: group request failed", "repo", h.repo, "err", err)
	return h.g.Failure(format.Member{}, http.StatusInternalServerError, "internal error")
}

// memberPath is where m has what the group has at dir.
func memberPath(m format.Member, dir string) string {
	if m.Type == config.TypeProxy {
		return "/" + dir
	}
	return "/"
}

// fetch returns m's index of arch below dir, asking for it only if it
// changed since the last time, or, with recently, if that was long ago.
// Both results are nil for a member that has none.
func (h *GroupHandler) fetch(r *http.Request, m format.Member, dir, arch string, recently bool) (*memberIndex, *group.Response) {
	sub := memberPath(m, dir) + arch + "/" + indexFile
	key := m.Name + sub
	d := h.members.Get(key)
	d.mu.Lock()
	defer d.mu.Unlock()
	if recently && m.Type == config.TypeProxy && d.cur != nil && time.Since(d.at) < memberTTL {
		return d.cur, nil
	}
	hdr := http.Header{"Accept-Encoding": {"identity"}}
	if d.cur != nil {
		hdr.Set("If-None-Match", d.cur.etag)
	}
	var body bytes.Buffer
	resp := h.g.Save(r, &body, m, sub, hdr)
	switch {
	case resp.Status == http.StatusOK:
		mi, err := newMemberIndex(body.Bytes(), arch, resp)
		if err != nil {
			h.members.Drop(key)
			return nil, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" served an index this group cannot read: "+err.Error())
		}
		d.cur = mi
	case resp.Status == http.StatusNotModified && d.cur != nil:
	case resp.Result() == group.ResultMiss:
		d.cur = nil
		h.members.Drop(key)
		return nil, nil
	default:
		// What it answered before is still good for its next 304.
		h.members.Drop(key)
		return nil, resp
	}
	d.at = time.Now()
	h.members.Keep(key, d)
	return d.cur, nil
}

// newMemberIndex reads a member's own answer, which came from this process:
// its signature, if it has one, is not looked at.
func newMemberIndex(doc []byte, arch string, resp *group.Response) (*memberIndex, error) {
	mi := &memberIndex{etag: resp.Header.Get("ETag"), withheld: format.List(resp.Header, format.HeaderRefusedPackages)}
	content, err := withoutSignature(doc)
	if err != nil {
		return nil, err
	}
	if mi.idx, err = readContent(content, arch); err != nil {
		return nil, err
	}
	var up config.Upstream
	for p := range format.List(resp.Header, format.HeaderUpstreamPatterns) {
		if s, ok := strings.CutPrefix(p, "+"); ok {
			up.Include = append(up.Include, s)
		} else if s, ok := strings.CutPrefix(p, "-"); ok {
			up.Exclude = append(up.Exclude, s)
		}
	}
	mi.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatAPK, Upstream: up})
	return mi, nil
}

// internalName reports whether a proxy must not supply name.
func (h *GroupHandler) internalName(claims map[string]bool, name string) bool {
	return claims[name] || h.g.Exclusive(name)
}

// serveIndex answers the merged index, of the packages the reader may see.
func (h *GroupHandler) serveIndex(w http.ResponseWriter, r *http.Request, dir, arch string) {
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
	found := dir == ""
	for _, m := range members {
		mi, fail := h.fetch(r, m, dir, arch, false)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		etag := ""
		if mi != nil {
			etag = mi.etag
			found = found || m.Type == config.TypeProxy
		}
		fmt.Fprintf(kh, "%s\x00%s\x00%s\x00", m.Name, m.Type, etag)
		sources = append(sources, source{member: m, index: mi})
	}
	if !found || !slices.ContainsFunc(sources, func(s source) bool { return s.index != nil }) {
		h.g.NotFound(w, dir+arch+"/"+indexFile)
		return
	}
	names := make([]string, 0, len(claims))
	for n := range claims {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(kh, "%q", names)
	s, err := h.merge(r.Context(), dir+arch, string(kh.Sum(nil)), sources, claims)
	if err == nil {
		s, err = s.restrict(r.Context(), &h.restricted, h.signers, func(name string) bool { return h.g.CanRead(r, name) })
	}
	if err != nil {
		if r.Context().Err() == nil {
			h.g.Relay(w, r, h.internal(r, err))
		}
		return
	}
	s.serve(w, r, "")
}

// merge returns the merged index of sources, which key identifies, for the
// directory at path.
func (h *GroupHandler) merge(ctx context.Context, path, key string, sources []source, claims map[string]bool) (*served, error) {
	l := h.merged.Get(path)
	for {
		x, err := l.Get(ctx, 0, nil, func(ctx context.Context, last *mergedIndex) (*mergedIndex, error) {
			if last != nil && last.key == key {
				return last, nil
			}
			next := &mergedIndex{key: key}
			err := building(ctx, func() (err error) {
				next.served, err = h.build(ctx, sources, claims)
				return err
			})
			return next, err
		})
		if err != nil {
			h.merged.Drop(path)
			return nil, err
		}
		h.merged.Keep(path, l)
		// Another request's merge, of what the members answered it.
		if x.key == key {
			return x.served, nil
		}
	}
}

func (h *GroupHandler) build(ctx context.Context, sources []source, claims map[string]bool) (*served, error) {
	// owners is the member each package comes from, -1 for none.
	owners := map[string]int{}
	owner := func(name string) int {
		o, known := owners[name]
		if known {
			return o
		}
		o = -1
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
	// ours reports whether a proxy may not provide name: a hosted member
	// has it.
	ours := func(name string) bool {
		if h.internalName(claims, name) {
			return true
		}
		return slices.ContainsFunc(sources, func(s source) bool { return s.member.Type != config.TypeProxy && s.index.supplies(name) })
	}
	var records []*record
	left, example := 0, ""
	for i, s := range sources {
		if s.index == nil {
			continue
		}
		for j := range s.index.idx.records {
			r := &s.index.idx.records[j]
			if owner(r.name) != i {
				continue
			}
			if k := slices.IndexFunc(r.standIns, ours); k >= 0 && s.member.Type == config.TypeProxy {
				if left == 0 {
					example = r.name + "-" + r.version + " of " + s.member.Name + " provides " + r.standIns[k]
				}
				left++
				continue
			}
			records = append(records, r)
		}
	}
	if left > 0 {
		h.g.Log().WarnContext(ctx, "apk: left out packages of proxies that provide an internal one", "repo", h.repo, "count", left, "example", example)
	}
	return newServed(h.repo, records, h.signers)
}

// supplies reports whether m supplies name for arch below dir, as its index
// would say.
func (h *GroupHandler) supplies(r *http.Request, m format.Member, p packageRef, recently bool) (bool, *group.Response) {
	if !inquiry.Active(r.Context()) {
		mi, fail := h.fetch(r, m, p.dir, p.arch, recently)
		return mi.supplies(p.name), fail
	}
	buf := h.g.Buffers()
	defer buf.Release()
	resp := h.g.Fetch(r.WithContext(context.WithValue(r.Context(), lookupKey{}, p.name)), buf, m, http.MethodGet, memberPath(m, p.dir)+p.arch+"/"+indexFile, nil)
	switch {
	case resp.Status == http.StatusOK:
		return true, nil
	case resp.Result() == group.ResultMiss:
		return false, nil
	}
	return false, resp
}

// servePackage answers a package from the member the merged index takes it
// from.
func (h *GroupHandler) servePackage(w http.ResponseWriter, r *http.Request, p packageRef) {
	if !h.g.AuthorizeRead(w, r, p.name) {
		return
	}
	members := orderMembers(h.g.Members())
	claims, fail := h.claims(r, members)
	if fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	// A package no member had a minute ago may be new.
	for _, recently := range []bool{true, false} {
		for _, m := range members {
			if m.Type == config.TypeProxy && h.internalName(claims, p.name) {
				break
			}
			has, fail := h.supplies(r, m, p, recently)
			if fail != nil {
				h.g.Relay(w, r, fail)
				return
			}
			if has {
				if resp, served := h.g.Stream(w, r, m, memberPath(m, p.dir)+p.arch+"/"+p.file()); !served {
					h.g.Relay(w, r, resp)
				}
				return
			}
		}
	}
	h.g.NotFound(w, p.path())
}

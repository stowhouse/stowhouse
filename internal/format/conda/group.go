package conda

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/live"
)

const (
	// maxMemberDirs is how many subdirs of members a group keeps the
	// repodata of.
	maxMemberDirs = 64
	// memberTTL is how long a download trusts what a proxy member listed
	// without asking it again. A hosted member is always asked.
	memberTTL = time.Minute
)

// GroupHandler serves one conda group repository: its members' channels
// merged into one, as conda merges channels under strict channel priority.
// It is safe for concurrent use.
//
//   - Hosted members come first, then proxies, each in the group's order.
//     A package a hosted member holds or has claimed, or that an exclusive
//     pattern matches, is never taken from a proxy.
//   - A package, with all its versions, comes from the first member that
//     has it, for the platform or for noarch. A member whose policy
//     refuses all of it, or whose upstream patterns keep it out, has it
//     too: it is then in no index.
//   - A download goes to that member, whose own policy and audit apply.
//   - A failing member fails the index: a client would take one without
//     its packages for the whole truth. A download needs only the members
//     up to the one that answers it.
//   - PUT and DELETE go to writable_member.
type GroupHandler struct {
	g    *group.Group
	repo string
	deps format.Deps

	members    live.Recent[memberDir] // by member name and subdir
	merged     live.Recent[live.Value[mergedIndex]]
	restricted live.Recent[live.Value[served]]
}

// memberDir is what a member last answered for a subdir.
type memberDir struct {
	mu  sync.Mutex // held while the member is asked
	cur *memberIndex
	at  time.Time
}

type memberIndex struct {
	etag   string
	served *served
	// has are the packages it lists, or withholds under its policy.
	has      map[string]bool
	patterns format.UpstreamFilter
}

// source is a member with its index for a platform and for noarch, either
// nil when it has none.
type source struct {
	member       format.Member
	main, noarch *memberIndex
}

// has reports whether the member supplies name, if only by keeping it out.
func (s *source) has(name string) bool { return s.main.supplies(name) || s.noarch.supplies(name) }

// supplies is source.has for one of its indexes, nil when it has none.
func (mi *memberIndex) supplies(name string) bool {
	if mi == nil {
		return false
	}
	_, out := mi.patterns.Refusal(name)
	return out || mi.has[name]
}

type mergedIndex struct {
	key    string
	served *served
}

// NewGroup returns the handler for repo, a conda group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatConda {
		return nil, errors.New("conda: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatConda)
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{
		g: g, repo: repo.Name, deps: deps,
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
	if subdir, zst, ok := parseIndexPath(p); ok {
		h.serveRepodata(w, r, subdir, zst)
		return
	}
	pkg, ok := parsePackagePath(p)
	if !ok {
		notServed(w)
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
	h.g.Log().ErrorContext(r.Context(), "conda: group request failed", "repo", h.repo, "err", err)
	return h.g.Failure(format.Member{}, http.StatusInternalServerError, "internal error")
}

// source asks m for subdir and noarch.
func (h *GroupHandler) source(r *http.Request, m format.Member, subdir string) (*source, *group.Response) {
	s := &source{member: m}
	var fail *group.Response
	if s.main, fail = h.fetch(r, m, subdir, false); fail != nil {
		return nil, fail
	}
	if subdir != noarch {
		s.noarch, fail = h.fetch(r, m, noarch, false)
	}
	return s, fail
}

// fetch returns m's index of subdir, asking for it only if it changed
// since the last time, or, with recently, if that was long ago. Both
// results are nil for a member that has none.
func (h *GroupHandler) fetch(r *http.Request, m format.Member, subdir string, recently bool) (*memberIndex, *group.Response) {
	key := m.Name + "/" + subdir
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
	mi, fail := h.ask(r, m, subdir, d.cur, hdr)
	switch {
	case fail != nil:
		// What it answered before is still good for its next 304.
		h.members.Drop(key)
		return nil, fail
	case mi == nil:
		d.cur = nil
		h.members.Drop(key)
		return nil, nil
	}
	d.cur, d.at = mi, time.Now()
	h.members.Keep(key, d)
	return mi, nil
}

func (h *GroupHandler) ask(r *http.Request, m format.Member, subdir string, known *memberIndex, hdr http.Header) (*memberIndex, *group.Response) {
	f, err := unnamedFile("member")
	if err != nil {
		return nil, h.internal(r, err)
	}
	resp := h.g.Save(r, f, m, "/"+subdir+"/"+repodataFile+zstSuffix, hdr)
	if resp.Status == http.StatusOK {
		mi, err := newMemberIndex(f, subdir, resp)
		if err == nil {
			return mi, nil
		}
		_ = f.Close()
		return nil, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" served repodata this group cannot read: "+err.Error())
	}
	_ = f.Close()
	switch {
	case resp.Status == http.StatusNotModified && known != nil:
		return known, nil
	case resp.Result() == group.ResultMiss:
		return nil, nil
	}
	return nil, resp
}

func newMemberIndex(f *os.File, subdir string, resp *group.Response) (*memberIndex, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, err
	}
	mi := &memberIndex{etag: resp.Header.Get("ETag"), served: &served{f: f, size: size, subdir: subdir, gz: &live.Value[gzipped]{}}, has: map[string]bool{}}
	r, err := mi.served.open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	last := ""
	if err := readLines(r, func(key string, line []byte) error {
		if key != keyPackages && key != keyConda {
			return nil
		}
		file, _, _ := itemFile(line)
		b, _, ok := parseFile(file)
		if !ok {
			return fmt.Errorf("%w: file %.100q", errMalformed, file)
		}
		if b.name != last && !mi.has[b.name] {
			mi.served.names = append(mi.served.names, strings.Clone(b.name))
			mi.has[mi.served.names[len(mi.served.names)-1]] = true
		}
		last = b.name
		return nil
	}); err != nil {
		return nil, err
	}
	for name := range format.List(resp.Header, format.HeaderRefusedPackages) {
		mi.has[name] = true
	}
	var up config.Upstream
	for p := range format.List(resp.Header, format.HeaderUpstreamPatterns) {
		if s, ok := strings.CutPrefix(p, "+"); ok {
			up.Include = append(up.Include, s)
		} else if s, ok := strings.CutPrefix(p, "-"); ok {
			up.Exclude = append(up.Exclude, s)
		}
	}
	mi.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatConda, Upstream: up})
	return mi, nil
}

// internalName reports whether a proxy must not supply name.
func (h *GroupHandler) internalName(claims map[string]bool, name string) bool {
	return claims[name] || h.g.Exclusive(name)
}

// serveRepodata answers the merged index, of the packages the reader may
// see.
func (h *GroupHandler) serveRepodata(w http.ResponseWriter, r *http.Request, subdir string, zst bool) {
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
	sources := make([]*source, 0, len(members))
	for _, m := range members {
		s, fail := h.source(r, m, subdir)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		for _, mi := range []*memberIndex{s.main, s.noarch} {
			etag := ""
			if mi != nil {
				etag = mi.etag
			}
			fmt.Fprintf(kh, "%s\x00%s\x00%s\x00", m.Name, m.Type, etag)
		}
		sources = append(sources, s)
	}
	names := make([]string, 0, len(claims))
	for n := range claims {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(kh, "%q", names)
	s, err := h.merge(r.Context(), subdir, string(kh.Sum(nil)), sources, claims)
	if err == nil {
		s, err = s.restrict(r.Context(), &h.restricted, builds, func(name string) bool { return h.g.CanRead(r, name) })
	}
	if err != nil {
		if r.Context().Err() == nil {
			h.g.Relay(w, r, h.internal(r, err))
		}
		return
	}
	serveRepodata(w, r, h.g.Log(), s, zst, "")
}

// merge returns the merged index of sources, which key identifies.
func (h *GroupHandler) merge(ctx context.Context, subdir, key string, sources []*source, claims map[string]bool) (*served, error) {
	l := h.merged.Get(subdir)
	for {
		x, err := l.Get(ctx, 0, nil, func(ctx context.Context, last *mergedIndex) (*mergedIndex, error) {
			if last != nil && last.key == key {
				return last, nil
			}
			next := &mergedIndex{key: key}
			err := building(ctx, builds, func() (err error) {
				next.served, err = h.build(subdir, sources, claims)
				return err
			})
			return next, err
		})
		if err != nil {
			h.merged.Drop(subdir)
			return nil, err
		}
		h.merged.Keep(subdir, l)
		// Another request's merge, of what the members answered it.
		if x.key == key {
			return x.served, nil
		}
	}
}

func (h *GroupHandler) build(subdir string, sources []*source, claims map[string]bool) (*served, error) {
	owner := func(name string) int {
		for i, s := range sources {
			if s.member.Type == config.TypeProxy && h.internalName(claims, name) {
				return -1
			}
			if s.has(name) {
				return i
			}
		}
		return -1
	}
	var names []string
	owners := map[string]int{}
	for _, s := range sources {
		if s.main == nil {
			continue
		}
		for _, n := range s.main.served.names {
			if _, known := owners[n]; !known {
				owners[n] = owner(n)
			}
		}
	}
	for i, s := range sources {
		if s.main == nil {
			continue
		}
		for _, n := range s.main.served.names {
			if owners[n] == i {
				names = append(names, n)
			}
		}
	}
	slices.Sort(names)
	out, err := newServed(subdir, func(w *repodataWriter) error {
		for _, key := range []string{keyPackages, keyConda, keyRemoved} {
			for i, s := range sources {
				if s.main == nil {
					continue
				}
				if err := s.main.served.copySection(w, key, func(name string) bool {
					o, known := owners[name]
					// What is listed only as removed has no owner yet.
					if !known {
						o = owner(name)
						owners[name] = o
					}
					return o == i
				}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out.names = names
	return out, nil
}

// servePackage answers a package from the member the merged index takes
// it from.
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
			has := false
			// The other index is needed only when this one does not say.
			for _, subdir := range slices.Compact([]string{p.subdir, noarch}) {
				var fail *group.Response
				if has, fail = h.supplies(r, m, subdir, p.name, recently); fail != nil {
					h.g.Relay(w, r, fail)
					return
				}
				if has {
					break
				}
			}
			if has {
				if resp, served := h.g.Stream(w, r, m, "/"+p.path()); !served {
					h.g.Relay(w, r, resp)
				}
				return
			}
		}
	}
	h.g.NotFound(w, p.path())
}

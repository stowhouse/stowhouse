package hex

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// maxMemberIndexes bounds the members' indexes a group keeps parsed.
const maxMemberIndexes = 32

// GroupHandler serves a hex group repository. A package comes from one
// member only, the first that has it, a hosted member before a proxy; a
// name that a hosted member has claimed, or that group.exclusive names,
// never comes from a proxy. Every resource is signed with the group's own
// key and states the group's name: a client knows the group as one
// repository with one public key.
type GroupHandler struct {
	g      *group.Group
	repo   string
	deps   format.Deps
	signer *signer

	mu      sync.Mutex
	members map[string]*memberIndex // by member name and path
	merged  map[string]*mergedIndex // by path
}

// memberIndex is a member's /names or /versions as it last answered.
type memberIndex struct {
	mu       sync.Mutex // held while the member is asked
	etag     string
	idx      *index
	names    map[string]bool
	patterns format.UpstreamFilter
}

type mergedIndex struct {
	key     string
	entries []entry
	res     *resource
}

// NewGroup returns the handler of a hex group repository.
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatHex {
		return nil, wrongFormat(repo)
	}
	g, err := group.New(repo, deps, func(w http.ResponseWriter, status int, msg string) {
		if _, api := w.(*apiWriter); api {
			writeAPIError(w, status, msg)
			return
		}
		format.WriteTextError(w, status, msg)
	})
	if err != nil {
		return nil, err
	}
	s, err := newSigner(repo, deps)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, repo: repo.Name, deps: deps, signer: s, members: map[string]*memberIndex{}, merged: map[string]*mergedIndex{}}, nil
}

func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.g.Mount())
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	f := parsePath(p)
	if f.kind == kindAPI {
		// Publishing, and what a client asks around it, is the writable
		// member's.
		h.g.Forward(&apiWriter{ResponseWriter: w, erlang: wantsErlang(r)}, r, "/"+p)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.g.Forward(w, r, "/"+p)
		return
	}
	switch f.kind {
	case kindNames:
		h.serveIndex(w, r, namesPath)
	case kindVersions:
		h.serveIndex(w, r, versionsPath)
	case kindPackage:
		h.servePackage(w, r, f.name)
	case kindTarball:
		h.serveTarball(w, r, f)
	case kindPublicKey:
		h.signer.servePublicKey(w, r)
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
	h.g.Log().ErrorContext(r.Context(), "hex: group request failed", "repo", h.repo, "err", err)
	return h.g.Failure(format.Member{}, http.StatusInternalServerError, "internal error")
}

func (h *GroupHandler) internalName(claims map[string]bool, name string) bool {
	return claims[name] || h.g.Exclusive(name)
}

// fetchIndex returns member m's index at path, nil when it has none. The
// member is asked every time, with the ETag of what is kept.
func (h *GroupHandler) fetchIndex(r *http.Request, m format.Member, path string) (*memberIndex, *group.Response) {
	h.mu.Lock()
	mi := h.members[m.Name+"/"+path]
	if mi == nil {
		if len(h.members) >= maxMemberIndexes {
			clear(h.members)
		}
		mi = &memberIndex{}
		h.members[m.Name+"/"+path] = mi
	}
	h.mu.Unlock()
	mi.mu.Lock()
	defer mi.mu.Unlock()
	hdr := http.Header{"Accept-Encoding": {"identity"}}
	if mi.idx != nil {
		hdr.Set("If-None-Match", mi.etag)
	}
	var body bytes.Buffer
	resp := h.g.Save(r, &body, m, "/"+path, hdr)
	switch {
	case resp.Status == http.StatusOK:
		// The member is this server's handler: what it serves was
		// verified, or written, by it.
		payload, err := unsigned(body.Bytes(), maxIndexBytes)
		var idx *index
		if err == nil {
			idx, err = decodeIndex(payload)
		}
		if err != nil {
			mi.idx = nil
			return nil, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" served an index this group cannot read: "+err.Error())
		}
		mi.etag, mi.idx, mi.patterns = resp.Header.Get("ETag"), idx, groupPatterns(resp.Header)
		mi.names = make(map[string]bool, len(idx.entries))
		for _, e := range idx.entries {
			mi.names[e.name] = true
		}
	case resp.Status == http.StatusNotModified && mi.idx != nil:
	case resp.Result() == group.ResultMiss:
		mi.idx = nil
		return nil, nil
	default:
		mi.idx = nil
		return nil, resp
	}
	// A copy without the lock, of fields that are replaced, not changed.
	return &memberIndex{etag: mi.etag, idx: mi.idx, names: mi.names, patterns: mi.patterns}, nil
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
	return mi.names[name]
}

func (h *GroupHandler) serveIndex(w http.ResponseWriter, r *http.Request, path string) {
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
	sources := make([]*memberIndex, 0, len(members))
	for _, m := range members {
		mi, fail := h.fetchIndex(r, m, path)
		if fail != nil {
			h.g.Relay(w, r, fail)
			return
		}
		etag := ""
		if mi != nil {
			etag = mi.etag
		}
		fmt.Fprintf(kh, "%s\x00%s\x00%s\x00", m.Name, m.Type, etag)
		sources = append(sources, mi)
	}
	names := make([]string, 0, len(claims))
	for n := range claims {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(kh, "%q", names)
	key := string(kh.Sum(nil))

	h.mu.Lock()
	m := h.merged[path]
	h.mu.Unlock()
	if m == nil || m.key != key {
		m = &mergedIndex{key: key}
		seen := map[string]bool{}
		for i, mi := range sources {
			if mi == nil {
				continue
			}
			proxy := members[i].Type == config.TypeProxy
			for _, e := range mi.idx.entries {
				if seen[e.name] || (proxy && h.internalName(claims, e.name)) {
					continue
				}
				// An earlier member that keeps the name out on purpose
				// is where it comes from: nowhere.
				if slices.ContainsFunc(sources[:i], func(prev *memberIndex) bool { return prev.supplies(e.name) }) {
					continue
				}
				seen[e.name] = true
				m.entries = append(m.entries, e)
			}
		}
		slices.SortFunc(m.entries, func(a, b entry) int { return cmpString(a.name, b.name) })
		var err error
		if m.res, err = h.signer.sign(encodeIndex(h.signer.repository, m.entries)); err != nil {
			h.g.Relay(w, r, h.internal(r, err))
			return
		}
		h.mu.Lock()
		h.merged[path] = m
		h.mu.Unlock()
	}
	res := m.res
	// A token that may read some packages is listed those only.
	if slices.ContainsFunc(m.entries, func(e entry) bool { return !h.g.CanRead(r, e.name) }) {
		kept := slices.DeleteFunc(slices.Clone(m.entries), func(e entry) bool { return !h.g.CanRead(r, e.name) })
		var err error
		if res, err = h.signer.sign(encodeIndex(h.signer.repository, kept)); err != nil {
			h.g.Relay(w, r, h.internal(r, err))
			return
		}
	}
	res.serve(w, r)
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// owner asks the members in order for /packages/<name> and returns the
// first that has it, with its answer; a nil member when none has. An
// answer that is neither a hit nor a miss ends the search: a member that
// cannot say whether the package is its own is not passed over.
func (h *GroupHandler) owner(r *http.Request, name string) (format.Member, *group.Response, *group.Response) {
	members := orderMembers(h.g.Members())
	claims, fail := h.claims(r, members)
	if fail != nil {
		return format.Member{}, nil, fail
	}
	buf := h.g.Buffers()
	defer buf.Release()
	for _, m := range members {
		if m.Type == config.TypeProxy && h.internalName(claims, name) {
			break
		}
		resp := h.g.Fetch(r, buf, m, http.MethodGet, "/"+packagesDir+name, http.Header{"Accept-Encoding": {"identity"}})
		switch {
		case resp.Status == http.StatusOK:
			// The body is the merge memory's, given back on return.
			resp.Body = bytes.Clone(resp.Body)
			return m, resp, nil
		case resp.Result() == group.ResultMiss:
		default:
			resp.Body = bytes.Clone(resp.Body)
			return format.Member{}, nil, resp
		}
	}
	return format.Member{}, nil, nil
}

func (h *GroupHandler) servePackage(w http.ResponseWriter, r *http.Request, name string) {
	if !h.g.AuthorizeRead(w, r, name) {
		return
	}
	m, resp, fail := h.owner(r, name)
	switch {
	case fail != nil:
		h.g.Relay(w, r, fail)
		return
	case resp == nil:
		h.g.NotFound(w, packagesDir+name)
		return
	}
	payload, err := unsigned(resp.Body, maxPackageBytes)
	var p *packageDoc
	if err == nil {
		p, err = decodePackage(payload)
	}
	if err == nil && p.name != name {
		err = malformed("it is of the package %.80q", p.name)
	}
	if err != nil {
		h.g.Relay(w, r, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" served a package this group cannot read: "+err.Error()))
		return
	}
	raws := make([][]byte, len(p.releases))
	for i := range p.releases {
		raws[i] = p.releases[i].raw
	}
	res, err := h.signer.sign(encodePackage(name, h.signer.repository, raws, p.advisories))
	if err != nil {
		h.g.Relay(w, r, h.internal(r, err))
		return
	}
	if v := resp.Header.Get(format.PolicyHeader); v != "" {
		// Part of the ETag, so that a 304 never confirms a stale header.
		w.Header().Set(format.PolicyHeader, v)
		res.etag = strings.TrimSuffix(res.etag, `"`) + "-" + strconv.Itoa(len(v)) + `"`
	}
	res.serve(w, r)
}

func (h *GroupHandler) serveTarball(w http.ResponseWriter, r *http.Request, f ref) {
	if !h.g.AuthorizeRead(w, r, f.name) {
		return
	}
	m, resp, fail := h.owner(r, f.name)
	switch {
	case fail != nil:
		h.g.Relay(w, r, fail)
		return
	case resp == nil:
		h.g.NotFound(w, tarballsDir+tarballName(f.name, f.version))
		return
	}
	if resp, served := h.g.Stream(w, r, m, "/"+tarballsDir+tarballName(f.name, f.version)); !served {
		h.g.Relay(w, r, resp)
	}
}

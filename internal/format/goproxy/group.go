package goproxy

// Go group repositories (ADR 0154) put hosted and proxy members behind one
// GOPROXY URL:
//
//   - <module>/@v/list is the members' lists merged and sorted in semver
//     order. Hosted members are asked first. The proxies are not asked for
//     a module path that a hosted member has or has claimed, or that an
//     exclusive pattern matches, so a public module that takes an internal
//     path is never listed or served (package group). A version a member's
//     policy refused is not taken from a later member.
//   - <module>/@v/<version>.info, .mod and .zip come from the first member
//     that has the version, whose own policy, checksum database
//     verification and audit apply. A refusal is final.
//   - <module>/@latest is the info of the highest version of the merged
//     list (the highest release, else pre-release). For a module without a
//     listed version it is the highest of what the members that have the
//     module answer for @latest.
//   - /sumdb/<name>/... is answered by the first proxy member that proxies
//     that checksum database, so a go command whose GOPROXY is the group
//     verifies public modules without reaching the database itself.
//     Hosted modules are in no checksum database: clients name them in
//     GONOSUMDB.
//   - PUT and DELETE go to writable_member.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

var _ format.GroupFormat = Format{}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

// GroupHandler serves one group of go repositories. It is safe for
// concurrent use.
type GroupHandler struct {
	g *group.Group
}

// NewGroup returns the handler for repo, a go group repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatGo {
		return nil, wrongFormat(repo)
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g}, nil
}

func wrongFormat(repo config.Repository) error {
	return errors.New("goproxy: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatGo)
}

// groupPlain asks a member for a document as it is: a merge reads it.
var groupPlain = http.Header{"Accept-Encoding": {"identity"}}

// ServeHTTP routes requests below the mount path.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sub, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.g.Mount(), "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	rt, err := parsePath(sub)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.g.Forward(w, r, sub)
		return
	}
	if !h.g.AuthorizeRead(w, r, rt.module) {
		return
	}
	switch rt.kind {
	case routeSumDB:
		// Hosted members have none (404), so the first proxy of that
		// database answers.
		h.g.Serve(w, r, sub, nil)
	case routeList:
		h.serveList(w, r, rt)
	case routeLatest:
		h.serveLatest(w, r, rt)
	default:
		h.g.Serve(w, r, sub, h.probe(rt))
	}
}

func groupListSub(rt route) string { return upstreamPath(rt.escModule, "@v/list") }

func (h *GroupHandler) probe(rt route) *group.Probe {
	return &group.Probe{Name: rt.module, Sub: groupListSub(rt), Header: groupPlain}
}

// groupList is a module's version list as the members have it.
type groupList struct {
	// versions are the listed versions no earlier member refused, sorted.
	versions []string
	// refused are the versions some member's policy refused.
	refused map[string]bool
	// members are the members that have the module, in the order asked.
	members []format.Member
}

// merged collects rt's module's lists from the members. ok is false when
// the request has been answered: no member has the module (404), or a
// member's answer is final.
func (h *GroupHandler) merged(w http.ResponseWriter, r *http.Request, rt route) (l groupList, ok bool) {
	buf := h.g.Buffers()
	defer buf.Release()
	hits, fail := h.g.Collect(r, buf, rt.module, http.MethodGet, groupListSub(rt), groupPlain)
	if len(hits) == 0 {
		if fail == nil {
			h.g.NotFound(w, rt.module)
			return l, false
		}
		h.g.Relay(w, r, fail)
		return l, false
	}
	l.refused = map[string]bool{}
	seen := map[string]bool{}
	for _, resp := range hits {
		versions, _, err := parseList(resp.Body, rt.module)
		if err != nil {
			// Without it the group would show another version as the newest.
			h.g.Log().ErrorContext(r.Context(), "goproxy: group: member list does not parse", "repo", h.g.Name(), "member", resp.Member.Name, "module", rt.module, "err", err)
			format.WriteTextError(w, http.StatusInternalServerError, "internal error")
			return l, false
		}
		l.members = append(l.members, resp.Member)
		for _, v := range versions {
			if !seen[v] && !l.refused[v] {
				seen[v] = true
				l.versions = append(l.versions, v)
			}
		}
		// After its own versions: the member left out what it refused.
		for v := range format.List(resp.Header, format.HeaderRefusedVersions) {
			l.refused[v] = true
		}
	}
	semver.Sort(l.versions)
	return l, true
}

// serveList answers /@v/list: the members' lists, merged and sorted.
func (h *GroupHandler) serveList(w http.ResponseWriter, r *http.Request, rt route) {
	l, ok := h.merged(w, r, rt)
	if !ok {
		return
	}
	var body strings.Builder
	for _, v := range l.versions {
		body.WriteString(v)
		body.WriteByte('\n')
	}
	hdr := w.Header()
	h.g.SetMetadataCaching(hdr)
	tag := etag("go-group-list-v1", body.String())
	hdr.Set("ETag", tag)
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	if format.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body.String()))
	}
}

// serveLatest answers /@latest: the info of the highest listed version,
// or, for a module no member lists a version of, the highest of the
// @latest answers of the members that have the module.
func (h *GroupHandler) serveLatest(w http.ResponseWriter, r *http.Request, rt route) {
	l, ok := h.merged(w, r, rt)
	if !ok {
		return
	}
	if v := highest(l.versions); v != "" {
		esc, err := module.EscapeVersion(v)
		if err != nil {
			format.WriteTextError(w, http.StatusInternalServerError, "internal error")
			return
		}
		h.g.Serve(w, r, upstreamPath(rt.escModule, "@v/"+esc+".info"), h.probe(rt))
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	sub := upstreamPath(rt.escModule, "@latest")
	var best *group.Response
	var bestInfo info
	var fail *group.Response
	for _, m := range l.members {
		resp := h.g.Fetch(r, buf, m, http.MethodGet, sub, groupPlain)
		switch resp.Result() {
		case group.ResultHit:
		case group.ResultMiss:
			continue
		default:
			if fail == nil {
				fail = resp
			}
			continue
		}
		inf, err := parseInfo(resp.Body)
		if err != nil || !canonicalFor(rt.module, inf.Version) || l.refused[inf.Version] {
			continue
		}
		if best == nil || newer(inf.Version, bestInfo.Version) {
			best, bestInfo = resp, inf
		}
	}
	switch {
	case best != nil:
		h.g.Relay(w, r, best)
	case fail != nil:
		h.g.Relay(w, r, fail)
	default:
		h.g.NotFound(w, rt.module+"@latest")
	}
}

// newer reports whether version a is a better @latest than b: a tagged
// version before a pseudo-version, then the higher in semver order.
func newer(a, b string) bool {
	if pa, pb := module.IsPseudoVersion(a), module.IsPseudoVersion(b); pa != pb {
		return pb
	}
	return semver.Compare(a, b) > 0
}

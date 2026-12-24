package conan

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// GroupHandler serves one group of conan repositories. It is safe for
// concurrent use.
//
// A recipe comes from the first member that has it, the hosted members
// before the proxies. A name that was ever published in a hosted member, or
// that group.exclusive names, never comes from a proxy, in no version: a
// range such as [>=1.0] would otherwise take the highest one, whoever
// published it. A search is the only answer that is merged.
type GroupHandler struct {
	g    *group.Group
	deps format.Deps
}

// NewGroup returns the handler for repo, a conan group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatConan {
		return nil, formatError(repo)
	}
	g, err := group.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, deps: deps}, nil
}

// ServeHTTP routes requests below the mount path.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.g.Mount())
	t := parsePath(p)
	if !ok || t.kind == kindNone {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	if serveUser(w, r, t) {
		return
	}
	sub := "/" + strings.TrimPrefix(r.URL.EscapedPath(), h.g.Mount())
	switch {
	case !reading(r):
		h.g.Forward(w, r, sub)
	case t.kind == kindSearch:
		h.serveSearch(w, r)
	default:
		name := t.packageName()
		if h.g.AuthorizeRead(w, r, name) {
			h.g.Serve(w, r, sub, &group.Probe{Name: name, Sub: "/" + escapePath(t.dir()) + "/revisions"})
		}
	}
}

// claims returns the names the hosted members have claimed.
func (h *GroupHandler) claims(r *http.Request, members []format.Member) (map[string]bool, error) {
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
		return nil, fmt.Errorf("reading the members' claims: %w", err)
	}
	for _, c := range claims {
		out[c.Name] = true
	}
	return out, nil
}

// serveSearch answers what the members find, of what the client may read.
// Without the answer of one member there is none: a client that resolves a
// range would take another version than it should.
func (h *GroupHandler) serveSearch(w http.ResponseWriter, r *http.Request) {
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	q, err := parseQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	members := h.g.Members()
	internal, err := h.claims(r, members)
	if err != nil {
		h.g.Log().ErrorContext(r.Context(), "conan: group request failed", "repo", h.g.Name(), "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	var found []recipe
	// withheld is what an earlier proxy keeps out: it answers for that.
	withheld := map[string]bool{}
	for _, proxies := range []bool{false, true} {
		for _, m := range members {
			// A member that is not served now has no type.
			if (m.Type == config.TypeProxy) != proxies {
				continue
			}
			if proxies && q.name != "" && (internal[q.name] || h.g.Exclusive(q.name)) {
				continue // Nobody outside is to know that it is asked for.
			}
			resp := h.g.Fetch(r, buf, m, http.MethodGet, "/"+q.path(), nil)
			if resp.Result() == group.ResultMiss {
				continue
			}
			if resp.Result() != group.ResultHit {
				h.g.Relay(w, r, resp)
				return
			}
			rs, _, err := parseSearch(resp.Body)
			if err != nil {
				h.g.Relay(w, r, h.g.Failure(m, http.StatusBadGateway, "member "+m.Name+" answered a search this group cannot read"))
				return
			}
			for _, rec := range rs {
				n := rec.packageName()
				switch {
				case !proxies:
					internal[n] = true
				case internal[n] || h.g.Exclusive(n) || withheld[rec.withheld()]:
					continue
				}
				found = append(found, rec)
			}
			for v := range format.List(resp.Header, format.HeaderRefusedVersions) {
				withheld[v] = true
			}
		}
	}
	writeSearch(w, r, slices.DeleteFunc(found, func(rec recipe) bool { return !h.g.CanRead(r, rec.packageName()) }))
}

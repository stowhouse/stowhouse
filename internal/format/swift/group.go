package swift

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// GroupHandler serves one group of Swift registries. It is safe for
// concurrent use.
//
// Nothing is merged: a package comes from the first member that has it,
// with all its releases, the hosted members before the proxies. A proxy
// that does not answer may have it, so no later one is asked then. A
// package that was ever published in a hosted member, or that
// group.exclusive names, never comes from a proxy, which is what keeps a
// package of an upstream registry from taking an internal identifier. The
// URLs a member names, in its documents and in Link and Location, are moved
// to the group. A publish goes to the writable member. A lookup by the URL
// of a source repository is answered with what every member answers.
type GroupHandler struct {
	g             *group.Group
	authenticates bool
}

// NewGroup returns the handler for repo, a group of Swift registries that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatSwift {
		return nil, formatError(repo)
	}
	g, err := group.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, authenticates: deps.Auth != nil}, nil
}

// ServeHTTP routes requests below the mount path.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.g.Mount())
	f := parsePath(p)
	if !ok || f.kind == kindNone {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	sub := "/" + strings.TrimPrefix(r.URL.EscapedPath(), h.g.Mount())
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	moved := &movedWriter{ResponseWriter: w, to: h.g.URL(r) + "/"}
	for _, m := range h.g.Members() {
		moved.from = append(moved.from, h.g.MemberURL(r, m.Name)+"/")
	}
	if status, msg := negotiate(r, f.kind.ext()); status != 0 && (read || f.kind == kindVersion) {
		writeError(w, status, msg)
		return
	}
	switch {
	case f.kind == kindLogin && r.Method == http.MethodPost:
		serveLogin(w, r, h.authenticates)
	case f.kind == kindLogin || f.kind == kindIdentifiers && !read:
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	case !read:
		if _, ok := h.g.Writable(w, r); !ok {
			return
		}
		// The member names itself in the URL of the release.
		h.g.ForwardWrite(moved, r, sub)
	case f.kind == kindIdentifiers:
		h.serveIdentifiers(w, r)
	case f.kind == kindListing:
		h.serveListing(w, r, f)
	default:
		if !h.g.AuthorizeRead(w, r, f.id()) {
			return
		}
		h.g.Serve(moved, r, sub, &group.Probe{Name: f.id(), Sub: "/" + f.listingPath(), Header: accept(AcceptJSON), OneProxy: true})
	}
}

// movedWriter passes an answer through with the URLs in Link and Location
// that are below one of from moved below to.
type movedWriter struct {
	http.ResponseWriter
	from  []string
	to    string
	wrote bool
}

func (m *movedWriter) move(s string) string {
	for _, from := range m.from {
		s = strings.ReplaceAll(s, "<"+from, "<"+m.to)
		if rest, ok := strings.CutPrefix(s, from); ok {
			s = m.to + rest
		}
	}
	return s
}

func (m *movedWriter) WriteHeader(code int) {
	if !m.wrote {
		m.wrote = true
		hdr := m.Header()
		for _, name := range []string{"Link", "Location"} {
			if vs := hdr.Values(name); len(vs) > 0 {
				vs = slices.Clone(vs)
				for i := range vs {
					vs[i] = m.move(vs[i])
				}
				hdr[name] = vs
			}
		}
	}
	m.ResponseWriter.WriteHeader(code)
}

func (m *movedWriter) Write(p []byte) (int, error) {
	if !m.wrote {
		m.WriteHeader(http.StatusOK)
	}
	return m.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the client's writer.
func (m *movedWriter) Unwrap() http.ResponseWriter { return m.ResponseWriter }

// serveListing answers the releases of a package from the member it comes
// from.
func (h *GroupHandler) serveListing(w http.ResponseWriter, r *http.Request, f ref) {
	if !h.g.AuthorizeRead(w, r, f.id()) {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	listing := "/" + f.listingPath()
	hit, fail := h.g.CollectOne(r, buf, http.MethodGet, listing, accept(AcceptJSON), group.Probe{Name: f.id(), Sub: listing, Header: accept(AcceptJSON)})
	if hit == nil {
		if fail == nil {
			h.g.NotFound(w, f.id())
			return
		}
		h.g.Relay(w, r, fail)
		return
	}
	from, to := h.g.MemberURL(r, hit.Member.Name)+"/", h.g.URL(r)+"/"
	b, err := move(hit.Body, from, to)
	if err != nil {
		h.g.Log().WarnContext(r.Context(), "swift: group: member document cannot be read", "repo", h.g.Name(), "member", hit.Member.Name, "name", f.id(), "err", err)
		writeError(w, http.StatusBadGateway, "member "+hit.Member.Name+" answered a document the group cannot read: "+f.id())
		return
	}
	hdr := w.Header()
	if v := hit.Header.Get(format.PolicyHeader); v != "" {
		hdr.Set(format.PolicyHeader, v)
	}
	mw := &movedWriter{from: []string{from}, to: to}
	for _, v := range hit.Header.Values("Link") {
		hdr.Add("Link", mw.move(v))
	}
	writeBody(w, r, jsonContentType, b)
}

// move returns a member's list of releases with their URLs below to instead
// of from.
func move(body []byte, from, to string) ([]byte, error) {
	var d releasesDoc
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	if d.Releases == nil {
		return nil, errors.New("it lists no releases")
	}
	for v, rel := range d.Releases {
		rest, ok := strings.CutPrefix(rel.URL, from)
		if !ok {
			return nil, errors.New("a release is not in the member")
		}
		rel.URL = to + rest
		d.Releases[v] = rel
	}
	b, err := json.Marshal(d)
	return append(b, '\n'), err
}

// serveIdentifiers answers a lookup by the URL of a source repository with
// the packages every member names for it, those of the hosted members
// first. A package a proxy names is still fetched as the group fetches any:
// from a hosted member, if one has or has claimed its identifier.
func (h *GroupHandler) serveIdentifiers(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("url")
	if u == "" || len(u) > maxURLLen {
		writeError(w, http.StatusBadRequest, "name the source repository: identifiers?url=<its URL>")
		return
	}
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	out := identifiersDoc{Identifiers: []string{}}
	var fail *group.Response
	for _, m := range h.g.Members() {
		if m.Handler == nil {
			continue
		}
		resp := h.g.Fetch(r, buf, m, http.MethodGet, "/identifiers?url="+url.QueryEscape(u), accept(AcceptJSON))
		var d identifiersDoc
		switch {
		case resp.Status == http.StatusNotFound:
			continue
		case resp.Status != http.StatusOK || json.Unmarshal(resp.Body, &d) != nil:
			if fail == nil {
				fail = resp
			}
			continue
		}
		for _, id := range d.Identifiers {
			if _, _, ok := splitID(id); ok && !slices.Contains(out.Identifiers, id) && h.g.CanRead(r, id) {
				out.Identifiers = append(out.Identifiers, id)
			}
		}
	}
	switch {
	case len(out.Identifiers) > 0:
		writeDocument(w, r, out)
	case fail != nil:
		h.g.Relay(w, r, fail)
	default:
		writeError(w, http.StatusNotFound, "not found: no package here names that source repository")
	}
}

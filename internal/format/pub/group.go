package pub

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// GroupHandler serves one group of pub repositories. It is safe for
// concurrent use.
//
// Nothing is merged: a package comes from the first member that has its
// name, with all its versions, the hosted members before the proxies. A
// proxy that does not answer may have it, so no later one is asked then. A
// name that was ever published in a hosted member, or that group.exclusive
// names, never comes from a proxy (package group), which is what keeps a
// package of pub.dev from taking an internal name. The URLs of the archives
// are moved from the member to the group. A publish goes to the writable
// member.
type GroupHandler struct {
	g *group.Group
}

// NewGroup returns the handler for repo, a pub group repository that passed
// config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatPub {
		return nil, formatError(repo)
	}
	g, err := group.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g}, nil
}

// ServeHTTP routes requests below the mount path.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.g.Mount())
	if !ok {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	sub := "/" + strings.TrimPrefix(r.URL.EscapedPath(), h.g.Mount())
	f := parsePath(p)
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case f.kind == kindNew && read:
		h.serveNew(w, r)
	case f.kind == kindFinish && read, f.kind == kindUpload && r.Method == http.MethodPost:
		// The member names itself in the URL of the last step.
		m, ok := h.g.Writable(w, r)
		if !ok {
			return
		}
		h.g.ForwardWrite(&movedWriter{ResponseWriter: w, from: h.g.MemberURL(r, m.Name) + "/", to: h.g.URL(r) + "/"}, r, sub)
	case !read:
		h.g.Forward(w, r, sub)
	case f.kind == kindListing, f.kind == kindVersion:
		h.serveDocument(w, r, f, sub)
	case f.kind == kindAdvisories, f.kind == kindArchive:
		if !h.g.AuthorizeRead(w, r, f.name) {
			return
		}
		h.g.Serve(w, r, sub, &group.Probe{Name: f.name, Sub: "/" + listingPath(f.name), Header: acceptJSON(), OneProxy: true})
	default:
		writeError(w, http.StatusNotFound, notFoundMessage)
	}
}

// serveNew answers the first step of a publish with the group's own URL for
// the second: the client sends its token only below the URL it was given
// for.
func (h *GroupHandler) serveNew(w http.ResponseWriter, r *http.Request) {
	if !h.g.Authenticated(w, r) {
		return
	}
	if _, ok := h.g.Writable(w, r); !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeDocument(w, r, newDoc{URL: h.g.URL(r) + "/" + uploadPath, Fields: map[string]string{}})
}

// movedWriter passes an answer through with a Location below from moved
// below to.
type movedWriter struct {
	http.ResponseWriter
	from, to string
	wrote    bool
}

func (m *movedWriter) WriteHeader(code int) {
	if !m.wrote {
		m.wrote = true
		if loc, ok := strings.CutPrefix(m.Header().Get("Location"), m.from); ok {
			m.Header().Set("Location", m.to+loc)
		}
	}
	m.ResponseWriter.WriteHeader(code)
}

func (m *movedWriter) Write(p []byte) (int, error) {
	m.wrote = true
	return m.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the client's writer.
func (m *movedWriter) Unwrap() http.ResponseWriter { return m.ResponseWriter }

// serveDocument answers a package's versions, or one of them, from the
// member the package comes from: the one whose list of versions the group
// serves, also when it is asked for one version, which a member that has the
// name may lack.
func (h *GroupHandler) serveDocument(w http.ResponseWriter, r *http.Request, f ref, sub string) {
	if !h.g.AuthorizeRead(w, r, f.name) {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	listing := "/" + listingPath(f.name)
	hit, fail := h.g.CollectOne(r, buf, http.MethodGet, listing, acceptJSON(), group.Probe{Name: f.name, Sub: listing, Header: acceptJSON()})
	if hit == nil {
		if fail == nil {
			h.g.NotFound(w, f.name)
			return
		}
		h.g.Relay(w, r, fail)
		return
	}
	if f.kind == kindVersion {
		// Its member says why a version is not there: not found, or refused.
		if hit = h.g.Fetch(r, buf, hit.Member, http.MethodGet, sub, acceptJSON()); hit.Result() != group.ResultHit {
			h.g.Relay(w, r, hit)
			return
		}
	}
	b, err := move(hit.Body, f, h.g.MemberURL(r, hit.Member.Name)+"/", h.g.URL(r)+"/")
	if err != nil {
		h.g.Log().WarnContext(r.Context(), "pub: group: member document cannot be read", "repo", h.g.Name(), "member", hit.Member.Name, "name", f.name, "err", err)
		writeError(w, http.StatusBadGateway, "member "+hit.Member.Name+" answered a document the group cannot read: "+f.name)
		return
	}
	if v := hit.Header.Get(format.PolicyHeader); v != "" {
		w.Header().Set(format.PolicyHeader, v)
	}
	writeJSON(w, r, b)
}

// move returns a member's document for f with the archives' URLs below to
// instead of from.
func move(body []byte, f ref, from, to string) ([]byte, error) {
	moved := func(v *versionDoc) error {
		rest, ok := strings.CutPrefix(v.ArchiveURL, from)
		if !ok {
			return errors.New("an archive is not in the member")
		}
		v.ArchiveURL = to + rest
		return nil
	}
	if f.kind == kindVersion {
		var v versionDoc
		if err := json.Unmarshal(body, &v); err != nil {
			return nil, err
		}
		if err := moved(&v); err != nil {
			return nil, err
		}
		b, err := json.Marshal(v)
		return append(b, '\n'), err
	}
	var d listingDoc
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	if d.Name != f.name {
		return nil, errors.New("it is not this package's")
	}
	for i := range d.Versions {
		if err := moved(&d.Versions[i]); err != nil {
			return nil, err
		}
	}
	if d.Latest != nil {
		if err := moved(d.Latest); err != nil {
			return nil, err
		}
	}
	b, err := json.Marshal(d)
	return append(b, '\n'), err
}

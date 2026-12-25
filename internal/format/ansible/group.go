package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// GroupHandler serves one group of ansible repositories. It is safe for
// concurrent use.
//
// Nothing is merged: a collection comes from the first member that has its
// name, with all its versions, the hosted members before the proxies. A
// proxy that does not answer may have it, so no later one is asked then. A
// name that was ever published in a hosted member, or that group.exclusive
// names, never comes from a proxy (package group). Links are moved from
// the member to the group. A publish goes to the writable member, and the
// import task it answers with is that member's.
type GroupHandler struct {
	g *group.Group
}

// NewGroup returns the handler for repo, an ansible group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatAnsible {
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
	sub := "/" + strings.TrimPrefix(strings.TrimPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.g.Mount(), "/")), "/")
	f := parsePath(p)
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || f.kind == kindImport {
		h.g.Forward(w, r, sub)
		return
	}
	switch f.kind {
	case kindRoot, kindAPIRoot:
		if h.g.AuthorizeRead(w, r, "") {
			writeRoot(w, r, f.kind, h.g.SetMetadataCaching)
		}
	case kindCollection, kindVersions, kindVersion:
		h.serveDocument(w, r, f, sub)
	case kindDownload:
		if !h.g.AuthorizeRead(w, r, f.fullName()) {
			return
		}
		h.g.Serve(w, r, sub, &group.Probe{Name: f.fullName(), Sub: "/" + versionsPath(f.namespace, f.name), OneProxy: true})
	default:
		writeError(w, http.StatusNotFound, notFoundMessage)
	}
}

// serveDocument answers a document of a collection from the member the
// collection comes from.
func (h *GroupHandler) serveDocument(w http.ResponseWriter, r *http.Request, f ref, sub string) {
	if !h.g.AuthorizeRead(w, r, f.fullName()) {
		return
	}
	if q := r.URL.RawQuery; q != "" {
		sub += "?" + q
	}
	buf := h.g.Buffers()
	defer buf.Release()
	hit, fail := h.g.CollectOne(r, buf, http.MethodGet, sub, acceptJSON(), group.Probe{Name: f.fullName(), Sub: "/" + versionsPath(f.namespace, f.name)})
	if hit == nil {
		if fail == nil {
			h.g.NotFound(w, f.fullName())
			return
		}
		h.g.Relay(w, r, fail)
		return
	}
	v, err := move(f.kind, hit.Body, h.g.MemberURL(r, hit.Member.Name)+"/", h.g.URL(r)+"/")
	if err != nil {
		h.g.Log().WarnContext(r.Context(), "ansible: group: member document cannot be read", "repo", h.g.Name(), "member", hit.Member.Name, "name", f.fullName(), "err", err)
		writeError(w, http.StatusBadGateway, "member "+hit.Member.Name+" answered a document the group cannot read: "+f.fullName())
		return
	}
	if v := hit.Header.Get(format.PolicyHeader); v != "" {
		w.Header().Set(format.PolicyHeader, v)
	}
	writeJSON(w, r, v, h.g.SetMetadataCaching)
}

// move returns a member's document of kind k with its links below to
// instead of from.
func move(k kind, body []byte, from, to string) (any, error) {
	var bad error
	mv := func(s *string) {
		if s == nil || *s == "" {
			return
		}
		rest, ok := strings.CutPrefix(*s, from)
		if !ok {
			bad = fmt.Errorf("%.200q is not in the member", *s)
			return
		}
		*s = to + rest
	}
	var out any
	switch k {
	case kindCollection:
		var d collectionDoc
		if err := json.Unmarshal(body, &d); err != nil {
			return nil, err
		}
		mv(&d.Href)
		mv(&d.VersionsURL)
		mv(&d.HighestVersion.Href)
		out = d
	case kindVersions:
		var d versionsDoc
		if err := json.Unmarshal(body, &d); err != nil {
			return nil, err
		}
		for _, l := range []*string{d.Links.First, d.Links.Previous, d.Links.Next, d.Links.Last} {
			mv(l)
		}
		for i := range d.Data {
			mv(&d.Data[i].Href)
		}
		if d.Data == nil {
			d.Data = []versionEntry{}
		}
		out = d
	default:
		var d versionDoc
		if err := json.Unmarshal(body, &d); err != nil {
			return nil, err
		}
		mv(&d.Href)
		mv(&d.Collection.Href)
		mv(&d.DownloadURL)
		d.Metadata.normalize()
		if d.Signatures == nil {
			d.Signatures = []signature{}
		}
		out = d
	}
	return out, bad
}

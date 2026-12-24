package composer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// GroupHandler serves one group of composer repositories. It is safe for
// concurrent use.
//
// Nothing is merged: a package comes from the first member that has its
// name, with all its versions, the hosted members before the proxies, which
// is how Composer itself takes a list of repositories. A proxy that does not
// answer may have it, so no later one is asked then. A name that was ever
// published in a hosted member, or that group.exclusive names, never comes
// from a proxy (package group), and no package of a proxy can say that it
// replaces or provides one. Links are moved from the member to the group.
type GroupHandler struct {
	g *group.Group
}

// NewGroup returns the handler for repo, a composer group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatComposer {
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
	if f.kind == kindAdvisories && (r.Method == http.MethodPost || r.Method == http.MethodGet || r.Method == http.MethodHead) {
		h.serveAdvisories(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.g.Forward(w, r, sub)
		return
	}
	switch {
	case f.kind == kindRoot:
		h.serveRoot(w, r)
	case f.kind == kindMetadata:
		h.serveMetadata(w, r, f)
	case f.kind == kindDist && f.version != "":
		if !h.g.AuthorizeRead(w, r, f.name) {
			return
		}
		h.g.Serve(w, r, sub, &group.Probe{Name: f.name, Sub: "/" + metadataPath(f.name, false), OneProxy: true})
	default:
		writeError(w, http.StatusNotFound, notFoundMessage)
	}
}

// serveRoot answers packages.json. The group has security advisories when a
// proxy member has, and says so too when one cannot tell: an audit then
// fails, instead of finding nothing.
func (h *GroupHandler) serveRoot(w http.ResponseWriter, r *http.Request) {
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	base := h.g.URL(r)
	d := newRoot(base)
	buf := h.g.Buffers()
	defer buf.Release()
	metadata, api := false, false
	for _, m := range h.g.Members() {
		if m.Type != config.TypeProxy {
			continue
		}
		resp := h.g.Fetch(r, buf, m, http.MethodGet, "/"+rootPath, acceptJSON())
		var member root
		if resp.Result() != group.ResultHit || json.Unmarshal(resp.Body, &member) != nil {
			api = true
			continue
		}
		if member.Advisories != nil {
			metadata = metadata || member.Advisories.Metadata
			api = api || member.Advisories.APIURL != ""
		}
	}
	if api {
		d.setAdvisories(base, metadata)
	}
	d.write(w, r, h.g.SetMetadataCaching)
}

// serveMetadata answers a package's metadata from the member it comes from.
func (h *GroupHandler) serveMetadata(w http.ResponseWriter, r *http.Request, f ref) {
	if !h.g.AuthorizeRead(w, r, f.name) {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	hit, fail := h.g.CollectOne(r, buf, http.MethodGet, "/"+metadataPath(f.name, f.dev), acceptJSON(), group.Probe{Name: f.name, Sub: "/" + metadataPath(f.name, false)})
	if hit == nil {
		if fail == nil {
			h.g.NotFound(w, f.name)
			return
		}
		h.g.Relay(w, r, fail)
		return
	}
	b, err := h.move(hit.Body, f.name, h.g.MemberURL(r, hit.Member.Name)+"/", h.g.URL(r)+"/", hit.Member.Type == config.TypeProxy)
	if err != nil {
		h.g.Log().WarnContext(r.Context(), "composer: group: member metadata cannot be read", "repo", h.g.Name(), "member", hit.Member.Name, "name", f.name, "err", err)
		writeError(w, http.StatusBadGateway, "member "+hit.Member.Name+" answered metadata the group cannot read: "+f.name)
		return
	}
	if v := hit.Header.Get(format.PolicyHeader); v != "" {
		w.Header().Set(format.PolicyHeader, v)
	}
	writeJSON(w, r, b, h.g.SetMetadataCaching)
}

// move returns a member's metadata document with the zips' URLs below to
// instead of from. The document stays minified: what is equal in two
// versions is so after. standIns is set for a proxy's.
func (h *GroupHandler) move(body []byte, name, from, to string, standIns bool) ([]byte, error) {
	var d struct {
		document
		Warning string `json:"warning"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, err
	}
	versions, ok := d.Packages[name]
	if !ok || d.Minified != minifiedForm {
		return nil, errors.New("it is not this package's")
	}
	for _, m := range versions {
		raw, ok := m["dist"]
		if !ok || string(raw) == unset {
			continue
		}
		var at dist
		if err := json.Unmarshal(raw, &at); err != nil {
			return nil, err
		}
		rest, ok := strings.CutPrefix(at.URL, from)
		if !ok {
			return nil, fmt.Errorf("%.200q is not in the member", at.URL)
		}
		at.URL = to + rest
		b, err := json.Marshal(at)
		if err != nil {
			return nil, err
		}
		m["dist"] = b
	}
	if standIns {
		withoutStandIns(versions, h.g.Exclusive)
	}
	return encode(name, versions, d.Advisories, d.Warning)
}

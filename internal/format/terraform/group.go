package terraform

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// GroupHandler serves one group of terraform repositories. It is safe for
// concurrent use.
//
// Nothing is merged: a provider or a module comes from the first member that
// has its name, with all its versions, the hosted members before the
// proxies. A registry that does not answer may have it, so no later one is
// asked then. A name that was ever published in a hosted member, or that
// group.exclusive names, never comes from a proxy (package group). Links are
// relative, so a member's answer is right for the group as it is.
type GroupHandler struct {
	g        *group.Group
	services services
}

// NewGroup returns the handler for repo, a terraform group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatTerraform {
		return nil, formatError(repo)
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, services: servicesOf(repo, ownBase)}, nil
}

// ServeHTTP routes requests below the mount path.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.g.Mount())
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	sub := "/" + r.URL.EscapedPath()[len(h.g.Mount()):]
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.g.Forward(w, r, sub)
		return
	}
	f := parsePath(p)
	switch f.kind {
	case kindNone:
		format.WriteTextError(w, http.StatusNotFound, notFoundMessage)
		return
	case kindDiscovery:
		writeDocument(w, r, h.services, "")
		return
	}
	if !h.g.AuthorizeRead(w, r, f.name) {
		return
	}
	versions := "/" + providersDir + f.name + "/versions"
	switch f.kind {
	case kindModuleVersions, kindModuleDownload, kindModuleFile:
		versions = "/" + modulesDir + f.name + "/versions"
	}
	if f.host != "" {
		// Of the registry that the path names, not of any with the name.
		versions = "/" + f.host + "/" + f.name + "/index.json"
	}
	h.g.Serve(w, r, sub, &group.Probe{Name: f.name, Sub: versions, OneProxy: true})
}

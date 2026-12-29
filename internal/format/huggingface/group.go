package huggingface

// A huggingface group repository serves its members from one endpoint
// (internal/group has the member rules). The package name of every request
// is the model or dataset it names, so a whole repository comes from one
// member: the first hosted member, in order, that has it; else, unless the
// name is exclusive or a hosted member published it once (a claim), the
// first proxy that has it. The files of one model are never mixed from two
// members. Writes go to writable_member.

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

// probeRevision is the query parameter of a group's probe that names the
// revision the client asked for: see Handler.ServeHTTP.
const probeRevision = "revision"

// GroupHandler serves one huggingface group repository. It is safe for
// concurrent use.
type GroupHandler struct {
	g *group.Group
}

// NewGroup returns the handler for repo, a huggingface group repository
// that passed config validation, to be mounted at
// format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatHuggingFace {
		return nil, formatError(repo)
	}
	g, err := group.New(repo, deps, writeStatusError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g}, nil
}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.g.Mount())
	if !ok {
		writeError(w, http.StatusNotFound, "", "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.g.Forward(w, r, "/"+rest)
		return
	}
	rf, err := parseRef(rest)
	if err != nil {
		writeError(w, http.StatusNotFound, "", "not found: "+err.Error())
		return
	}
	if !h.g.AuthorizeRead(w, r, rf.name()) {
		return
	}
	// A member is asked whether it has the repository at all, not the
	// revision or the file: a hosted model lacking a file must not be
	// completed from the public one of the same name, nor one proxy's from
	// another's.
	h.g.Serve(w, r, "/"+rest, &group.Probe{
		Name:     rf.name(),
		Sub:      "/api/" + rf.api() + "/" + rf.repo + "?" + url.Values{probeRevision: {rf.rev}}.Encode(),
		OneProxy: true,
	})
}

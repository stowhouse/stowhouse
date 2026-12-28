package cargo

// Cargo group repositories (ADR 0154) put hosted and proxy members behind
// one sparse index:
//
//   - config.json is the group's own: "dl" and "api" point at the group,
//     and "auth-required" is true when the group needs a token.
//   - An index file is the members' files merged, a line per version, the
//     hosted members' first. A version comes from the first member that
//     lists it, and one a member's policy refused is not taken from a
//     later member. The proxies are not asked for a crate that a hosted
//     member has or has claimed, or that an exclusive pattern matches
//     (package group), so a public crate that takes an internal name is
//     never listed or served.
//   - A download goes to the first member that has the version, whose own
//     policy, checksum verification and audit apply.
//   - `cargo search` (GET api/v1/crates) is answered by the first hosted
//     member; a proxy serves no search.
//   - `cargo publish`, `cargo yank` and the delete of a version go to
//     writable_member.

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

var _ format.GroupFormat = Format{}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

// GroupHandler serves one group of cargo repositories. It is safe for
// concurrent use.
type GroupHandler struct {
	g    *group.Group
	deps format.Deps
}

// NewGroup returns the handler for repo, a cargo group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatCargo {
		return nil, errors.New("cargo: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatCargo)
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, deps: deps}, nil
}

// groupPlain asks a member for a document as it is: a merge reads it.
var groupPlain = http.Header{"Accept-Encoding": {"identity"}}

// ServeHTTP routes requests below the mount path.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sub, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.g.Mount(), "/"))
	if !ok || strings.ContainsRune(sub, '%') {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	rt, err := parsePath(sub)
	switch {
	case !read:
		// Publish, yank, unyank and delete: the web API of the writable
		// member, which answers 404 for anything else.
		h.g.Forward(w, r, sub)
	case err == nil && rt.kind == routeConfig:
		if h.g.AuthorizeRead(w, r, "") {
			h.serveConfig(w, r)
		}
	case err == nil && rt.kind == routeIndex:
		if h.g.AuthorizeRead(w, r, rt.name) {
			h.serveIndex(w, r, rt.name)
		}
	case err == nil:
		if h.g.AuthorizeRead(w, r, rt.name) {
			h.g.Serve(w, r, sub, &group.Probe{Name: rt.name, Sub: "/" + indexPath(rt.name), Header: groupPlain})
		}
	case sub == apiPrefix:
		// Search: each member answers for the names the token may read.
		if h.g.AuthorizeRead(w, r, "") {
			h.g.Serve(w, r, sub, nil)
		}
	default:
		format.WriteTextError(w, http.StatusNotFound, "not found")
	}
}

// serveConfig answers /config.json: downloads and the web API are the
// group's.
func (h *GroupHandler) serveConfig(w http.ResponseWriter, r *http.Request) {
	base := h.g.URL(r)
	b, _ := json.Marshal(hostedConfig{DL: base + "/" + dlTemplate, API: base, AuthRequired: h.deps.Auth.Required(h.g.Name())})
	h.write(w, r, "application/json", etag("cargo-group-config-v1", string(b)), append(b, '\n'))
}

// serveIndex answers the index file of crate: the members' lines, a
// version from the first member that lists it.
func (h *GroupHandler) serveIndex(w http.ResponseWriter, r *http.Request, crate string) {
	buf := h.g.Buffers()
	defer buf.Release()
	hits, fail := h.g.Collect(r, buf, crate, http.MethodGet, "/"+indexPath(crate), groupPlain)
	if len(hits) == 0 {
		if fail == nil {
			h.g.NotFound(w, crate)
			return
		}
		h.g.Relay(w, r, fail)
		return
	}
	var body []byte
	seen, refused := map[string]bool{}, map[string]bool{}
	for _, resp := range hits {
		err := eachLine(bytes.NewReader(resp.Body), func(_ int, line []byte) error {
			f, ok := namedLine(line)
			if !ok || seen[f.vers] || refused[f.vers] {
				return nil
			}
			seen[f.vers] = true
			body = append(append(body, bytes.TrimRight(line, "\r")...), '\n')
			return nil
		})
		if err != nil {
			// Without it cargo would resolve to another version.
			h.g.Log().ErrorContext(r.Context(), "cargo: group: member index does not parse", "repo", h.g.Name(), "member", resp.Member.Name, "crate", crate, "err", err)
			format.WriteTextError(w, http.StatusInternalServerError, "internal error")
			return
		}
		// After its own lines: the member left out what it refused.
		for v := range format.List(resp.Header, format.HeaderRefusedVersions) {
			refused[v] = true
		}
		resp.Body = nil // merged
	}
	h.write(w, r, indexContentType, etag("cargo-group-index-v1", string(body)), body)
}

// write answers a document the group made, revalidated by its ETag.
func (h *GroupHandler) write(w http.ResponseWriter, r *http.Request, contentType, tag string, body []byte) {
	hdr := w.Header()
	h.g.SetMetadataCaching(hdr)
	hdr.Set("ETag", tag)
	hdr.Set("Content-Type", contentType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	if format.ETagMatches(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeSmall(w, r, body)
}

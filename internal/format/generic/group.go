package generic

// Generic group repositories (M3) serve their members' files from one URL
// (internal/group has the member rules). A file's path is its package
// name. Under /repository/<name>/:
//
//   - GET or HEAD <path>: the file of the first hosted member, in order,
//     that has it; else, unless the path is exclusive or was published in
//     a hosted member once (a claim), of the first proxy that has it.
//   - GET <dir>/: the hosted members' listings merged: every entry by
//     path, an earlier member's winning, sorted by path; truncated when
//     any member's was. 404 when no member has the directory. Proxies list
//     nothing.
//   - GET <dir>/?recursive=1: the hosted members' recursive listings
//     merged in the same way, page by page.
//   - GET <dir>/?archive=zip|tar is 400: a proxy member could serve files
//     the archive would lack, with nothing to say so.
//   - PUT and DELETE <path>, and DELETE <dir>/?recursive=1, go to
//     writable_member, which authorizes them against itself and deletes
//     only its own files; without one, 405.

import (
	"encoding/json"
	"net/http"
	"slices"
	"sort"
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

// GroupHandler serves one generic group repository. It is safe for
// concurrent use.
type GroupHandler struct {
	g *group.Group
}

// NewGroup returns the handler for repo, a generic group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatGeneric {
		return nil, formatError(repo)
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g}, nil
}

func formatError(repo config.Repository) error {
	return &mismatchError{repo: repo.Name, got: repo.Format}
}

type mismatchError struct{ repo, got string }

func (e *mismatchError) Error() string {
	return "generic: repository " + e.repo + " has format " + e.got + ", not " + config.FormatGeneric
}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.g.Mount())
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.g.Forward(w, r, "/"+rest)
		return
	}
	p, err := ParsePath(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusBadRequest, err.Error())
		return
	}
	fq, err := parseFolderQuery(r, p)
	switch {
	case err != nil:
		format.WriteTextError(w, http.StatusBadRequest, err.Error())
		return
	case fq.archive != "":
		format.WriteTextError(w, http.StatusBadRequest, "a group serves no archives: it cannot know every file its proxy members would serve; ask a hosted member")
		return
	}
	if !p.Dir {
		if h.g.AuthorizeRead(w, r, p.Name) {
			h.g.Serve(w, r, "/"+rest, &group.Probe{Name: p.Name, Sub: "/" + rest})
		}
		return
	}
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	hits, fail := h.g.Collect(r, buf, "", http.MethodGet, "/"+rest, nil)
	out := listing{Path: p.String(), Entries: []entry{}}
	seen := map[string]bool{}
	// The members' pages end at different paths; past the first of those
	// ends the merge would lack files.
	end := ""
	for _, resp := range hits {
		var l listing
		if err := json.Unmarshal(resp.Body, &l); err != nil {
			h.g.Log().WarnContext(r.Context(), "generic: group: member listing does not decode; left out",
				"repo", h.g.Name(), "member", resp.Member.Name, "err", err)
			continue
		}
		out.Truncated = out.Truncated || l.Truncated
		if l.NextAfter != "" && (end == "" || l.NextAfter < end) {
			end = l.NextAfter
		}
		for _, e := range l.Entries {
			if !seen[e.Path] {
				seen[e.Path] = true
				out.Entries = append(out.Entries, e)
			}
		}
	}
	switch {
	case len(hits) == 0 && fail != nil:
		h.g.Relay(w, r, fail)
		return
	case len(out.Entries) == 0 && p.Name != "" && fq.after == "":
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p.String())
		return
	}
	slices.SortFunc(out.Entries, func(a, b entry) int { return strings.Compare(a.Path, b.Path) })
	if fq.recursive {
		out.cut(end, fq.limit)
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, http.StatusOK, out)
}

// cut ends l, a merge of recursive listings in path order, at the path end
// ("" for none) and at limit entries.
func (l *listing) cut(end string, limit int) {
	n := len(l.Entries)
	if end != "" {
		n = sort.Search(n, func(i int) bool { return l.Entries[i].Path > end })
	}
	n = min(n, limit)
	if n < len(l.Entries) || end != "" {
		l.Entries, l.Truncated, l.NextAfter = l.Entries[:n], true, l.Entries[n-1].Path
	}
}

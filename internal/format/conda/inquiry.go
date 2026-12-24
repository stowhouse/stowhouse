package conda

import (
	"context"
	"errors"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// What the handlers do under an inquiry (package inquiry, ADR 0091). It
// asks about packages, never for an index, and shares no load with the
// requests of clients: what it may not ask the upstream would fail them.
// A group learns from its members whether they have the package (lookup)
// instead of reading their indexes, which would judge every package of
// them.

// errInquiry is the error of an index an inquiry asks for. One made under
// it would be judged, and recorded, as no client's is.
var errInquiry = errors.New("conda: an inquiry reads no index")

// lookupKey is the context key of the name a group asks its member for: a
// request for an index is then answered 200 if the member supplies the
// package there, if only by keeping it out, and 404 if not.
type lookupKey struct{}

func lookup(ctx context.Context) (name string, ok bool) {
	name, ok = ctx.Value(lookupKey{}).(string)
	return name, ok
}

func answerLookup(w http.ResponseWriter, has bool) {
	if !has {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// lookup answers whether the proxy supplies name for subdir.
func (h *Handler) lookup(w http.ResponseWriter, r *http.Request, name, label, subdir string) {
	if h.excluded(name) {
		answerLookup(w, true)
		return
	}
	idx, err := h.index(r.Context(), h.recent(label).Get(label+subdir), label, subdir, false)
	has := false
	if err == nil {
		has, err = idx.cat.has(name)
	}
	if err != nil {
		h.failed(r.Context(), w, label+subdir+"/"+repodataFile, err)
		return
	}
	answerLookup(w, has)
}

// lookup answers whether the repository stores name for subdir.
func (h *HostedHandler) lookup(w http.ResponseWriter, r *http.Request, name, subdir string) error {
	f := meta.HostedFileFilter{Repo: h.repo, Name: name, Limit: filesPage}
	for {
		page, err := h.deps.Hosted.ListHostedFiles(r.Context(), f)
		if err != nil {
			return err
		}
		for _, file := range page {
			if p, ok := parsePackagePath(file.Path); ok && p.subdir == subdir {
				answerLookup(w, true)
				return nil
			}
		}
		if len(page) < filesPage {
			answerLookup(w, false)
			return nil
		}
		f.After = page[len(page)-1].Path
	}
}

// supplies reports whether m supplies name for subdir, as its index would
// say.
func (h *GroupHandler) supplies(r *http.Request, m format.Member, subdir, name string, recently bool) (bool, *group.Response) {
	if !inquiry.Active(r.Context()) {
		mi, fail := h.fetch(r, m, subdir, recently)
		return mi.supplies(name), fail
	}
	buf := h.g.Buffers()
	defer buf.Release()
	resp := h.g.Fetch(r.WithContext(context.WithValue(r.Context(), lookupKey{}, name)), buf, m, http.MethodGet, "/"+subdir+"/"+repodataFile, nil)
	switch {
	case resp.Status == http.StatusOK:
		return true, nil
	case resp.Result() == group.ResultMiss:
		return false, nil
	}
	return false, resp
}

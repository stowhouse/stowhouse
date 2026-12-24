package apk

import (
	"context"
	"errors"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// What the handlers do under an inquiry (package inquiry, ADR 0091). It
// asks about packages, never for an index. A group learns from its members
// whether they have the package (lookup) instead of reading their indexes,
// which would judge every package of them.

// errInquiry is the error of an index an inquiry asks for. One made under
// it would be judged, and recorded, as no client's is.
var errInquiry = errors.New("apk: an inquiry reads no index")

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

// lookup answers whether the proxy supplies name in the index of arch below
// dir.
func (h *Handler) lookup(w http.ResponseWriter, r *http.Request, name, dir, arch string) {
	if _, out := h.patterns.Refusal(name); out {
		answerLookup(w, true)
		return
	}
	x, err := h.index(r.Context(), dir, arch, false)
	if err != nil {
		h.failed(r.Context(), w, dir+arch+"/"+indexFile, err)
		return
	}
	answerLookup(w, len(x.idx.byName[name]) > 0)
}

// lookup answers whether the repository stores name for arch.
func (h *HostedHandler) lookup(w http.ResponseWriter, r *http.Request, name, arch string) error {
	has := false
	err := h.eachStored(r.Context(), name, func(_ meta.HostedFile, p packageRef) {
		has = has || p.arch == arch || p.arch == noarch
	})
	if err == nil {
		answerLookup(w, has)
	}
	return err
}

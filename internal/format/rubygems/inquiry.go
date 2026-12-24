package rubygems

import (
	"context"
	"errors"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// What the handlers do under an inquiry (package inquiry, ADR 0091): it
// asks about gems, never for a document that lists all of them, and shares
// no load with the requests of clients. An info file is made for each
// request, so an inquiry reads one as a client does.

// errInquiry is the error of a catalog an inquiry asks for. One made under
// it would be judged, and recorded, as no client's is.
var errInquiry = errors.New("rubygems: an inquiry reads no catalog")

// lookup is a group's question to a member: whether it supplies a gem, if
// only by keeping it out, and whether it lists a version of it, refused or
// not. It is asked with the context of a request for the gem's info file,
// and nothing is judged or recorded for it.
type lookup struct {
	gem gemRef
	// has and lists are the answer.
	has, lists bool
}

type lookupKey struct{}

func withLookup(ctx context.Context, l *lookup) context.Context {
	return context.WithValue(ctx, lookupKey{}, l)
}

func lookupOf(ctx context.Context) *lookup {
	l, _ := ctx.Value(lookupKey{}).(*lookup)
	return l
}

// lookup answers l for the proxy. A gem it keeps out by its patterns is
// supplied by it, whether the upstream has it or not.
func (h *Handler) lookup(w http.ResponseWriter, r *http.Request, l *lookup) {
	if h.excluded(l.gem.name) {
		l.has = true
		w.WriteHeader(http.StatusOK)
		return
	}
	x, err := h.info(r.Context(), l.gem.name)
	switch {
	case errors.Is(err, upstream.ErrNotFound):
	case err != nil:
		h.failed(r.Context(), w, infoDir+l.gem.name, err)
		return
	default:
		l.has, l.lists = len(x.lines) > 0, x.find(l.gem.token) != nil
	}
	answerLookup(w, l)
}

func answerLookup(w http.ResponseWriter, l *lookup) {
	if !l.has {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// lookup answers l for the hosted repository.
func (h *HostedHandler) lookup(w http.ResponseWriter, r *http.Request, l *lookup) error {
	files, err := h.deps.Hosted.ListHostedFiles(r.Context(), meta.HostedFileFilter{Repo: h.repo, Name: l.gem.name, Limit: 1})
	if err != nil {
		return err
	}
	if l.has = len(files) > 0; l.has && l.gem.token != "" {
		_, err = h.deps.Hosted.GetHostedVersion(r.Context(), h.repo, l.gem.name, l.gem.token)
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			return err
		}
		l.lists = err == nil
	}
	answerLookup(w, l)
	return nil
}

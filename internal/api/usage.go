package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/usage"
)

// Usage is storage usage as the admin API reads it (ADR 0044).
type Usage interface {
	// List returns every repository's usage with its limit, by name,
	// each with the namespaces that have a limit.
	List(ctx context.Context) ([]usage.Entry, error)
	// Namespaces returns every namespace of repo that holds something or
	// has a limit, by name.
	Namespaces(ctx context.Context, repo string) ([]usage.NamespaceEntry, error)
	// Reconcile recomputes usage; it fails with usage.ErrBusy while
	// another replica runs one.
	Reconcile(ctx context.Context) (usage.Report, error)
}

// SetUsage enables the usage routes. Without it they answer 404.
func (h *Handler) SetUsage(u Usage) { h.usage = u }

func (h *Handler) noUsage(w http.ResponseWriter) bool {
	if h.usage == nil {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "storage usage is not available on this server"})
		return true
	}
	return false
}

// listUsage returns {"repositories": [<usage.Entry>...]}.
func (h *Handler) listUsage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noUsage(w) {
		return
	}
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	es, err := h.usage.List(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Repositories []usage.Entry `json:"repositories"`
	}{es})
}

// getUsage returns one repository's usage.Entry, with every namespace
// that holds something or has a limit; a name that is neither configured
// nor holds anything is 404.
func (h *Handler) getUsage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noUsage(w) {
		return
	}
	name := r.PathValue("name")
	if err := AuthorizeRepository(id, ActionRead, name); err != nil {
		h.fail(w, r, err)
		return
	}
	es, err := h.usage.List(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	for _, e := range es {
		if e.Repo == name {
			if e.Namespaces, err = h.usage.Namespaces(r.Context(), name); err != nil {
				h.fail(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, e)
			return
		}
	}
	h.fail(w, r, fmt.Errorf("api: usage: %w: %q", admin.ErrNotFound, name))
}

// reconcileUsage runs the reconcile and answers its usage.Report, or 409
// while another replica runs one.
func (h *Handler) reconcileUsage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noUsage(w) {
		return
	}
	if err := Authorize(id, ActionReconcileUsage); err != nil {
		h.fail(w, r, err)
		return
	}
	rep, err := h.usage.Reconcile(r.Context())
	switch {
	case errors.Is(err, usage.ErrBusy):
		writeError(w, Problem{Status: http.StatusConflict, Message: "a usage reconcile is in progress", Code: CodeBusy})
	case err != nil:
		h.fail(w, r, err)
	default:
		writeJSON(w, http.StatusOK, rep)
	}
}

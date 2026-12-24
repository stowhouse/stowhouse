package api

import (
	"context"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/session"
)

// InvalidateCache makes the cached upstream metadata of proxy repository
// repo, of the packages pattern matches or with "" all of it, expired
// (admins only).
func (s *Service) InvalidateCache(ctx context.Context, id session.Identity, repo, pattern string) (admin.CacheInvalidation, error) {
	if err := Authorize(id, ActionInvalidateCache); err != nil {
		return admin.CacheInvalidation{}, err
	}
	return s.admin.InvalidateCache(ctx, id.Principal, repo, pattern)
}

// cacheInvalidatedJSON is the result of an invalidation.
type cacheInvalidatedJSON struct {
	Repository       string `json:"repository"`
	Package          string `json:"package,omitempty"`
	Expired          int64  `json:"expired"`
	NegativesRemoved int64  `json:"negatives_removed"`
}

// invalidateCache answers DELETE /api/v1/repositories/{name}/cache. A
// package parameter that is there but empty is refused, not taken for the
// whole repository, and so is any other parameter: a misspelt "package"
// would otherwise reach everything.
func (h *Handler) invalidateCache(w http.ResponseWriter, r *http.Request, id session.Identity) {
	pattern := ""
	for k, vs := range r.URL.Query() {
		switch {
		case k != "package":
			h.fail(w, r, &InvalidError{Field: k, Msg: "unknown parameter; only package is known"})
			return
		case len(vs) != 1 || vs[0] == "":
			h.fail(w, r, &InvalidError{Field: k, Msg: "must be given once and name a package or pattern; leave it out for the whole repository"})
			return
		}
		pattern = vs[0]
	}
	name := r.PathValue("name")
	done, err := h.svc.InvalidateCache(r.Context(), id, name, pattern)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, cacheInvalidatedJSON{Repository: name, Package: pattern, Expired: done.Expired, NegativesRemoved: done.Negatives})
}

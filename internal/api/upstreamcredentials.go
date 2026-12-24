package api

import (
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/session"
)

// UpstreamCredentials lists the credentials of upstream_credentials.dir
// (ADR 0088) without their secrets, as this replica has them. Admins only:
// they are who can name one in a repository.
func (s *Service) UpstreamCredentials(id session.Identity) (admin.UpstreamCredentials, error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.UpstreamCredentials{}, err
	}
	return s.admin.UpstreamCredentials(), nil
}

type upstreamCredentialJSON struct {
	Name         string    `json:"name"`
	Type         string    `json:"type,omitempty"`
	Hosts        []string  `json:"hosts"`
	Repositories []string  `json:"repositories"`
	LoadedAt     time.Time `json:"loaded_at,omitzero"`
	Problem      string    `json:"problem,omitempty"`
}

// upstreamCredentials answers GET /api/v1/upstream-credentials.
func (h *Handler) upstreamCredentials(w http.ResponseWriter, r *http.Request, id session.Identity) {
	uc, err := h.svc.UpstreamCredentials(id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Configured  bool                     `json:"configured"`
		Problem     string                   `json:"problem,omitempty"`
		Credentials []upstreamCredentialJSON `json:"credentials"`
	}{uc.Configured, uc.Problem, make([]upstreamCredentialJSON, 0, len(uc.Credentials))}
	for _, c := range uc.Credentials {
		out.Credentials = append(out.Credentials, upstreamCredentialJSON{Name: c.Name, Type: c.Kind, Hosts: c.Hosts,
			Repositories: c.Repositories, LoadedAt: c.LoadedAt.UTC(), Problem: c.Problem})
	}
	writeJSON(w, http.StatusOK, out)
}

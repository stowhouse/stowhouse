package api

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/session"
)

// SigningKeys lists the keys of signing_keys (ADR 0111) without the keys,
// as this replica has them. Admins only: they are who can name one in a
// repository.
func (s *Service) SigningKeys(id session.Identity) ([]admin.SigningKeyInfo, error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return nil, err
	}
	return s.admin.SigningKeys(), nil
}

type signingKeyJSON struct {
	Name         string   `json:"name"`
	Kind         string   `json:"kind,omitempty"`
	Repositories []string `json:"repositories"`
	Fingerprints []string `json:"fingerprints"`
	Expired      []string `json:"expired,omitempty"`
	Problem      string   `json:"problem,omitempty"`
}

// signingKeys answers GET /api/v1/signing-keys.
func (h *Handler) signingKeys(w http.ResponseWriter, r *http.Request, id session.Identity) {
	keys, err := h.svc.SigningKeys(id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Keys []signingKeyJSON `json:"keys"`
	}{make([]signingKeyJSON, 0, len(keys))}
	for _, k := range keys {
		out.Keys = append(out.Keys, signingKeyJSON{Name: k.Name, Kind: k.Kind, Repositories: k.Repositories,
			Fingerprints: append([]string{}, k.Fingerprints...), Expired: k.Expired, Problem: k.Problem})
	}
	writeJSON(w, http.StatusOK, out)
}

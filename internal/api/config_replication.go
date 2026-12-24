package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// SetConfigReplication enables the status route of replication.config
// (ADR 0125). Without it the route answers 404.
func (h *Handler) SetConfigReplication(r meta.ConfigReplication) { h.configReplication = r }

type configReplicationJSON struct {
	// SourceURL and the rest are empty until a round has run.
	SourceURL       string    `json:"source_url,omitempty"`
	SourceInstallID string    `json:"source_install_id,omitempty"`
	Generation      int64     `json:"generation"`
	LastSuccess     time.Time `json:"last_success,omitzero"`
	// LastError is for those who may change something: it can name
	// addresses and files.
	LastError string               `json:"last_error,omitempty"`
	Failing   bool                 `json:"failing"`
	UpdatedAt time.Time            `json:"updated_at,omitzero"`
	Refused   []meta.ConfigRefusal `json:"refused"`
}

// configReplicationStatus returns how taking over the source's runtime
// configuration goes, with every object refused.
func (h *Handler) configReplicationStatus(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	if h.configReplication == nil {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "this installation takes no configuration from another one (replication.config)"})
		return
	}
	st, err := h.configReplication.GetConfigReplicationState(r.Context())
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		h.fail(w, r, err)
		return
	}
	out := configReplicationJSON{SourceURL: st.SourceURL, SourceInstallID: st.SourceInstallID, Generation: st.Generation,
		LastSuccess: st.LastSuccess, Failing: st.LastError != "", UpdatedAt: st.UpdatedAt, Refused: st.Refusals}
	if Authorize(id, ActionWrite) == nil {
		out.LastError = st.LastError
	}
	if out.Refused == nil {
		out.Refused = []meta.ConfigRefusal{}
	}
	writeJSON(w, http.StatusOK, out)
}

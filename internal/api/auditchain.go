package api

import (
	"context"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/session"
)

// AuditChainVerifier walks the audit log's hash chain (ADR 0146) and
// returns its report, an auditlog.Report: the AuditChainReport of the
// OpenAPI description. That package cannot be imported here.
type AuditChainVerifier func(ctx context.Context) (any, error)

// SetAuditChain turns the route of the audit log's hash chain on. Call it
// before serving; without it the route answers 404.
func (h *Handler) SetAuditChain(v AuditChainVerifier) { h.auditChain = v }

// verifyAuditChain walks the whole chain, which reads every chained row:
// the caller's request bounds it.
func (h *Handler) verifyAuditChain(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionAudit); err != nil {
		h.fail(w, r, err)
		return
	}
	if h.auditChain == nil {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "audit.chain is not enabled on this server"})
		return
	}
	rep, err := h.auditChain(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

package api

import (
	_ "embed" // the OpenAPI document
	"net/http"
	"slices"

	"github.com/stowhouse/stowhouse/internal/session"
)

// openAPI is the contract of everything under /api/v1 (ADR 0046): an
// OpenAPI 3.1 document written by hand, which the package's tests hold to
// the handlers (every route documented and every documented operation
// routed, every response valid against its schema, every request and
// response struct field a schema property).
//
//go:embed openapi.yaml
var openAPI []byte

// OpenAPIPath is where the document is served, to any identified caller.
const OpenAPIPath = Prefix + "openapi.yaml"

// OpenAPI returns a copy of the OpenAPI document.
func OpenAPI() []byte { return slices.Clone(openAPI) }

// openAPIDocument serves the document. It is behind authentication like
// every other route, so an anonymous caller learns nothing about the API
// from it either.
func (h *Handler) openAPIDocument(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPI)
}

package server

import (
	"encoding/json"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
)

// What the server adds to the request limits of internal/auth
// (server.rate_limits, ADR 0128).

// noteLimited records the principal of a refused request in its access
// entry: it never gets to notePrincipal.
func noteLimited(r *http.Request, principal string) {
	if e, ok := r.Context().Value(accessKey{}).(*accessEntry); ok {
		e.principal = principal
	}
}

// rateLimitBody is the body of a 429 to repository repo for the formats
// whose client shows a message only in a shape of its own. The others get
// plain text, as other refusals of a token are; for /v2/
// oci.TranslateErrors turns it into the specification's TOOMANYREQUESTS.
func (s *Server) rateLimitBody(repo, msg string) (contentType, body string) {
	route := s.router.snapshot()[repo]
	if route == nil {
		return "", ""
	}
	var v any
	switch route.repo.Format {
	case config.FormatNPM:
		v = map[string]string{"error": msg}
	case config.FormatCargo:
		v = map[string]any{"errors": []map[string]string{{"detail": msg}}}
	default:
		return "", ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", ""
	}
	return "application/json", string(b) + "\n"
}

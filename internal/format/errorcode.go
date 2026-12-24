package format

import "net/http"

// HeaderErrorCode carries the stable, machine-readable code (ErrorCode) of
// an error a hosted repository answers, whatever the body's convention
// (a text body has no field for it).
const HeaderErrorCode = "Stowhouse-Error-Code"

// ErrorCode is the stable code of an error answered with status, by the
// routes whose error bodies are not the admin API's `Error` (promotions,
// attestation and SBOM uploads, hosted repositories). It shares the
// admin API's vocabulary where the meaning is the same; the set only
// grows (openapi.yaml, `Error.code`).
func ErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "invalid"
	case http.StatusUnauthorized:
		return "unauthenticated"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusNotAcceptable:
		return "not_acceptable"
	case http.StatusConflict:
		return "conflict"
	case http.StatusRequestEntityTooLarge:
		return "too_large"
	case http.StatusUnsupportedMediaType:
		return "unsupported_media_type"
	case http.StatusUnprocessableEntity:
		return "unprocessable"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusServiceUnavailable:
		return "unavailable"
	}
	return "internal"
}

package format

import (
	"net/http"
	"testing"
)

func TestErrorCode(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{http.StatusBadRequest, "invalid"},
		{http.StatusUnauthorized, "unauthenticated"},
		{http.StatusForbidden, "forbidden"},
		{http.StatusNotFound, "not_found"},
		{http.StatusMethodNotAllowed, "method_not_allowed"},
		{http.StatusNotAcceptable, "not_acceptable"},
		{http.StatusConflict, "conflict"},
		{http.StatusRequestEntityTooLarge, "too_large"},
		{http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{http.StatusUnprocessableEntity, "unprocessable"},
		{http.StatusTooManyRequests, "rate_limited"},
		{http.StatusServiceUnavailable, "unavailable"},
		// Anything else, a server error or a status no route answers, is
		// internal.
		{http.StatusInternalServerError, "internal"},
		{http.StatusBadGateway, "internal"},
		{http.StatusTeapot, "internal"},
	} {
		if got := ErrorCode(tc.status); got != tc.want {
			t.Errorf("ErrorCode(%d) = %q, want %q", tc.status, got, tc.want)
		}
	}
}

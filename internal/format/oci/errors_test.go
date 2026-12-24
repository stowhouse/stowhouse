package oci

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStatusCode(t *testing.T) {
	for status, code := range map[int]string{
		400: CodeUnsupported, 401: CodeUnauthorized, 403: CodeDenied, 404: CodeNameUnknown, 405: CodeUnsupported,
		409: CodeDenied, 413: CodeSizeInvalid, 429: CodeTooManyRequests, 500: CodeUnknown, 502: CodeUnknown,
	} {
		if got := StatusCode(status); got != code {
			t.Errorf("StatusCode(%d) = %s, want %s", status, got, code)
		}
	}
	rec := httptest.NewRecorder()
	writeStatusError(rec, http.StatusRequestEntityTooLarge, "too big")
	wantError(t, "writeStatusError", rec, http.StatusRequestEntityTooLarge, CodeSizeInvalid)
	if (&Error{Code: CodeDenied, Message: "no"}).Error() != "DENIED: no" {
		t.Error("Error text")
	}
}

func TestWriteErrorClearsContentHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	h := rec.Header()
	h.Set("Content-Length", "5")
	h.Set("ETag", `"x"`)
	h.Set("Docker-Content-Digest", "sha256:x")
	WriteError(rec, http.StatusNotFound, CodeBlobUnknown, "gone")
	if h.Get("Content-Length") != "" || h.Get("ETag") != "" || h.Get("Docker-Content-Digest") != "" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", h)
	}
	var b errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || b.Errors[0].Message != "gone" {
		t.Errorf("body %s", rec.Body.String())
	}
}

func TestTranslateErrors(t *testing.T) {
	serve := func(h http.HandlerFunc) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		TranslateErrors(h).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/", nil))
		return rec
	}
	// A plain-text refusal becomes the spec's body; its headers stay.
	rec := serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusTooManyRequests)
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte("slow "))
		_, _ = w.Write([]byte("down\n"))
		w.WriteHeader(http.StatusOK)
	})
	wantError(t, "text error", rec, http.StatusTooManyRequests, CodeTooManyRequests)
	if rec.Header().Get("Retry-After") != "3" || !strings.Contains(rec.Body.String(), `"message":"slow down"`) {
		t.Errorf("translated: %v %s", rec.Header(), rec.Body.String())
	}
	// A long message is cut.
	rec = serve(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(strings.Repeat("x", 2*maxTranslatedMessage)))
	})
	if !strings.Contains(rec.Body.String(), `"message":"`+strings.Repeat("x", maxTranslatedMessage)+`"`) {
		t.Errorf("long message: %d bytes", rec.Body.Len())
	}
	// A JSON error and a success pass through untouched.
	rec = serve(func(w http.ResponseWriter, _ *http.Request) {
		WriteError(w, http.StatusNotFound, CodeBlobUnknown, "gone")
	})
	wantError(t, "JSON error", rec, http.StatusNotFound, CodeBlobUnknown)
	rec = serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("{}"))
	})
	if rec.Code != http.StatusBadRequest || rec.Body.String() != "{}" {
		t.Errorf("+json error rewritten: %d %s", rec.Code, rec.Body.String())
	}
	rec = serve(func(w http.ResponseWriter, _ *http.Request) {
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte("ok"))
		if w.(interface{ Unwrap() http.ResponseWriter }).Unwrap() == nil {
			t.Error("Unwrap returned nil")
		}
	})
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" || !rec.Flushed {
		t.Errorf("success: %d %s flushed %v", rec.Code, rec.Body.String(), rec.Flushed)
	}
}

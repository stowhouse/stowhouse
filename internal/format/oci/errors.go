package oci

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"mime"
	"net/http"
	"strings"
)

// Error codes of the distribution spec's error responses, plus UNKNOWN for
// an internal error, which the spec leaves to the registry (clients print
// the message of a code they do not know).
const (
	CodeBlobUnknown         = "BLOB_UNKNOWN"
	CodeBlobUploadInvalid   = "BLOB_UPLOAD_INVALID"
	CodeBlobUploadUnknown   = "BLOB_UPLOAD_UNKNOWN"
	CodeDigestInvalid       = "DIGEST_INVALID"
	CodeManifestBlobUnknown = "MANIFEST_BLOB_UNKNOWN"
	CodeManifestInvalid     = "MANIFEST_INVALID"
	CodeManifestUnknown     = "MANIFEST_UNKNOWN"
	CodeNameInvalid         = "NAME_INVALID"
	CodeNameUnknown         = "NAME_UNKNOWN"
	CodeSizeInvalid         = "SIZE_INVALID"
	CodeUnauthorized        = "UNAUTHORIZED"
	CodeDenied              = "DENIED"
	CodeUnsupported         = "UNSUPPORTED"
	CodeTooManyRequests     = "TOOMANYREQUESTS"
	CodeUnknown             = "UNKNOWN"
)

// Error is a refusal answered with Status and one error of Code, whose
// Message is safe to show the client.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errorf(status int, code, msg string) *Error {
	return &Error{Status: status, Code: code, Message: msg}
}

// errorBody is the spec's error response body.
type errorBody struct {
	Errors []errorEntry `json:"errors"`
}

type errorEntry struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// WriteError writes status with the spec's error body holding one error of
// code with msg. Like every error stowhouse answers, it is never cached.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	h := w.Header()
	h.Del("Content-Length")
	h.Del("ETag")
	h.Del("Docker-Content-Digest")
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	b, _ := json.Marshal(errorBody{Errors: []errorEntry{{Code: code, Message: msg}}})
	_, _ = w.Write(append(b, '\n'))
}

// WriteParseError writes err, an error of ParseRoute, as the repository's
// handler would.
func WriteParseError(w http.ResponseWriter, err error) { writeErr(w, err) }

// writeErr writes err, an *Error from this package's parsers, with its
// status and code.
func writeErr(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		e = errorf(http.StatusInternalServerError, CodeUnknown, "internal error")
	}
	WriteError(w, e.Status, e.Code, e.Message)
}

// StatusCode is the error code an error response of status carries when
// nothing more specific is known: the code of an answer stowhouse's
// shared layers (authentication, the hosted repository rules) give in
// their own words.
func StatusCode(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return CodeUnauthorized
	case http.StatusForbidden, http.StatusConflict:
		return CodeDenied
	case http.StatusNotFound:
		return CodeNameUnknown
	case http.StatusRequestEntityTooLarge:
		return CodeSizeInvalid
	case http.StatusTooManyRequests:
		return CodeTooManyRequests
	case http.StatusBadRequest, http.StatusMethodNotAllowed:
		return CodeUnsupported
	}
	return CodeUnknown
}

// writeStatusError is the hosted.WriteErrorFunc of oci repositories.
func writeStatusError(w http.ResponseWriter, status int, msg string) {
	WriteError(w, status, StatusCode(status), msg)
}

// maxTranslatedMessage bounds the error text TranslateErrors keeps.
const maxTranslatedMessage = 1024

// TranslateErrors returns next with every error response (status 400 and
// above) that is not already JSON rewritten into the spec's error body,
// with the code StatusCode gives its status and its text as the message.
// The authentication middleware and the hosted repository rules answer in
// plain text, for npm, pip and the other clients; docker, crane and oras
// expect the spec's shape. Headers (WWW-Authenticate, Retry-After) are
// kept.
func TranslateErrors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := &errorTranslator{ResponseWriter: w}
		next.ServeHTTP(t, r)
		t.finish()
	})
}

// errorTranslator holds back a plain-text error response and writes it as
// the spec's error body once the handler returns.
type errorTranslator struct {
	http.ResponseWriter
	wroteHeader bool
	intercept   bool
	status      int
	msg         bytes.Buffer
}

func (t *errorTranslator) WriteHeader(status int) {
	if t.wroteHeader {
		return
	}
	t.wroteHeader = true
	if status >= http.StatusBadRequest && !isJSON(t.Header().Get("Content-Type")) {
		t.intercept, t.status = true, status
		return
	}
	t.ResponseWriter.WriteHeader(status)
}

func (t *errorTranslator) Write(b []byte) (int, error) {
	if !t.wroteHeader {
		t.WriteHeader(http.StatusOK)
	}
	if t.intercept {
		if room := maxTranslatedMessage - t.msg.Len(); room > 0 {
			t.msg.Write(b[:min(len(b), room)])
		}
		return len(b), nil
	}
	return t.ResponseWriter.Write(b)
}

// Flush implements http.Flusher; a held-back error is not flushed.
func (t *errorTranslator) Flush() {
	if t.intercept {
		return
	}
	if f, ok := t.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap returns the underlying ResponseWriter, for
// http.ResponseController.
func (t *errorTranslator) Unwrap() http.ResponseWriter { return t.ResponseWriter }

func (t *errorTranslator) finish() {
	if t.intercept {
		WriteError(t.ResponseWriter, t.status, StatusCode(t.status), strings.TrimSpace(t.msg.String()))
	}
}

func isJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && (mt == "application/json" || strings.HasSuffix(mt, "+json"))
}

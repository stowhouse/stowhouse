package format

import (
	"context"
	"net/http"
)

type formUploadKey struct{}

// WithFormUpload returns ctx marking a request as one the web UI's upload
// form makes for a signed-in person (ADR 0084): a PUT whose body is one
// package file and whose path ends in its name, without what the format's
// client would have read from the file and sent along. Only a format whose
// clients send such things (PyPI) asks for it; a request from outside never
// carries it.
func WithFormUpload(ctx context.Context) context.Context {
	return context.WithValue(ctx, formUploadKey{}, true)
}

// FormUpload reports whether r is marked WithFormUpload.
func FormUpload(r *http.Request) bool {
	on, _ := r.Context().Value(formUploadKey{}).(bool)
	return on
}

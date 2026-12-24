// Package stowhouse is a client of the stowhouse admin API (/api/v1),
// generated from its OpenAPI document (ADR 0095). NewClientWithResponses
// makes one; a request editor puts the token on each request:
//
//	c, err := stowhouse.NewClientWithResponses("https://stowhouse.example.com",
//		stowhouse.WithRequestEditorFn(stowhouse.BearerToken(token)))
//	res, err := c.ListRepositoriesWithResponse(ctx)
//
// Each operation of the document is a method. Its result holds the decoded
// body of the status that was answered (res.JSON200, res.JSON404) and the
// response itself (res.StatusCode(), res.HTTPResponse, res.Body). A refusal
// is a result, not an error: look at the status.
//
// Without a deadline a call waits as long as the server does: give ctx one, or
// pass an http.Client with a Timeout to WithHTTPClient.
//
// The names and types here follow the generator as well as the document, and
// may change with a release of stowhouse. What is sent and received is the
// contract of /api/v1, which only grows (ADR 0046).
package stowhouse

import (
	"context"
	"net/http"

	// The generated file, which the repository does not hold, uses it. Named
	// here so that `go mod tidy` and a vulnerability scan see it without
	// that file.
	_ "github.com/oapi-codegen/runtime"
)

// BearerToken returns a request editor that sends token with each request, to
// an http:// server too, where whoever is on the way can read it: use https
// but for a server on the same machine or network you trust.
func BearerToken(token string) func(context.Context, *http.Request) error {
	return func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
}

package credcache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/stowhouse/stowhouse/internal/netguard"
)

// maxResponse bounds a credential endpoint's answer and a token file.
const maxResponse = 64 << 10

// HTTPClient wraps a transport for a credential endpoint. Redirects are
// never followed: the request carries a token.
func HTTPClient(tr http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     tr,
		Timeout:       FetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ReadTokenFile reads a token file, which the kubelet rewrites as the
// token rotates, so it is read again for every fetch.
func ReadTokenFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // The path is operator configuration.
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxResponse+1))
	if err != nil {
		return "", fmt.Errorf("read token file %s: %w", path, err)
	}
	tok := strings.TrimSpace(string(b))
	switch {
	case len(b) > maxResponse:
		return "", fmt.Errorf("token file %s is larger than %d bytes", path, maxResponse)
	case tok == "":
		return "", fmt.Errorf("token file %s is empty", path)
	case strings.ContainsAny(tok, "\r\n"):
		return "", fmt.Errorf("token file %s holds more than one line", path)
	}
	return tok, nil
}

// Do sends req to a credential endpoint and returns the status and the
// body, which may not be larger than 64 KiB. Its errors repeat nothing the
// peer sent.
func Do(client *http.Client, req *http.Request) (int, []byte, error) {
	req.Header.Set("User-Agent", "stowhouse")
	resp, err := client.Do(req) //nolint:gosec // G704: the endpoints are the operator's settings or derived from a validated host.
	if err != nil {
		return 0, nil, requestError(req.Context(), err, "the request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return 0, nil, requestError(req.Context(), err, "reading the response failed")
	}
	if len(b) > maxResponse {
		return 0, nil, fmt.Errorf("response is larger than %d bytes", maxResponse)
	}
	return resp.StatusCode, b, nil
}

// requestError replaces a transport error with fixed text. The
// error net/http returns can quote what the peer sent (a malformed header,
// a redirect's Location), which on these endpoints may be a token or a
// credential. Only what this process decided is kept: the context ending,
// a timeout, and the metadata guard refusing the address.
func requestError(ctx context.Context, err error, what string) error {
	var timeout interface{ Timeout() bool }
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("%s: %w", what, ctx.Err())
	case errors.Is(err, netguard.ErrMetadataBlocked):
		return fmt.Errorf("%s: %w", what, netguard.ErrMetadataBlocked)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return fmt.Errorf("%s: %w", what, context.DeadlineExceeded)
	}
	return errors.New(what + " (connection or protocol error; details withheld)")
}

package client

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/profile"
)

// maxProfileBytes bounds the answer to Profile.
const maxProfileBytes = 4 << 20

// Profile returns the client configuration of the profile called name, for
// the repositories in it that the token may read.
func (c *Client) Profile(ctx context.Context, name string) (profile.ClientConfig, error) {
	var out profile.ClientConfig
	err := c.Do(ctx, Call{Method: http.MethodGet, Path: profile.PathOf(name), Timeout: time.Minute, MaxBytes: maxProfileBytes}, &out)
	if err == nil && (out.Profile != name || out.URL == "" || len(out.Repositories) == 0) {
		err = errNotJSON
	}
	return out, err
}

// ExchangeToken trades the client's token, which must be a workload's
// platform OIDC token, for one of the server's (ADR 0023).
func (c *Client) ExchangeToken(ctx context.Context) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: auth.ExchangePath, Repeat: true, Timeout: time.Minute, MaxBytes: maxErrorBytes}, &out)
	switch {
	case hasStatus(err, http.StatusNotFound):
		return "", errors.New("the server exchanges no tokens (404): it has no auth.token_exchange.key_file, or the route is not published")
	case err != nil:
		return "", err
	case !auth.ValidToken(out.Token):
		return "", errors.New("the server's answer holds no token")
	}
	return out.Token, nil
}

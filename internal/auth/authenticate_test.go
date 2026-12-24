package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthenticate(t *testing.T) {
	// A nil Authenticator authenticates nothing and allows everything.
	var none *Authenticator
	id, err := none.Authenticate(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/promotions", nil))
	if err != nil || !id.IsAnonymous() || none.Authorize(id, "npm", ActionWrite, "x") != nil {
		t.Errorf("nil Authenticator: %+v, %v", id, err)
	}

	obs := newObserver()
	a, err := New(Options{Config: testConfig(t, true, scopeTokens()), Observer: obs, FailureBurst: 2})
	if err != nil {
		t.Fatal(err)
	}
	authenticate := func(authz string) (Identity, error) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/promotions", nil)
		req.RemoteAddr = "192.0.2.8:1234"
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		return a.Authenticate(req)
	}
	// A valid token is its Identity, which Authorize decides on per
	// repository.
	id, err = authenticate("Bearer " + tokNPM)
	if err != nil || id.Name() != "npm-only" {
		t.Fatalf("npm-only = %+v, %v", id, err)
	}
	if a.Authorize(id, "npm", ActionRead, "") != nil {
		t.Error("npm-only may not read npm")
	}
	// No credentials is refused even with anonymous read on.
	if _, err := authenticate(""); !errors.Is(err, ErrNoCredentials) {
		t.Errorf("no credentials: %v", err)
	}
	if _, err := authenticate("Bearer stw_wrong"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("unknown token: %v", err)
	}
	if _, err := authenticate("Basic %%%"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("malformed: %v", err)
	}
	var rl *RateLimitedError
	if _, err := authenticate("Bearer " + tokAdmin); !errors.As(err, &rl) {
		t.Errorf("after the failure budget: %v, want *RateLimitedError", err)
	}
	if obs.failure("/"+ReasonMissing) != 1 || obs.failure("/"+ReasonInvalid) != 1 || obs.failure("/"+ReasonMalformed) != 1 ||
		obs.failure("/"+ReasonRateLimited) != 1 {
		t.Errorf("failures %v", obs.failures)
	}
}

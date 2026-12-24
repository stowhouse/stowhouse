package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestKeySetMaxKeyAge: while every refresh fails, keys stay trusted for
// MaxKeyAge after the last successful fetch and no longer.
func TestKeySetMaxKeyAge(t *testing.T) {
	p := testutil.NewOIDCProvider(t, "unused", false)
	clock := &fakeClock{t: time.Now()}
	ks := newKeySet(t, KeySetOptions{Issuer: p.URL, Now: clock.now})
	jwt, _ := ParseJWT(p.MintWorkloadToken("stowhouse", nil))
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil {
		t.Fatal(err)
	}
	p.SetJWKSStatus(http.StatusServiceUnavailable)
	clock.add(MaxKeyAge - time.Minute)
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil {
		t.Fatalf("before MaxKeyAge: %v", err)
	}
	clock.add(2 * time.Minute)
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); !errors.Is(err, ErrJWT) {
		t.Fatalf("after MaxKeyAge: %v", err)
	}
	// With the issuer back, the keys are fetched and trusted again.
	p.SetJWKSStatus(0)
	clock.add(MinRefresh)
	if _, err := ks.Keys(t.Context(), jwt.Kid, jwt.Alg); err != nil {
		t.Fatalf("issuer back: %v", err)
	}
}

// TestKeySetHangingIssuer: while a refresh hangs, a request whose key is
// known is answered from the keys at hand and one whose key is unknown is
// refused at once; neither waits for the fetch.
func TestKeySetHangingIssuer(t *testing.T) {
	k := newTestKey(t, ES256, "known")
	release := make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		_, _ = w.Write(jwksDoc(t, k.jwk()))
	}))
	defer srv.Close()
	defer close(release)
	clock := &fakeClock{t: time.Now()}
	ks := newKeySet(t, KeySetOptions{Issuer: srv.URL, JWKSURL: srv.URL + "/jwks", Now: clock.now})
	if _, err := ks.Keys(t.Context(), "known", ES256); err != nil {
		t.Fatal(err)
	}
	clock.add(KeysTTL) // stale: the next lookup refreshes, and the issuer hangs
	go func() { _, _ = ks.Keys(context.Background(), "known", ES256) }()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	done := make(chan error, 2)
	go func() { _, err := ks.Keys(t.Context(), "known", ES256); done <- err }()
	go func() { _, err := ks.Keys(t.Context(), "unknown", ES256); done <- err }()
	results := map[bool]int{}
	for range 2 {
		select {
		case err := <-done:
			results[err == nil]++
		case <-time.After(5 * time.Second):
			t.Fatal("a lookup waited for the hanging fetch")
		}
	}
	if results[true] != 1 || results[false] != 1 {
		t.Errorf("results %v, want the known key found and the unknown refused", results)
	}
}

package testutil

import (
	"crypto/rsa"
	"testing"
)

// TestOIDCProviderRSAKeys: RSA keys are handed from a provider that ended
// to later ones, and still no two providers running at one time share a
// key, nor does a provider get one again when it rotates or replaces its
// key.
func TestOIDCProviderRSAKeys(t *testing.T) {
	var held []*rsa.PublicKey
	hold := func(t *testing.T, p *OIDCProvider) {
		t.Helper()
		k, ok := p.PublicKey().(*rsa.PublicKey)
		if !ok {
			t.Fatalf("the default key is a %T", p.PublicKey())
		}
		for i, other := range held {
			if k.Equal(other) {
				t.Fatalf("key %d is key %d again", len(held), i)
			}
		}
		held = append(held, k)
	}
	t.Run("one test", func(t *testing.T) {
		a, b := NewOIDCProvider(t, "s", false), NewOIDCProvider(t, "s", false)
		hold(t, a)
		hold(t, b)
		a.RotateKey(AlgRS256)
		hold(t, a)
		a.ReplaceKey()
		hold(t, a)
		a.RetireOldKeys()
		a.RotateKey(AlgRS256)
		hold(t, a)
		b.ReplaceKey()
		hold(t, b)
	})
	// Those providers ended with their test: their keys are free, and the
	// next providers take free keys, each another one.
	oidcRSAKeys.Lock()
	var free []*rsa.PublicKey
	for _, k := range oidcRSAKeys.free {
		free = append(free, &k.PublicKey)
	}
	oidcRSAKeys.Unlock()
	for i, k := range held {
		if !containsKey(free, k) {
			t.Errorf("key %d of an ended test is not free", i)
		}
	}
	held = nil
	for range 2 {
		hold(t, NewOIDCProvider(t, "s", false))
		if !containsKey(free, held[len(held)-1]) {
			t.Errorf("provider %d made a key with %d free", len(held), len(free))
		}
	}
}

func containsKey(keys []*rsa.PublicKey, k *rsa.PublicKey) bool {
	for _, other := range keys {
		if k.Equal(other) {
			return true
		}
	}
	return false
}

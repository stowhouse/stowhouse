package oidc

import (
	"errors"
	"testing"
	"time"
)

// FuzzParseJWT checks that ParseJWT never panics, that it refuses with
// ErrJWT, that what it accepts has an allowed algorithm and the required
// times, and that no token but the seed verifies with the seed's RSA key:
// every byte but the signature's is signed, and PKCS #1 v1.5 signatures
// have one encoding.
func FuzzParseJWT(f *testing.F) {
	now := time.Unix(1_800_000_000, 0)
	k := newTestKey(f, RS256, "k1")
	key := k.parsed(f)
	seed := k.token(f, nil, claimsAt(now, "https://issuer.example"))
	f.Add(seed)
	f.Add(newTestKey(f, ES256, "k2").token(f, nil, claimsAt(now, "x")))
	f.Add(newTestKey(f, EdDSA, "k3").token(f, map[string]any{"kid": nil}, claimsAt(now, "x")))
	f.Add(seg(f, map[string]any{"alg": "none"}) + "." + seg(f, claimsAt(now, "x")) + ".")
	f.Add(seg(f, map[string]any{"alg": "HS256"}) + "." + seg(f, claimsAt(now, "x")) + ".c2ln")
	f.Add("eyJ.e30.e30")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		looks := LooksLikeJWT(raw)
		jwt, err := ParseJWT(raw)
		if err != nil {
			if !errors.Is(err, ErrJWT) {
				t.Fatalf("error does not wrap ErrJWT: %v", err)
			}
			return
		}
		if _, ok := algorithms[jwt.Alg]; !ok {
			t.Fatalf("accepted alg %q", jwt.Alg)
		}
		if jwt.ExpiresAt.IsZero() || jwt.IssuedAt.IsZero() {
			t.Fatal("accepted a token without exp or iat")
		}
		if !looks && len(raw) >= 3 && raw[:3] == "eyJ" {
			t.Fatalf("ParseJWT accepts %q, which LooksLikeJWT refuses", raw)
		}
		_ = jwt.CheckTime(now)
		if jwt.Verify(&key) == nil && raw != seed {
			t.Fatalf("a token other than the seed verifies: %q", raw)
		}
	})
}

// FuzzParseJWKS checks that ParseJWKS never panics and that every key it
// returns allows at least one algorithm of the allowlist.
func FuzzParseJWKS(f *testing.F) {
	for _, alg := range []string{RS256, ES256, ES384, EdDSA} {
		f.Add(string(jwksDoc(f, newTestKey(f, alg, "k").jwk())))
	}
	f.Add(`{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`)
	f.Add(`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`)
	f.Add(`{"keys":null}`)
	f.Add(`[]`)
	f.Fuzz(func(t *testing.T, doc string) {
		keys, err := ParseJWKS([]byte(doc))
		if err != nil {
			return
		}
		if len(keys) == 0 || len(keys) > MaxKeys {
			t.Fatalf("%d keys without an error", len(keys))
		}
		for _, k := range keys {
			allowed := false
			for alg := range algorithms {
				allowed = allowed || k.Allows(alg)
			}
			if !allowed || k.key == nil {
				t.Fatalf("key %+v allows no algorithm", k)
			}
		}
	})
}

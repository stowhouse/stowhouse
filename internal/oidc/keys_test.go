package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"sync"
	"testing"
	"time"
)

// testKey is a signing key for any allowed algorithm, with its public JWK.
type testKey struct {
	alg, kid string
	signer   crypto.Signer
}

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

// sharedRSA returns one 2048-bit RSA key for the whole test binary: RSA
// generation is slow.
func sharedRSA(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return rsaKey
}

func newTestKey(t testing.TB, alg, kid string) *testKey {
	t.Helper()
	var s crypto.Signer
	var err error
	switch alg {
	case RS256, RS384, RS512:
		s = sharedRSA(t)
	case ES256:
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ES384:
		s, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case EdDSA:
		_, s, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &testKey{alg: alg, kid: kid, signer: s}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func seg(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b64(b)
}

// jwk returns the key's public JWK as a map (alg and use included).
func (k *testKey) jwk() map[string]any {
	m := map[string]any{"kid": k.kid, "alg": k.alg, "use": "sig"}
	switch pub := k.signer.Public().(type) {
	case *rsa.PublicKey:
		m["kty"], m["n"], m["e"] = "RSA", b64(pub.N.Bytes()), b64(big.NewInt(int64(pub.E)).Bytes())
	case *ecdsa.PublicKey:
		raw, _ := pub.Bytes()
		size := (len(raw) - 1) / 2
		m["kty"], m["crv"], m["x"], m["y"] = "EC", pub.Curve.Params().Name, b64(raw[1:1+size]), b64(raw[1+size:])
	case ed25519.PublicKey:
		m["kty"], m["crv"], m["x"] = "OKP", "Ed25519", b64(pub)
	}
	return m
}

// parsed returns the key as ParseJWKS reads it.
func (k *testKey) parsed(t testing.TB) JWK {
	t.Helper()
	keys, err := ParseJWKS(jwksDoc(t, k.jwk()))
	if err != nil || len(keys) != 1 {
		t.Fatalf("ParseJWKS of a good key: %v %v", keys, err)
	}
	return keys[0]
}

func jwksDoc(t testing.TB, keys ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sign returns the signature of input with the key's algorithm.
func (k *testKey) sign(t testing.TB, input string) []byte {
	t.Helper()
	a := algorithms[k.alg]
	var digest []byte
	if a.hash != 0 {
		h := a.hash.New()
		h.Write([]byte(input))
		digest = h.Sum(nil)
	}
	switch s := k.signer.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(s, []byte(input))
	case *ecdsa.PrivateKey:
		r, ss, err := ecdsa.Sign(rand.Reader, s, digest)
		if err != nil {
			t.Fatal(err)
		}
		size := (s.Curve.Params().BitSize + 7) / 8
		sig := make([]byte, 2*size)
		r.FillBytes(sig[:size])
		ss.FillBytes(sig[size:])
		return sig
	default:
		sig, err := k.signer.Sign(rand.Reader, digest, a.hash)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

// token signs claims under a header of the key's alg and kid, with
// header's members on top (nil removes one).
func (k *testKey) token(t testing.TB, header, claims map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": k.alg, "kid": k.kid, "typ": "JWT"}
	for n, v := range header {
		if v == nil {
			delete(h, n)
		} else {
			h[n] = v
		}
	}
	input := seg(t, h) + "." + seg(t, claims)
	return input + "." + b64(k.sign(t, input))
}

// claimsAt returns a valid claim set issued at now by issuer.
func claimsAt(now time.Time, issuer string) map[string]any {
	return map[string]any{
		"iss": issuer, "sub": "system:serviceaccount:ci:builder", "aud": "stowhouse", "jti": "id-1",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
}

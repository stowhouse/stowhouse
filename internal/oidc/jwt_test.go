package oidc

import (
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLooksLikeJWT(t *testing.T) {
	long := "eyJ" + strings.Repeat("a", MaxJWTLength) + ".b.c"
	tests := []struct {
		in   string
		want bool
	}{
		{"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln", true},
		{"eyJ.a.b", true},
		{"stw_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", false},
		{"eyJ.a", false},
		{"eyJ.a.b.c", false},
		{"eyJ..b", false},
		{"eyJ.a.", false},
		{".a.b", false},
		{"abc.a.b", false},
		{"eyJ.a=.b", false},
		{"eyJ.a+.b", false},
		{"eyJ.a b.c", false},
		{long, false},
		{"", false},
	}
	for _, tt := range tests {
		if got := LooksLikeJWT(tt.in); got != tt.want {
			t.Errorf("LooksLikeJWT(%.40q) = %t, want %t", tt.in, got, tt.want)
		}
	}
}

func TestParseJWT(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := newTestKey(t, RS256, "k1")
	tok := k.token(t, nil, claimsAt(now, "https://issuer.example"))
	jwt, err := ParseJWT(tok)
	if err != nil {
		t.Fatal(err)
	}
	if jwt.Alg != RS256 || jwt.Kid != "k1" || jwt.Issuer != "https://issuer.example" ||
		jwt.Subject != "system:serviceaccount:ci:builder" || jwt.ID != "id-1" ||
		!slices.Equal(jwt.Audience, []string{"stowhouse"}) || !jwt.IssuedAt.Equal(now) ||
		!jwt.NotBefore.Equal(now) || !jwt.ExpiresAt.Equal(now.Add(5*time.Minute)) || jwt.Lifetime() != 5*time.Minute {
		t.Errorf("parsed %+v", jwt)
	}
	if v, ok := jwt.StringClaim("sub"); !ok || v != jwt.Subject {
		t.Errorf("StringClaim(sub) = %q %t", v, ok)
	}
	if _, ok := jwt.StringClaim("iat"); ok {
		t.Error("StringClaim(iat) is a string")
	}
	// A header without kid and an aud array.
	c := claimsAt(now, "x")
	c["aud"] = []string{"a", "stowhouse"}
	delete(c, "nbf")
	jwt, err = ParseJWT(k.token(t, map[string]any{"kid": nil}, c))
	if err != nil || jwt.Kid != "" || !jwt.NotBefore.IsZero() || len(jwt.Audience) != 2 {
		t.Errorf("no kid, aud array: %+v %v", jwt, err)
	}
}

// TestParseJWTRefusals covers every refusal of ParseJWT.
func TestParseJWTRefusals(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	good := claimsAt(now, "https://issuer.example")
	hdr := map[string]any{"alg": "RS256", "kid": "k"}
	sig := b64([]byte("signature"))
	withClaim := func(name string, v any) string {
		c := map[string]any{}
		for k, x := range good {
			c[k] = x
		}
		if v == nil {
			delete(c, name)
		} else {
			c[name] = v
		}
		return seg(t, hdr) + "." + seg(t, c) + "." + sig
	}
	withHeader := func(h map[string]any) string { return seg(t, h) + "." + seg(t, good) + "." + sig }
	body := seg(t, good)
	tests := []struct {
		name, tok, want string
	}{
		{"too long", strings.Repeat("a", MaxJWTLength+1), "longer than"},
		{"two parts", "a.b", "compact serialization"},
		{"four parts", "a.b.c.d", "compact serialization"},
		{"empty header", "." + body + "." + sig, "compact serialization"},
		{"empty payload", seg(t, hdr) + ".." + sig, "compact serialization"},
		{"empty signature", seg(t, hdr) + "." + body + ".", "compact serialization"},
		{"padded header", seg(t, hdr) + "=." + body + "." + sig, "outside base64url"},
		{"standard base64 header", "eyJ+." + body + "." + sig, "outside base64url"},
		{"header of impossible length", "eyJhb." + body + "." + sig, "header: not unpadded base64url"},
		{"CR in the header", seg(t, hdr)[:4] + "\r" + seg(t, hdr)[4:] + "." + body + "." + sig, "outside base64url"},
		{"LF in the payload", seg(t, hdr) + "." + body[:4] + "\n" + body[4:] + "." + sig, "outside base64url"},
		{"CRLF in the signature", seg(t, hdr) + "." + body + "." + sig + "\r\n", "outside base64url"},
		{"space", seg(t, hdr) + " ." + body + "." + sig, "outside base64url"},
		{"header not an object", b64([]byte(`["RS256"]`)) + "." + body + "." + sig, "header: not a JSON object"},
		{"header null", b64([]byte(`null`)) + "." + body + "." + sig, "header: not a JSON object"},
		{"header trailing data", b64([]byte(`{"alg":"RS256"} {}`)) + "." + body + "." + sig, "header: data after"},
		{"no alg", withHeader(map[string]any{"kid": "k"}), "alg is missing"},
		{"alg not a string", withHeader(map[string]any{"alg": 256}), "alg is missing"},
		{"alg none", withHeader(map[string]any{"alg": "none"}), `alg "none" is not allowed`},
		{"alg None", withHeader(map[string]any{"alg": "None"}), "is not allowed"},
		{"alg HS256", withHeader(map[string]any{"alg": "HS256"}), `alg "HS256" is not allowed`},
		{"alg HS384", withHeader(map[string]any{"alg": "HS384"}), "is not allowed"},
		{"alg HS512", withHeader(map[string]any{"alg": "HS512"}), "is not allowed"},
		{"alg PS256", withHeader(map[string]any{"alg": "PS256"}), "is not allowed"},
		{"alg rs256", withHeader(map[string]any{"alg": "rs256"}), "is not allowed"},
		{"crit", withHeader(map[string]any{"alg": "RS256", "crit": []string{"b64"}, "b64": false}), "crit"},
		{"kid not a string", withHeader(map[string]any{"alg": "RS256", "kid": 7}), "kid is not a string"},
		{"payload not base64url", seg(t, hdr) + ".%%%." + sig, "outside base64url"},
		{"payload of impossible length", seg(t, hdr) + ".eyJhb." + sig, "payload: not unpadded base64url"},
		{"payload not an object", seg(t, hdr) + "." + b64([]byte(`"x"`)) + "." + sig, "payload: not a JSON object"},
		{"payload two objects", seg(t, hdr) + "." + b64([]byte(`{"exp":1}{"exp":2}`)) + "." + sig, "payload: data after"},
		{"iss not a string", withClaim("iss", 1), "iss is not a string"},
		{"sub not a string", withClaim("sub", []string{"a"}), "sub is not a string"},
		{"jti not a string", withClaim("jti", true), "jti is not a string"},
		{"aud a number", withClaim("aud", 5), "aud is not"},
		{"aud array with a number", withClaim("aud", []any{"stowhouse", 5}), "aud is not"},
		{"no exp", withClaim("exp", nil), "exp is missing"},
		{"exp a string", withClaim("exp", "1800000300"), "exp is missing"},
		{"exp negative", withClaim("exp", -1), "exp is missing"},
		{"no iat", withClaim("iat", nil), "iat is missing"},
		{"iat a string", withClaim("iat", "now"), "iat is missing"},
		{"nbf a string", withClaim("nbf", "now"), "nbf is not a number"},
		{"signature not base64url", seg(t, hdr) + "." + body + ".a+b", "outside base64url"},
		{"signature of impossible length", seg(t, hdr) + "." + body + ".abcde", "signature is not base64url"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseJWT(tt.tok)
			if !errors.Is(err, ErrJWT) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ParseJWT = %v, want ErrJWT containing %q", err, tt.want)
			}
		})
	}
}

func TestCheckTime(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(exp, iat, nbf time.Duration) *JWT {
		j := &JWT{ExpiresAt: now.Add(exp), IssuedAt: now.Add(iat)}
		if nbf != 0 {
			j.NotBefore = now.Add(nbf)
		}
		return j
	}
	tests := []struct {
		name string
		jwt  *JWT
		want string // "" for valid
	}{
		{"valid", at(5*time.Minute, -time.Minute, -time.Minute), ""},
		{"expired within skew", at(-30*time.Second, -5*time.Minute, 0), ""},
		{"expired at the skew", at(-Skew, -5*time.Minute, 0), "expired"},
		{"expired long ago", at(-time.Hour, -2*time.Hour, 0), "expired"},
		{"nbf within skew", at(5*time.Minute, 0, 30*time.Second), ""},
		{"nbf beyond skew", at(5*time.Minute, 0, 2*time.Minute), "not valid before"},
		{"iat within skew", at(5*time.Minute, 30*time.Second, 0), ""},
		{"iat beyond skew", at(10*time.Minute, 2*time.Minute, 0), "issued in the future"},
		{"iat after exp", at(10*time.Second, 50*time.Second, 0), "issued after it expires"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.jwt.CheckTime(now)
			if tt.want == "" {
				if err != nil {
					t.Errorf("CheckTime = %v", err)
				}
				return
			}
			if !errors.Is(err, ErrJWT) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("CheckTime = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, alg := range []string{RS256, RS384, RS512, ES256, ES384, EdDSA} {
		t.Run(alg, func(t *testing.T) {
			k := newTestKey(t, alg, "k-"+alg)
			key := k.parsed(t)
			tok := k.token(t, nil, claimsAt(now, "https://issuer.example"))
			jwt, err := ParseJWT(tok)
			if err != nil {
				t.Fatal(err)
			}
			if err := jwt.Verify(&key); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			// A changed payload, a changed signature and another key of
			// the same kind all fail.
			parts := strings.Split(tok, ".")
			other := claimsAt(now, "https://issuer.example")
			other["sub"] = "system:serviceaccount:kube-system:admin"
			flipped, err := segment.DecodeString(parts[2])
			if err != nil {
				t.Fatal(err)
			}
			flipped[len(flipped)/2] ^= 1
			for name, bad := range map[string]string{
				"payload":   parts[0] + "." + seg(t, other) + "." + parts[2],
				"signature": parts[0] + "." + parts[1] + "." + b64(flipped),
				"truncated": parts[0] + "." + parts[1] + "." + b64([]byte("short")),
			} {
				j, err := ParseJWT(bad)
				if err != nil {
					t.Fatal(err)
				}
				if err := j.Verify(&key); !errors.Is(err, ErrJWT) {
					t.Errorf("%s changed: Verify = %v", name, err)
				}
			}
			if alg != RS256 && alg != RS384 && alg != RS512 { // RSA keys are shared
				k2 := newTestKey(t, alg, "k2").parsed(t)
				if err := jwt.Verify(&k2); !errors.Is(err, ErrJWT) {
					t.Errorf("another key: Verify = %v", err)
				}
			}
		})
	}
}

// TestVerifyAlgorithmConfusion: a key is used only for the algorithm its
// type, curve and alg member allow.
func TestVerifyAlgorithmConfusion(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rs := newTestKey(t, RS256, "rsa")
	es := newTestKey(t, ES256, "ec")
	es384 := newTestKey(t, ES384, "ec384")
	rsKey, esKey, es384Key := rs.parsed(t), es.parsed(t), es384.parsed(t)
	// An RSA key without an alg member allows every RS* algorithm.
	noAlg := rs.jwk()
	delete(noAlg, "alg")
	anyRS, err := ParseJWKS(jwksDoc(t, noAlg))
	if err != nil {
		t.Fatal(err)
	}
	claims := claimsAt(now, "x")
	tests := []struct {
		name string
		tok  string
		key  *JWK
		ok   bool
	}{
		{"RS256 token, EC key", rs.token(t, nil, claims), &esKey, false},
		{"ES256 token, RSA key", es.token(t, nil, claims), &rsKey, false},
		{"ES256 header on a P-384 key", es384.token(t, map[string]any{"alg": ES256}, claims), &es384Key, false},
		{"RS384 header, key pinned to RS256", rs.token(t, map[string]any{"alg": RS384}, claims), &rsKey, false},
		{"RS256 token, key without alg", rs.token(t, nil, claims), &anyRS[0], true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jwt, err := ParseJWT(tt.tok)
			if err != nil {
				t.Fatal(err)
			}
			if err := jwt.Verify(tt.key); (err == nil) != tt.ok {
				t.Errorf("Verify = %v, want ok %t", err, tt.ok)
			}
		})
	}
}

// TestHS256WithPublicKeyRefused forges the classic algorithm-confusion
// token: HS256 keyed with the issuer's public key. It never reaches a key.
func TestHS256WithPublicKeyRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	der, err := x509.MarshalPKIXPublicKey(sharedRSA(t).Public().(*rsa.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	input := seg(t, map[string]any{"alg": "HS256", "kid": "k1", "typ": "JWT"}) + "." + seg(t, claimsAt(now, "x"))
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	if _, err := ParseJWT(input + "." + b64(mac.Sum(nil))); !errors.Is(err, ErrJWT) || !strings.Contains(err.Error(), "HS256") {
		t.Errorf("ParseJWT = %v", err)
	}
	// Relabelled as RS256, the HMAC is not an RSA signature.
	input = seg(t, map[string]any{"alg": "RS256", "kid": "k1"}) + "." + seg(t, claimsAt(now, "x"))
	mac = hmac.New(sha256.New, secret)
	mac.Write([]byte(input))
	jwt, err := ParseJWT(input + "." + b64(mac.Sum(nil)))
	if err != nil {
		t.Fatal(err)
	}
	key := newTestKey(t, RS256, "k1").parsed(t)
	if err := jwt.Verify(&key); !errors.Is(err, ErrJWT) {
		t.Errorf("Verify = %v", err)
	}
}

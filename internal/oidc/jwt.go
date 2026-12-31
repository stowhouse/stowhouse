package oidc

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"
)

// JWS verification of the workload tokens stowhouse accepts as credentials
// (ADR 0023), and of the ID token of a web UI sign-in (ADR 0016,
// Client.ValidateIDToken). A workload token arrives from the client, so
// only its signature shows who issued it. ParseJWT refuses what no genuine
// issuer sends before a key is looked up. Verify checks the signature with
// a key the issuer published.
//
// Invariants: the algorithm is taken from an allowlist of asymmetric
// algorithms and must agree with the key's type and curve, so "none", the
// HMAC algorithms (which would let a public key serve as the secret) and
// a key of one type used for another algorithm are all refused; the
// header's key-carrying members (jwk, jku, x5u, x5c) are never used, and
// crit is refused, since no extension is understood.

// MaxJWTLength bounds a token ParseJWT considers. GitHub Actions and
// Kubernetes tokens are 1 to 2 KiB; the bound keeps what an
// unauthenticated client can make the server decode small.
const MaxJWTLength = 8192

// ErrJWT is wrapped by every error from ParseJWT, CheckTime and Verify:
// the token is not one stowhouse accepts.
var ErrJWT = errors.New("oidc: token rejected")

// Signature algorithms (RFC 7518 section 3.1, RFC 8037 section 3.1).
const (
	RS256 = "RS256"
	RS384 = "RS384"
	RS512 = "RS512"
	ES256 = "ES256"
	ES384 = "ES384"
	EdDSA = "EdDSA"
)

// algorithms is the allowlist: each algorithm's key type, curve (for EC
// and OKP keys) and hash.
var algorithms = map[string]struct {
	kty, crv string
	hash     crypto.Hash
}{
	RS256: {kty: "RSA", hash: crypto.SHA256},
	RS384: {kty: "RSA", hash: crypto.SHA384},
	RS512: {kty: "RSA", hash: crypto.SHA512},
	ES256: {kty: "EC", crv: "P-256", hash: crypto.SHA256},
	ES384: {kty: "EC", crv: "P-384", hash: crypto.SHA384},
	EdDSA: {kty: "OKP", crv: "Ed25519"},
}

// JWT is a parsed, not yet verified, JWS compact serialization with a JSON
// claims set. Build it with ParseJWT.
type JWT struct {
	// Alg and Kid are the header's alg (one of the allowlist) and kid
	// (possibly empty).
	Alg, Kid string
	// Issuer, Subject and ID are the iss, sub and jti claims, empty when
	// absent; Audience is aud as a list.
	Issuer, Subject, ID string
	Audience            []string
	// ExpiresAt and IssuedAt are exp and iat, both required; NotBefore is
	// nbf, zero when absent.
	ExpiresAt, IssuedAt, NotBefore time.Time

	claims map[string]any
	signed []byte // the JWS signing input: header "." payload
	sig    []byte
}

// LooksLikeJWT reports whether s has the shape of a JWS compact
// serialization of a JSON object: three non-empty base64url segments, the
// first starting with "eyJ" (the encoding of `{"`), at most MaxJWTLength
// bytes. It is a cheap test to route a credential, not a check.
func LooksLikeJWT(s string) bool {
	if len(s) > MaxJWTLength || !strings.HasPrefix(s, "eyJ") {
		return false
	}
	parts := 0
	segment := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '.':
			if segment == 0 {
				return false
			}
			parts++
			segment = 0
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			segment++
		default:
			return false
		}
	}
	return parts == 2 && segment > 0
}

// Printable returns s cut to 64 printable ASCII characters, for quoting a
// value a client controls (an issuer, a kid, an audience) in an error or
// a log line.
func Printable(s string) string { return printable(s) }

// base64URLByte reports whether c is in the base64url alphabet.
func base64URLByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// segment decodes one unpadded base64url segment strictly.
var segment = base64.RawURLEncoding.Strict()

// ParseJWT decodes raw and checks its form; it does not verify the
// signature (see Verify) or the times (see CheckTime). It refuses, with an
// error wrapping ErrJWT:
//
//   - more than MaxJWTLength bytes, or not three non-empty unpadded
//     base64url segments;
//   - a header that is not a JSON object, whose alg is not in the
//     allowlist (none and HS256/384/512 among the refused), that has crit,
//     or whose alg or kid is not a string;
//   - a payload that is not exactly one JSON object;
//   - iss, sub or jti that is present and not a string, aud that is not a
//     string or an array of strings, exp or iat that is absent or not a
//     NumericDate, or nbf that is present and not one.
func ParseJWT(raw string) (*JWT, error) { return parseJWT(raw, MaxJWTLength) }

// parseJWT is ParseJWT with the length bound given: an ID token from the
// token endpoint may be longer than a workload token (see maxIDToken).
func parseJWT(raw string, limit int) (*JWT, error) {
	if len(raw) > limit {
		return nil, fmt.Errorf("%w: longer than %d bytes", ErrJWT, limit)
	}
	// The charset is checked here, not left to the caller: Go's base64
	// decoders skip '\r' and '\n', so without it two different strings
	// would decode to the same token.
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c != '.' && !base64URLByte(c) {
			return nil, fmt.Errorf("%w: a byte outside base64url and '.'", ErrJWT)
		}
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("%w: not a JWS compact serialization", ErrJWT)
	}
	var header map[string]any
	if err := decodeStrict(parts[0], &header); err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrJWT, err)
	}
	alg, ok := header["alg"].(string)
	if !ok {
		return nil, fmt.Errorf("%w: header alg is missing or not a string", ErrJWT)
	}
	if _, ok := algorithms[alg]; !ok {
		return nil, fmt.Errorf("%w: alg %q is not allowed (want RS256, RS384, RS512, ES256, ES384 or EdDSA)", ErrJWT, printable(alg))
	}
	if _, ok := header["crit"]; ok {
		return nil, fmt.Errorf("%w: header crit names extensions this server does not understand", ErrJWT)
	}
	t := &JWT{Alg: alg}
	if v, ok := header["kid"]; ok {
		if t.Kid, ok = v.(string); !ok {
			return nil, fmt.Errorf("%w: header kid is not a string", ErrJWT)
		}
	}
	if err := decodeStrict(parts[1], &t.claims); err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrJWT, err)
	}
	for name, dst := range map[string]*string{"iss": &t.Issuer, "sub": &t.Subject, "jti": &t.ID} {
		if v, ok := t.claims[name]; ok {
			if *dst, ok = v.(string); !ok {
				return nil, fmt.Errorf("%w: %s is not a string", ErrJWT, name)
			}
		}
	}
	if v, ok := t.claims["aud"]; ok {
		if t.Audience, ok = stringOrStrings(v); !ok {
			return nil, fmt.Errorf("%w: aud is not a string or an array of strings", ErrJWT)
		}
	}
	if t.ExpiresAt, ok = numericDate(t.claims["exp"]); !ok {
		return nil, fmt.Errorf("%w: exp is missing or not a number", ErrJWT)
	}
	if t.IssuedAt, ok = numericDate(t.claims["iat"]); !ok {
		return nil, fmt.Errorf("%w: iat is missing or not a number", ErrJWT)
	}
	if v, present := t.claims["nbf"]; present {
		if t.NotBefore, ok = numericDate(v); !ok {
			return nil, fmt.Errorf("%w: nbf is not a number", ErrJWT)
		}
	}
	sig, err := segment.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature is not base64url", ErrJWT)
	}
	t.signed, t.sig = []byte(raw[:len(parts[0])+1+len(parts[1])]), sig
	return t, nil
}

// decodeStrict decodes one base64url segment holding exactly one JSON
// object, with numbers as json.Number.
func decodeStrict(seg string, v *map[string]any) error {
	b, err := segment.DecodeString(seg)
	if err != nil {
		return errors.New("not unpadded base64url")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil || *v == nil {
		return errors.New("not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON object")
	}
	return nil
}

// CheckTime checks the token's times against now, with Skew allowed each
// way: it has not expired, nbf (when present) and iat are not in the
// future, and iat is not after exp.
func (t *JWT) CheckTime(now time.Time) error {
	switch {
	case !now.Before(t.ExpiresAt.Add(Skew)):
		return fmt.Errorf("%w: expired at %s", ErrJWT, t.ExpiresAt.UTC().Format(time.RFC3339))
	case !t.NotBefore.IsZero() && t.NotBefore.After(now.Add(Skew)):
		return fmt.Errorf("%w: not valid before %s", ErrJWT, t.NotBefore.UTC().Format(time.RFC3339))
	case t.IssuedAt.After(now.Add(Skew)):
		return fmt.Errorf("%w: issued in the future, at %s", ErrJWT, t.IssuedAt.UTC().Format(time.RFC3339))
	case t.IssuedAt.After(t.ExpiresAt):
		return fmt.Errorf("%w: issued after it expires", ErrJWT)
	}
	return nil
}

// Lifetime is exp - iat.
func (t *JWT) Lifetime() time.Duration { return t.ExpiresAt.Sub(t.IssuedAt) }

// StringClaim returns the claim name when it is a JSON string.
func (t *JWT) StringClaim(name string) (string, bool) {
	s, ok := t.claims[name].(string)
	return s, ok
}

// Verify checks the signature with k, which must allow the token's
// algorithm (see JWK.Allows). The error wraps ErrJWT.
func (t *JWT) Verify(k *JWK) error {
	if !k.Allows(t.Alg) {
		return fmt.Errorf("%w: key %q does not allow %s", ErrJWT, printable(k.Kid), t.Alg)
	}
	a := algorithms[t.Alg]
	var digest []byte
	if a.hash != 0 {
		h := a.hash.New()
		h.Write(t.signed)
		digest = h.Sum(nil)
	}
	ok := false
	switch pub := k.key.(type) {
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(pub, a.hash, digest, t.sig) == nil
	case *ecdsa.PublicKey:
		// RFC 7518 section 3.4: R and S as fixed-size big-endian
		// integers, concatenated; not DER.
		size := (pub.Curve.Params().BitSize + 7) / 8
		if len(t.sig) == 2*size {
			r := new(big.Int).SetBytes(t.sig[:size])
			s := new(big.Int).SetBytes(t.sig[size:])
			ok = ecdsa.Verify(pub, digest, r, s)
		}
	case ed25519.PublicKey:
		ok = len(t.sig) == ed25519.SignatureSize && ed25519.Verify(pub, t.signed, t.sig)
	}
	if !ok {
		return fmt.Errorf("%w: signature does not verify with key %q", ErrJWT, printable(k.Kid))
	}
	return nil
}

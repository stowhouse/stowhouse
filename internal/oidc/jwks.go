package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// JSON Web Key Sets (RFC 7517): parsing the public keys an issuer
// publishes, and a KeySet that keeps one issuer's keys fresh.

const (
	// KeysTTL is how long a fetched key set is used before it is fetched
	// again (lazily, by the next verification).
	KeysTTL = time.Hour
	// MinRefresh is the least time between two fetches of one key set,
	// however many tokens name a key it lacks: an unknown kid costs at
	// most one request to the issuer a minute.
	MinRefresh = time.Minute
	// MaxKeyAge is how long keys stay trusted after the last fetch that
	// succeeded, while every refresh fails.
	MaxKeyAge = 24 * time.Hour
	// MaxKeys bounds the keys of a set.
	MaxKeys = 64
	// minRSABits and maxRSABits bound an RSA modulus: shorter is weak,
	// longer only makes verification slow.
	minRSABits = 2048
	maxRSABits = 8192
	// maxTokenFile bounds a bearer token file.
	maxTokenFile = 64 << 10
)

// JWK is one usable public key of a set. Build it with ParseJWKS.
type JWK struct {
	// Kid is the key ID, possibly empty.
	Kid string
	// alg is the key's alg member, "" when absent; kty and crv its type
	// and curve.
	alg, kty, crv string
	key           crypto.PublicKey
}

// Allows reports whether the key may verify a signature made with alg:
// alg is in the allowlist, the key's type and curve are the ones alg
// uses, and the key's own alg, when it has one, is alg.
func (k *JWK) Allows(alg string) bool {
	a, ok := algorithms[alg]
	return ok && a.kty == k.kty && a.crv == k.crv && (k.alg == "" || k.alg == alg)
}

// rawJWK is the members of a JWK this package reads.
type rawJWK struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Alg    string   `json:"alg"`
	Crv    string   `json:"crv"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

// ParseJWKS decodes a JWK Set document and returns its usable keys. A key
// is skipped, not an error, when it is not for signatures (use other than
// "sig", key_ops without "verify"), names an algorithm outside the
// allowlist, is symmetric ("oct") or of an unknown type or curve, or is
// malformed (an RSA modulus outside 2048 to 8192 bits, an exponent that is
// not an odd number from 3 to 2^31-1, an EC point not on its curve, an
// Ed25519 key that is not 32 bytes): sets mix key types, and a key this
// server cannot use must not hide the others. The error says why when the
// document is not a JSON object with a "keys" array, holds more than
// MaxKeys keys, or has no usable key.
func ParseJWKS(data []byte) ([]JWK, error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("JWKS is not a JSON object: %w", err)
	}
	if doc.Keys == nil {
		return nil, errors.New("JWKS has no keys array")
	}
	if len(doc.Keys) > MaxKeys {
		return nil, fmt.Errorf("JWKS has %d keys, more than %d", len(doc.Keys), MaxKeys)
	}
	keys := make([]JWK, 0, len(doc.Keys))
	for _, raw := range doc.Keys {
		var r rawJWK
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		if k, ok := parseJWK(&r); ok {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("JWKS has no usable signing key among its %d", len(doc.Keys))
	}
	return keys, nil
}

// parseJWK builds the key r describes, if it is usable.
func parseJWK(r *rawJWK) (JWK, bool) {
	if r.Use != "" && r.Use != "sig" || r.KeyOps != nil && !slices.Contains(r.KeyOps, "verify") {
		return JWK{}, false
	}
	if _, ok := algorithms[r.Alg]; r.Alg != "" && !ok {
		return JWK{}, false
	}
	k := JWK{Kid: r.Kid, alg: r.Alg, kty: r.Kty}
	switch r.Kty {
	case "RSA":
		n, err1 := segment.DecodeString(r.N)
		e, err2 := segment.DecodeString(r.E)
		if err1 != nil || err2 != nil || len(n) == 0 || n[0] == 0 || len(e) == 0 || len(e) > 4 || e[0] == 0 {
			return JWK{}, false
		}
		mod := new(big.Int).SetBytes(n)
		exp := new(big.Int).SetBytes(e)
		if bits := mod.BitLen(); bits < minRSABits || bits > maxRSABits || exp.Cmp(big.NewInt(3)) < 0 ||
			exp.Bit(0) == 0 || !exp.IsInt64() || exp.Int64() > 1<<31-1 {
			return JWK{}, false
		}
		k.key = &rsa.PublicKey{N: mod, E: int(exp.Int64())}
	case "EC":
		var curve elliptic.Curve
		switch r.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return JWK{}, false
		}
		size := (curve.Params().BitSize + 7) / 8
		x, err1 := segment.DecodeString(r.X)
		y, err2 := segment.DecodeString(r.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return JWK{}, false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil { // not on the curve, or the point at infinity
			return JWK{}, false
		}
		k.crv, k.key = r.Crv, pub
	case "OKP":
		x, err := segment.DecodeString(r.X)
		if r.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return JWK{}, false
		}
		k.crv, k.key = r.Crv, ed25519.PublicKey(x)
	default: // "oct" (HMAC secrets) and anything else
		return JWK{}, false
	}
	if r.Alg != "" && !k.Allows(r.Alg) {
		return JWK{}, false // an alg member for another key type
	}
	return k, true
}

// KeySetOptions configure a KeySet: where one issuer's keys come from.
type KeySetOptions struct {
	// Issuer is the issuer URL. Unless JWKSURL or JWKSFile is set, the
	// key set is found through its discovery document, whose issuer must
	// equal it exactly. Required.
	Issuer string
	// JWKSURL is read instead of discovering the key set.
	JWKSURL string
	// JWKSFile is read instead of fetching anything. It is read by
	// NewKeySet, which fails when it is not a usable key set.
	JWKSFile string
	// CAFile, when set, holds the PEM roots that are the only ones trusted
	// for the issuer's TLS certificates.
	CAFile string
	// BearerTokenFile, when set, holds a token sent as Authorization:
	// Bearer to JWKSURL (only), read at every fetch.
	BearerTokenFile string
	// HTTPClient is the base of the client the set fetches with; nil means
	// a client of its own. Redirects are never followed. With CAFile, its
	// transport is replaced by one trusting only CAFile.
	HTTPClient *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives refresh failures. Nil discards.
	Logger *slog.Logger
}

// KeySet holds the current keys of one issuer and fetches them again when
// they are older than KeysTTL or a token names a key they lack, at most
// once per MinRefresh. A failed fetch keeps the keys it has. It is safe
// for concurrent use; a verification that needs no fetch takes no lock.
type KeySet struct {
	o   KeySetOptions
	hc  *http.Client
	now func() time.Time
	log *slog.Logger

	keys atomic.Pointer[keySnapshot]

	// mu serialises fetches; attempted is when the last one started.
	mu        sync.Mutex
	attempted time.Time
	fetches   atomic.Int64
}

// keySnapshot is an immutable set of keys and when it was fetched (zero
// for none yet).
type keySnapshot struct {
	keys    []JWK
	fetched time.Time
}

// NewKeySet checks o and returns a KeySet. Only a JWKSFile is read now; a
// remote set is fetched by the first verification that needs it, so an
// issuer outage never keeps a node from starting.
func NewKeySet(o KeySetOptions) (*KeySet, error) {
	if !SecureURL(o.Issuer) {
		return nil, fmt.Errorf("oidc: issuer %q must be an https URL (http only for a loopback host)", o.Issuer)
	}
	if o.JWKSURL != "" && !SecureURL(o.JWKSURL) {
		return nil, fmt.Errorf("oidc: jwks_url %q must be an https URL (http only for a loopback host)", o.JWKSURL)
	}
	if o.BearerTokenFile != "" && o.JWKSURL == "" {
		return nil, errors.New("oidc: bearer_token_file needs jwks_url, so the token only goes to a URL the operator named")
	}
	ks := &KeySet{o: o, now: o.Now, log: o.Logger}
	if ks.now == nil {
		ks.now = time.Now
	}
	if ks.log == nil {
		ks.log = slog.New(slog.DiscardHandler)
	}
	hc := &http.Client{}
	if o.HTTPClient != nil {
		cp := *o.HTTPClient
		hc = &cp
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.CAFile != "" {
		pem, err := readBounded(o.CAFile, maxResponse)
		if err != nil {
			return nil, fmt.Errorf("oidc: ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("oidc: ca_file %s holds no PEM certificate", o.CAFile)
		}
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
		if def, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = def.Clone()
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		hc.Transport = tr
	}
	ks.hc = hc
	ks.keys.Store(&keySnapshot{})
	if o.JWKSFile != "" {
		keys, err := ks.readFile()
		if err != nil {
			return nil, fmt.Errorf("oidc: %w", err)
		}
		ks.keys.Store(&keySnapshot{keys: keys, fetched: ks.now()})
	}
	return ks, nil
}

// Fetches returns how many times the set was fetched (or its file read)
// after NewKeySet, for tests and diagnostics.
func (ks *KeySet) Fetches() int64 { return ks.fetches.Load() }

// Keys returns the keys that may verify a token signed with alg naming
// key kid: the keys with that kid that allow alg, or, when kid is empty,
// the one key that allows alg if there is exactly one. When there is none,
// or the set is older than KeysTTL, the set is fetched again first unless
// a fetch started less than MinRefresh ago. Only a set with no usable key
// waits for a fetch another request is making; otherwise the request is
// answered from the keys at hand, so a hanging issuer stalls no request
// whose key is known. Keys last fetched more than MaxKeyAge ago are not
// used at all, so an issuer that stays unreachable cannot keep a removed
// key trusted for good. A request whose context ends does not abandon a
// fetch others may wait for: the fetch runs to its own timeout. The error
// wraps ErrJWT when no key fits, after any fetch.
func (ks *KeySet) Keys(ctx context.Context, kid, alg string) ([]JWK, error) {
	snap := ks.keys.Load()
	c := ks.usable(snap, kid, alg)
	if len(c) > 0 && ks.now().Sub(snap.fetched) < KeysTTL {
		return c, nil
	}
	if !ks.fresh(snap) {
		ks.mu.Lock() // nothing usable: wait for a fetch in flight
	} else if !ks.mu.TryLock() {
		return ks.found(c, kid, alg) // a fetch is in flight: answer now
	}
	snap = ks.keys.Load()
	c = ks.usable(snap, kid, alg)
	now := ks.now()
	if (len(c) == 0 || now.Sub(snap.fetched) >= KeysTTL) && (ks.attempted.IsZero() || now.Sub(ks.attempted) >= MinRefresh) {
		ks.attempted = now
		ks.fetches.Add(1)
		keys, err := ks.fetch(context.WithoutCancel(ctx))
		if err != nil {
			ks.log.LogAttrs(ctx, slog.LevelWarn, "oidc: key set refresh failed; keeping the previous keys",
				slog.String("issuer", ks.o.Issuer), slog.String("error", err.Error()))
		} else {
			snap = &keySnapshot{keys: keys, fetched: now}
			ks.keys.Store(snap)
			c = match(keys, kid, alg)
		}
	}
	ks.mu.Unlock()
	return ks.found(c, kid, alg)
}

// Refresh fetches the set again, for a caller whose token the keys at hand
// did not verify: the issuer may have replaced the key under the same kid.
// It waits for a fetch another request is making, which Keys does not when
// it has other keys to answer from. It reports whether the keys at hand are now from a
// fetch newer than the caller's last look: one made here, or one another
// request finished while this one waited for it. No fetch is started less
// than MinRefresh after the last one started, so tokens that never verify
// cost the issuer at most one request per MinRefresh; false then means
// the caller has nothing new to try. Like Keys, a fetch runs to its own
// timeout whatever happens to ctx.
func (ks *KeySet) Refresh(ctx context.Context) bool {
	before := ks.keys.Load()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.keys.Load() != before {
		return true
	}
	now := ks.now()
	if !ks.attempted.IsZero() && now.Sub(ks.attempted) < MinRefresh {
		return false
	}
	ks.attempted = now
	ks.fetches.Add(1)
	keys, err := ks.fetch(context.WithoutCancel(ctx))
	if err != nil {
		ks.log.LogAttrs(ctx, slog.LevelWarn, "oidc: key set refresh failed; keeping the previous keys",
			slog.String("issuer", ks.o.Issuer), slog.String("error", err.Error()))
		return false
	}
	ks.keys.Store(&keySnapshot{keys: keys, fetched: now})
	return true
}

// fresh reports whether snap has keys fetched less than MaxKeyAge ago.
func (ks *KeySet) fresh(snap *keySnapshot) bool {
	return len(snap.keys) > 0 && ks.now().Sub(snap.fetched) < MaxKeyAge
}

// usable returns the keys of snap that fit kid and alg, none when snap is
// not fresh.
func (ks *KeySet) usable(snap *keySnapshot, kid, alg string) []JWK {
	if !ks.fresh(snap) {
		return nil
	}
	return match(snap.keys, kid, alg)
}

// found returns c, or an error wrapping ErrJWT when it is empty.
func (ks *KeySet) found(c []JWK, kid, alg string) ([]JWK, error) {
	if len(c) == 0 {
		return nil, fmt.Errorf("%w: issuer %q has no key %q for %s", ErrJWT, ks.o.Issuer, printable(kid), alg)
	}
	return c, nil
}

// match returns the keys of keys that fit kid and alg (see Keys).
func match(keys []JWK, kid, alg string) []JWK {
	var out []JWK
	for _, k := range keys {
		if k.Allows(alg) && (kid == "" || k.Kid == kid) {
			out = append(out, k)
		}
	}
	if kid == "" && len(out) != 1 {
		return nil
	}
	return out
}

// fetch reads the key set from its source.
func (ks *KeySet) fetch(ctx context.Context) ([]JWK, error) {
	if ks.o.JWKSFile != "" {
		return ks.readFile()
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	u, bearer := ks.o.JWKSURL, ks.o.BearerTokenFile != ""
	if u == "" {
		var err error
		if u, err = ks.discoverJWKS(ctx); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: JWKS %s: %w", ErrProvider, u, err)
	}
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	if bearer {
		tok, err := readBounded(ks.o.BearerTokenFile, maxTokenFile)
		if err != nil {
			return nil, fmt.Errorf("%w: bearer_token_file: %w", ErrProvider, err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	}
	body, err := ks.get(req)
	if err != nil {
		return nil, fmt.Errorf("%w: JWKS %s: %w", ErrProvider, u, err)
	}
	keys, err := ParseJWKS(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrProvider, u, err)
	}
	return keys, nil
}

// discoverJWKS reads the issuer's discovery document and returns its
// jwks_uri.
func (ks *KeySet) discoverJWKS(ctx context.Context) (string, error) {
	u := strings.TrimSuffix(ks.o.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("%w: discovery: %w", ErrProvider, err)
	}
	req.Header.Set("Accept", "application/json")
	body, err := ks.get(req)
	if err != nil {
		return "", fmt.Errorf("%w: discovery %s: %w", ErrProvider, u, err)
	}
	var d struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return "", fmt.Errorf("%w: discovery %s: %w", ErrProvider, u, err)
	}
	switch {
	case d.Issuer != ks.o.Issuer:
		return "", fmt.Errorf("%w: discovery %s: issuer %q is not the configured %q", ErrProvider, u, d.Issuer, ks.o.Issuer)
	case !SecureURL(d.JWKSURI):
		return "", fmt.Errorf("%w: discovery %s: jwks_uri %q is not an https URL", ErrProvider, u, d.JWKSURI)
	}
	return d.JWKSURI, nil
}

// get sends req and returns the body of a 200 answer, bounded.
func (ks *KeySet) get(req *http.Request) ([]byte, error) {
	resp, err := ks.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponse {
		return nil, fmt.Errorf("response is larger than %d bytes", maxResponse)
	}
	return body, nil
}

// readFile reads and parses JWKSFile.
func (ks *KeySet) readFile() ([]JWK, error) {
	data, err := readBounded(ks.o.JWKSFile, maxResponse)
	if err != nil {
		return nil, fmt.Errorf("jwks_file: %w", err)
	}
	keys, err := ParseJWKS(data)
	if err != nil {
		return nil, fmt.Errorf("jwks_file %s: %w", ks.o.JWKSFile, err)
	}
	return keys, nil
}

// readBounded reads the file at path, refusing one over limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // The operator names the file.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return buf.Bytes(), nil
}

// Package kmstest is a fake of the part of HashiCorp Vault's Transit API
// that internal/kms speaks, for tests. It holds real keys in memory and
// signs as Transit does; it is not Vault, and passing against it shows
// that both sides agree on the documented protocol, not that a Vault
// server accepts the requests.
package kmstest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Token is the token the fake accepts.
const Token = "test-vault-token" //nolint:gosec // A test value.

// Vault is a fake Transit mount at /v1/transit.
type Vault struct {
	*httptest.Server

	mu   sync.Mutex
	keys map[string]*key
	// Fail, when not 0, is the status every request is answered with, as
	// a sealed (503) or forbidding (403) Vault answers.
	fail int
	// corrupt makes signatures wrong.
	corrupt bool
	// Requests counts the requests by "METHOD path".
	requests map[string]int
	// Namespace, when set, is required of every request.
	namespace string
}

type key struct {
	kind     string
	versions []crypto.Signer
}

// New starts a fake Vault that stops with the test.
func New(t testing.TB) *Vault {
	t.Helper()
	v := &Vault{keys: map[string]*key{}, requests: map[string]int{}}
	v.Server = httptest.NewServer(http.HandlerFunc(v.serve))
	t.Cleanup(v.Close)
	return v
}

// AddKey makes a key of a Transit type (rsa-2048, ecdsa-p256, ed25519,
// aes256-gcm96 for one that cannot sign) with one version, or adds a
// version to the key (a rotation). It returns the version's public key.
func (v *Vault) AddKey(t testing.TB, name, kind string) crypto.PublicKey {
	t.Helper()
	var s crypto.Signer
	var err error
	switch kind {
	case "rsa-2048":
		s, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-3072":
		s, err = rsa.GenerateKey(rand.Reader, 3072)
	case "ecdsa-p256":
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		s, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ed25519":
		_, s, err = ed25519.GenerateKey(rand.Reader)
	case "aes256-gcm96":
	default:
		t.Fatalf("kmstest: unknown key type %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	k := v.keys[name]
	if k == nil {
		k = &key{kind: kind}
		v.keys[name] = k
	}
	k.versions = append(k.versions, s)
	if s == nil {
		return nil
	}
	return s.Public()
}

// SetFailure makes every request answer status (0: as usual).
func (v *Vault) SetFailure(status int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.fail = status
}

// SetCorrupt makes every signature a wrong one, or right again.
func (v *Vault) SetCorrupt(on bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.corrupt = on
}

// SetNamespace requires the namespace header of every request.
func (v *Vault) SetNamespace(ns string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.namespace = ns
}

// Count returns how many requests of "METHOD path" came, such as
// "POST /v1/transit/sign/apt".
func (v *Vault) Count(what string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.requests[what]
}

func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
}

func (v *Vault) serve(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.requests[r.Method+" "+r.URL.Path]++
	switch {
	case v.fail == http.StatusServiceUnavailable:
		fail(w, v.fail, "Vault is sealed")
		return
	case v.fail != 0:
		fail(w, v.fail, "1 error occurred:\n\t* permission denied\n\n")
		return
	case r.Header.Get("X-Vault-Token") != Token:
		fail(w, http.StatusForbidden, "permission denied")
		return
	case v.namespace != "" && r.Header.Get("X-Vault-Namespace") != v.namespace:
		fail(w, http.StatusNotFound, "no handler for route; wrong namespace")
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/transit/")
	if !ok {
		fail(w, http.StatusNotFound, "no handler for route")
		return
	}
	op, name, _ := strings.Cut(rest, "/")
	k := v.keys[name]
	switch {
	case k == nil:
		fail(w, http.StatusNotFound, "encryption key not found")
	case op == "keys" && r.Method == http.MethodGet:
		v.readKey(w, k)
	case op == "sign" && r.Method == http.MethodPost:
		v.sign(w, r, k)
	default:
		fail(w, http.StatusMethodNotAllowed, "unsupported operation")
	}
}

func (v *Vault) readKey(w http.ResponseWriter, k *key) {
	keys := map[string]any{}
	for i, s := range k.versions {
		entry := map[string]any{"name": k.kind}
		switch {
		case s == nil:
			// A symmetric key lists a creation time only.
			keys[strconv.Itoa(i+1)] = 1700000000
			continue
		case k.kind == "ed25519":
			entry["public_key"] = base64.StdEncoding.EncodeToString(s.Public().(ed25519.PublicKey))
		default:
			der, _ := x509.MarshalPKIXPublicKey(s.Public())
			entry["public_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		}
		keys[strconv.Itoa(i+1)] = entry
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": k.kind, "latest_version": len(k.versions), "keys": keys}})
}

func (v *Vault) sign(w http.ResponseWriter, r *http.Request, k *key) {
	var req struct {
		Input      string `json:"input"`
		KeyVersion int    `json:"key_version"`
		Prehashed  bool   `json:"prehashed"`
		Hash       string `json:"hash_algorithm"`
		SigAlg     string `json:"signature_algorithm"`
		Marshaling string `json:"marshaling_algorithm"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err := json.Unmarshal(raw, &req); err != nil {
		fail(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	if req.KeyVersion == 0 {
		req.KeyVersion = len(k.versions)
	}
	if req.KeyVersion < 1 || req.KeyVersion > len(k.versions) {
		fail(w, http.StatusBadRequest, "cannot sign: version does not exist")
		return
	}
	s := k.versions[req.KeyVersion-1]
	input, err := base64.StdEncoding.DecodeString(req.Input)
	switch {
	case s == nil:
		fail(w, http.StatusBadRequest, "key type aes256-gcm96 does not support signing")
		return
	case err != nil:
		fail(w, http.StatusBadRequest, "unable to decode input as base64")
		return
	}
	var sig []byte
	if k.kind == "ed25519" {
		if req.Prehashed {
			fail(w, http.StatusBadRequest, "prehashed is not supported for ed25519 keys")
			return
		}
		sig, err = s.Sign(nil, input, crypto.Hash(0))
	} else {
		hash, ok := map[string]crypto.Hash{"sha2-256": crypto.SHA256, "sha2-384": crypto.SHA384, "sha2-512": crypto.SHA512}[req.Hash]
		switch {
		case !req.Prehashed:
			fail(w, http.StatusBadRequest, "kmstest: only prehashed input is implemented for this key type")
			return
		case !ok || len(input) != hash.Size():
			fail(w, http.StatusBadRequest, "invalid hash algorithm or input length")
			return
		case strings.HasPrefix(k.kind, "rsa-") && req.SigAlg == "pss":
			sig, err = s.Sign(rand.Reader, input, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: hash})
		case strings.HasPrefix(k.kind, "rsa-") && req.SigAlg != "pkcs1v15":
			fail(w, http.StatusBadRequest, "kmstest: name the signature algorithm")
			return
		case strings.HasPrefix(k.kind, "ecdsa-") && req.Marshaling != "asn1" && req.Marshaling != "":
			fail(w, http.StatusBadRequest, "kmstest: only asn1 marshaling is implemented")
			return
		default:
			sig, err = s.Sign(rand.Reader, input, hash)
		}
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "signing failed")
		return
	}
	if v.corrupt {
		sig[len(sig)/2] ^= 0x55
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
		"signature": fmt.Sprintf("vault:v%d:%s", req.KeyVersion, base64.StdEncoding.EncodeToString(sig)), "key_version": req.KeyVersion}})
}

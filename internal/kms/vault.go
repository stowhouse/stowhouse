// Package kms signs with keys that never leave a key management service
// (ADR 0155). Its one backend is HashiCorp Vault's Transit secrets engine,
// spoken to over its plain HTTPS API: no SDK.
//
// A Signer is a crypto.Signer over one version of one Transit key. Its
// public key is read once, when it is opened, and kept: a version of a
// Transit key never changes. Each signature is one request. Nothing here
// holds, logs or returns the Vault token, and errors never quote a
// response body's secrets: Vault's own error strings are passed on, cut
// to a bounded length.
package kms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrUnavailable is wrapped by the error of a request that Vault did not
// answer, or answered as a server that cannot serve now (sealed, standby
// without forwarding, overloaded): trying again later can succeed. Every
// other error is one of configuration or permission.
var ErrUnavailable = errors.New("kms: the key management service is unavailable")

// ErrKey is wrapped by the error of a key that cannot be used as asked: of
// an unsupported type, without the version named, or a signature that
// does not verify.
var ErrKey = errors.New("kms: unusable key")

const (
	// DefaultTimeout bounds one request when VaultOptions.Timeout is zero.
	DefaultTimeout = 10 * time.Second
	// maxResponse bounds a response body.
	maxResponse = 1 << 20
	// maxErrorText bounds what of Vault's error strings an error carries.
	maxErrorText = 300
)

// The operations Observe is told of.
const (
	OpPublicKey = "public_key"
	OpSign      = "sign"
)

// The outcomes Observe is told of.
const (
	OutcomeOK          = "ok"
	OutcomeUnavailable = "unavailable"
	OutcomeError       = "error"
)

// VaultOptions name one version of one key of a Transit mount.
type VaultOptions struct {
	// Address is Vault's URL, such as https://vault.example.com:8200.
	Address string
	// Namespace is the Vault Enterprise namespace, or "".
	Namespace string
	// Mount is the Transit engine's mount path; "transit" when empty.
	Mount string
	// Key is the key's name, and Version its version, 1 or more. The
	// version is always named when signing, so that a rotation in Vault
	// does not change what signs.
	Key     string
	Version int
	// Token returns the Vault token for a request. It is called for each
	// one, so a token file that an agent renews is followed.
	Token func() (string, error)
	// HTTPClient sends the requests; nil means http.DefaultClient. It
	// carries the CA to trust.
	HTTPClient *http.Client
	// Timeout bounds one request; zero means DefaultTimeout.
	Timeout time.Duration
	// Observe, when set, is told of every request: its operation, its
	// outcome and how long it took.
	Observe func(op, outcome string, d time.Duration)
}

// Signer signs with one version of a Transit key. It is safe for
// concurrent use.
type Signer struct {
	o    VaultOptions
	base *url.URL
	pub  crypto.PublicKey
	// kind is Vault's name of the key type.
	kind string
}

var _ crypto.Signer = (*Signer)(nil)

// OpenVault reads the public key of the key version o names and returns
// its Signer. It fails when Vault cannot be reached, the token may not
// read the key, the version does not exist, or the key is of a type that
// cannot sign here: rsa-2048, rsa-3072, rsa-4096, ecdsa-p256, ecdsa-p384
// and ed25519 can.
func OpenVault(ctx context.Context, o VaultOptions) (*Signer, error) {
	u, err := url.Parse(o.Address)
	switch {
	case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return nil, fmt.Errorf("%w: the address is not an http(s) URL without credentials or query", ErrKey)
	case o.Key == "" || strings.ContainsAny(o.Key, "/?#%") || o.Version < 1:
		return nil, fmt.Errorf("%w: a key name and a version of 1 or more are required", ErrKey)
	case o.Token == nil:
		return nil, fmt.Errorf("%w: no token source", ErrKey)
	}
	if o.Mount = strings.Trim(o.Mount, "/"); o.Mount == "" {
		o.Mount = "transit"
	}
	if o.HTTPClient == nil {
		o.HTTPClient = http.DefaultClient
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	s := &Signer{o: o, base: u}
	var out struct {
		Type string `json:"type"`
		// A version is an object with public_key for an asymmetric key
		// and a bare creation time for a symmetric one.
		Keys map[string]json.RawMessage `json:"keys"`
	}
	if err := s.call(ctx, OpPublicKey, http.MethodGet, "keys/"+o.Key, nil, &out); err != nil {
		return nil, err
	}
	var v struct {
		PublicKey string `json:"public_key"`
	}
	raw, ok := out.Keys[strconv.Itoa(o.Version)]
	if ok {
		_ = json.Unmarshal(raw, &v) // A symmetric key's version stays without a public key.
	}
	if !ok || v.PublicKey == "" {
		return nil, fmt.Errorf("%w: %s has no version %d with a public key (it is of type %q)", ErrKey, s.Name(), o.Version, out.Type)
	}
	s.kind = out.Type
	if s.pub, err = parsePublic(out.Type, v.PublicKey); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Name(), err)
	}
	return s, nil
}

// parsePublic reads a key version's public key as Transit states it: PEM
// for RSA and ECDSA, the 32 bytes in base64 for Ed25519.
func parsePublic(kind, text string) (crypto.PublicKey, error) {
	switch kind {
	case "ed25519":
		raw, err := base64.StdEncoding.DecodeString(text)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: its Ed25519 public key is not 32 bytes in base64", ErrKey)
		}
		return ed25519.PublicKey(raw), nil
	case "rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384":
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			return nil, fmt.Errorf("%w: its public key is not PEM", ErrKey)
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: its public key cannot be parsed", ErrKey)
		}
		switch k := pub.(type) {
		case *rsa.PublicKey:
			if strings.HasPrefix(kind, "rsa-") {
				return k, nil
			}
		case *ecdsa.PublicKey:
			if strings.HasPrefix(kind, "ecdsa-") {
				return k, nil
			}
		}
		return nil, fmt.Errorf("%w: its public key is not of the type %q it states", ErrKey, kind)
	}
	return nil, fmt.Errorf("%w: type %q cannot sign here; use rsa-2048, rsa-3072, rsa-4096, ecdsa-p256, ecdsa-p384 or ed25519", ErrKey, kind)
}

// Name says which key this is, for logs and errors: mount, name and
// version, never the address's credentials (it has none) or the token.
func (s *Signer) Name() string {
	return fmt.Sprintf("vault key %s/%s version %d", s.o.Mount, s.o.Key, s.o.Version)
}

// Type is Vault's name of the key type, such as "rsa-4096".
func (s *Signer) Type() string { return s.kind }

// Public implements crypto.Signer: an *rsa.PublicKey, *ecdsa.PublicKey or
// ed25519.PublicKey.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign implements crypto.Signer. For an RSA key digest is a hash and opts
// names it (SHA-256, SHA-384 or SHA-512); the signature is PKCS#1 v1.5,
// unless opts is an *rsa.PSSOptions. For an ECDSA key it is the same, and
// the signature is ASN.1 DER. For an Ed25519 key digest is the message
// itself and opts must be crypto.Hash(0): Transit signs it as it is. The
// random source is not used: Vault has its own.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignContext(context.Background(), digest, opts)
}

// SignContext is Sign within ctx.
func (s *Signer) SignContext(ctx context.Context, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		opts = crypto.Hash(0)
	}
	body := map[string]any{"input": base64.StdEncoding.EncodeToString(digest), "key_version": s.o.Version}
	if s.kind == "ed25519" {
		if opts.HashFunc() != 0 {
			return nil, fmt.Errorf("%w: %s is an Ed25519 key, which signs the message and not a hash of it", ErrKey, s.Name())
		}
	} else {
		name, ok := map[crypto.Hash]string{crypto.SHA256: "sha2-256", crypto.SHA384: "sha2-384", crypto.SHA512: "sha2-512"}[opts.HashFunc()]
		if !ok || len(digest) != opts.HashFunc().Size() {
			return nil, fmt.Errorf("%w: %s signs a SHA-256, SHA-384 or SHA-512 hash of that length", ErrKey, s.Name())
		}
		body["prehashed"], body["hash_algorithm"] = true, name
		if strings.HasPrefix(s.kind, "rsa-") {
			body["signature_algorithm"] = "pkcs1v15"
			if _, pss := opts.(*rsa.PSSOptions); pss {
				body["signature_algorithm"] = "pss"
			}
		} else {
			body["marshaling_algorithm"] = "asn1"
		}
	}
	var out struct {
		Signature string `json:"signature"`
	}
	if err := s.call(ctx, OpSign, http.MethodPost, "sign/"+s.o.Key, body, &out); err != nil {
		return nil, err
	}
	// "vault:v<version>:<base64>".
	parts := strings.SplitN(out.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || parts[1] != "v"+strconv.Itoa(s.o.Version) {
		return nil, fmt.Errorf("%w: %s: the signature is not one of the version asked for", ErrKey, s.Name())
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("%w: %s: the signature is not base64", ErrKey, s.Name())
	}
	// Every signature is verified with the public key read at the start
	// before it is passed on: what leaves is the key's own or nothing.
	if !s.verifies(digest, sig, opts) {
		return nil, fmt.Errorf("%w: %s: a signature it made does not verify with its public key", ErrKey, s.Name())
	}
	return sig, nil
}

// verifies reports whether sig is the key's signature over msg, made
// with opts.
func (s *Signer) verifies(msg, sig []byte, opts crypto.SignerOpts) bool {
	switch pub := s.pub.(type) {
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			return rsa.VerifyPSS(pub, opts.HashFunc(), msg, sig, pss) == nil
		}
		return rsa.VerifyPKCS1v15(pub, opts.HashFunc(), msg, sig) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(pub, msg, sig)
	case ed25519.PublicKey:
		return ed25519.Verify(pub, msg, sig)
	}
	return false
}

// Check signs a fixed message and verifies the signature with the public
// key read when the Signer was opened: the token may sign, the version is
// the one whose public key clients are given, and Vault answers.
func (s *Signer) Check(ctx context.Context) error {
	sum := sha256.Sum256([]byte("stowhouse signing key check"))
	msg, opts := sum[:], crypto.SignerOpts(crypto.SHA256)
	if s.kind == "ed25519" {
		opts = crypto.Hash(0)
	}
	_, err := s.SignContext(ctx, msg, opts)
	return err
}

// call sends one request to the Transit mount and decodes the data of its
// answer into out.
func (s *Signer) call(ctx context.Context, op, method, path string, body, out any) (err error) {
	start := time.Now()
	defer func() {
		if s.o.Observe == nil {
			return
		}
		outcome := OutcomeOK
		switch {
		case errors.Is(err, ErrUnavailable):
			outcome = OutcomeUnavailable
		case err != nil:
			outcome = OutcomeError
		}
		s.o.Observe(op, outcome, time.Since(start))
	}()
	token, err := s.o.Token()
	if err != nil {
		return fmt.Errorf("kms: %s: the Vault token: %w", s.Name(), err)
	}
	if token = strings.TrimSpace(token); token == "" {
		return fmt.Errorf("kms: %s: the Vault token is empty", s.Name())
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("kms: %s: %w", s.Name(), err)
		}
		rd = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, s.base.JoinPath("v1", s.o.Mount, path).String(), rd)
	if err != nil {
		return fmt.Errorf("kms: %s: %w", s.Name(), err)
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("X-Vault-Request", "true")
	if s.o.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.o.Namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.o.HTTPClient.Do(req)
	if err != nil {
		// The error of the HTTP client names the URL, which holds no
		// secret, and never a header.
		return fmt.Errorf("%w: %s: %s", ErrUnavailable, s.Name(), transportError(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return fmt.Errorf("%w: %s: the answer could not be read", ErrUnavailable, s.Name())
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []string        `json:"errors"`
	}
	decodeErr := json.Unmarshal(raw, &env)
	if resp.StatusCode/100 != 2 {
		msg := strings.Join(env.Errors, "; ")
		if msg == "" {
			msg = "no reason given"
		}
		if len(msg) > maxErrorText {
			msg = msg[:maxErrorText] + "..."
		}
		// 5xx: sealed (503), standby (429 is also a standby's), an
		// internal error. 412 waits for replication. The rest is the
		// operator's to repair: a wrong path (404), a token without the
		// policy (403), a request Vault refuses (400).
		kind := ErrKey
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusPreconditionFailed {
			kind = ErrUnavailable
		}
		return fmt.Errorf("%w: %s: Vault answered %d: %s", kind, s.Name(), resp.StatusCode, msg)
	}
	if decodeErr != nil || len(env.Data) == 0 {
		return fmt.Errorf("%w: %s: the answer is not a Vault response with data", ErrKey, s.Name())
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("%w: %s: the answer's data is not of the expected shape", ErrKey, s.Name())
	}
	return nil
}

// transportError describes err without the request's URL query (there is
// none) and without unwrapping to something that could carry a header.
func transportError(err error) string {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return ue.Op + " " + ue.URL + ": " + ue.Err.Error()
	}
	return err.Error()
}

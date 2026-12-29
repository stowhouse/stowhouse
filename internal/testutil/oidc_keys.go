package testutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// oidcKey is one workload signing key of an OIDCProvider.
type oidcKey struct {
	kid, alg string
	signer   crypto.Signer
}

// Workload token algorithms an OIDCProvider signs with.
const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
	AlgEdDSA = "EdDSA"
)

// oidcRSAKeys are the RSA keys no provider of this process holds. Making
// one takes long (two thirds of the CPU time of the UI tests went there),
// so a provider that ends hands its keys on to later ones. A key is here
// only once the provider that had it has ended, so the keys of the
// providers running at one time all differ, as do all the keys one
// provider ever has: a rotation or a second issuer still means another
// key.
var oidcRSAKeys struct {
	sync.Mutex
	free []*rsa.PrivateKey
}

// rsaKey returns an RSA key no provider holds, which is p's until
// releaseKeys. p.mu must be held.
func (p *OIDCProvider) rsaKey() (*rsa.PrivateKey, error) {
	oidcRSAKeys.Lock()
	var k *rsa.PrivateKey
	if n := len(oidcRSAKeys.free); n > 0 {
		k, oidcRSAKeys.free = oidcRSAKeys.free[n-1], oidcRSAKeys.free[:n-1]
	}
	oidcRSAKeys.Unlock()
	if k == nil {
		var err error
		if k, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return nil, err
		}
	}
	p.rsaKeys = append(p.rsaKeys, k)
	return k, nil
}

// releaseKeys hands the RSA keys p had to the providers after it. It runs
// when p's test ends, after its server closed.
func (p *OIDCProvider) releaseKeys() {
	p.mu.Lock()
	defer p.mu.Unlock()
	oidcRSAKeys.Lock()
	defer oidcRSAKeys.Unlock()
	oidcRSAKeys.free = append(oidcRSAKeys.free, p.rsaKeys...)
	p.rsaKeys = nil
}

// newKey makes a key for alg. p.mu must be held.
func (p *OIDCProvider) newKey(alg string, n int) *oidcKey {
	var (
		s   crypto.Signer
		err error
	)
	switch alg {
	case AlgRS256:
		s, err = p.rsaKey()
	case AlgES256:
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEdDSA:
		_, s, err = ed25519.GenerateKey(rand.Reader)
	default:
		panic("testutil: unsupported workload key algorithm " + alg)
	}
	if err != nil {
		panic(err)
	}
	return &oidcKey{kid: fmt.Sprintf("key-%d-%s", n, alg), alg: alg, signer: s}
}

// jwk returns the public JWK of k.
func (k *oidcKey) jwk() map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	m := map[string]any{"kid": k.kid, "alg": k.alg, "use": "sig"}
	switch pub := k.signer.Public().(type) {
	case *rsa.PublicKey:
		m["kty"], m["n"], m["e"] = "RSA", b64(pub.N.Bytes()), b64(big.NewInt(int64(pub.E)).Bytes())
	case *ecdsa.PublicKey:
		raw, err := pub.Bytes() // 0x04 || X || Y
		if err != nil {
			panic(err)
		}
		m["kty"], m["crv"], m["x"], m["y"] = "EC", "P-256", b64(raw[1:33]), b64(raw[33:])
	case ed25519.PublicKey:
		m["kty"], m["crv"], m["x"] = "OKP", "Ed25519", b64(pub)
	}
	return m
}

// sign returns the JWS signature of input.
func (k *oidcKey) sign(input []byte) []byte {
	switch s := k.signer.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(s, input)
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256(input)
		r, ss, err := ecdsa.Sign(rand.Reader, s, sum[:])
		if err != nil {
			panic(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		return sig
	default:
		sum := sha256.Sum256(input)
		sig, err := s.Sign(rand.Reader, sum[:], crypto.SHA256)
		if err != nil {
			panic(err)
		}
		return sig
	}
}

// currentKey returns the current signing key, generating an RS256 one
// first if there is none. p.mu must be held.
func (p *OIDCProvider) currentKey() *oidcKey {
	if len(p.keys) == 0 {
		p.keys = append(p.keys, p.newKey(AlgRS256, 1))
	}
	return p.keys[len(p.keys)-1]
}

// RotateKey makes a new key for alg (AlgRS256, AlgES256 or AlgEdDSA) the
// one tokens are signed with, keeps the previous keys in the JWKS, and
// returns the new key's kid.
func (p *OIDCProvider) RotateKey(alg string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := p.newKey(alg, len(p.keys)+1)
	p.keys = append(p.keys, k)
	return k.kid
}

// ReplaceKey replaces the current signing key with a new one of the same
// algorithm under the same kid, as an issuer that rotates without changing
// the kid does.
func (p *OIDCProvider) ReplaceKey() {
	p.mu.Lock()
	defer p.mu.Unlock()
	old := p.currentKey()
	k := p.newKey(old.alg, 0)
	k.kid = old.kid
	p.keys[len(p.keys)-1] = k
}

// RetireOldKeys removes every key but the current one from the JWKS.
func (p *OIDCProvider) RetireOldKeys() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = []*oidcKey{p.currentKey()}
}

// PublicKey returns the current signing key's public key.
func (p *OIDCProvider) PublicKey() crypto.PublicKey {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.currentKey().signer.Public()
}

// JWKS returns the JSON Web Key Set the provider serves, for a jwks_file.
func (p *OIDCProvider) JWKS() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, err := json.Marshal(p.jwksLocked())
	if err != nil {
		panic(err)
	}
	return b
}

func (p *OIDCProvider) jwksLocked() map[string]any {
	p.currentKey()
	keys := make([]map[string]any, 0, len(p.keys))
	for _, k := range p.keys {
		keys = append(keys, k.jwk())
	}
	return map[string]any{"keys": keys}
}

// CertificatePEM returns the PEM of the TLS certificate of a provider
// started with useTLS, for a ca_file.
func (p *OIDCProvider) CertificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.srv.Certificate().Raw})
}

// SetJWKSStatus makes /jwks answer status with no key set, as an issuer
// outage would; 0 restores it.
func (p *OIDCProvider) SetJWKSStatus(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.jwksStatus = status
}

// JWKSCalls returns how many JWKS requests were made.
func (p *OIDCProvider) JWKSCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.jwksCalls
}

func (p *OIDCProvider) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	p.jwksCalls++
	status, doc := p.jwksStatus, p.jwksLocked()
	p.mu.Unlock()
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

// MintWorkloadToken returns a token for audience signed with the current
// key, as a CI platform or Kubernetes issues one: iss is the provider,
// iat and nbf now, exp five minutes later, a unique jti, then claims on
// top (a nil value removes that claim).
func (p *OIDCProvider) MintWorkloadToken(audience string, claims map[string]any) string {
	now := time.Now()
	c := map[string]any{
		"iss": p.URL, "aud": audience, "iat": now.Unix(), "nbf": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "jti": randomCode(),
	}
	for k, v := range claims {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return p.SignToken(nil, c)
}

// SignToken signs claims with the current key under header, whose alg,
// kid and typ default to the key's algorithm, its kid and "JWT" (a nil
// value removes the member). The signature is the key's whatever header
// says, so a test can claim another algorithm or key.
func (p *OIDCProvider) SignToken(header, claims map[string]any) string {
	p.mu.Lock()
	k := p.currentKey()
	p.mu.Unlock()
	h := map[string]any{"alg": k.alg, "kid": k.kid, "typ": "JWT"}
	maps.Copy(h, header)
	maps.DeleteFunc(h, func(_ string, v any) bool { return v == nil })
	input := encodeSegment(h) + "." + encodeSegment(claims)
	return input + "." + base64.RawURLEncoding.EncodeToString(k.sign([]byte(input)))
}

// GitHubClaims returns the claims of a GitHub Actions ID token for a push
// to ref in repository repo ("owner/name").
func GitHubClaims(repo, ref string) map[string]any {
	owner, _, _ := strings.Cut(repo, "/")
	return map[string]any{
		"sub":                "repo:" + repo + ":ref:" + ref,
		"repository":         repo,
		"repository_owner":   owner,
		"ref":                ref,
		"ref_type":           "branch",
		"event_name":         "push",
		"workflow_ref":       repo + "/.github/workflows/release.yml@" + ref,
		"job_workflow_ref":   repo + "/.github/workflows/release.yml@" + ref,
		"runner_environment": "github-hosted",
	}
}

// KubernetesClaims returns the claims of a projected service account
// token for serviceAccount in namespace.
func KubernetesClaims(namespace, serviceAccount string) map[string]any {
	return map[string]any{
		"sub": "system:serviceaccount:" + namespace + ":" + serviceAccount,
		"kubernetes.io": map[string]any{
			"namespace":      namespace,
			"serviceaccount": map[string]any{"name": serviceAccount, "uid": "00000000-0000-0000-0000-000000000001"},
		},
	}
}

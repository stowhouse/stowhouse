package kms_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/kms"
	"github.com/stowhouse/stowhouse/internal/kms/kmstest"
)

func token() (string, error) { return kmstest.Token, nil }

func open(t *testing.T, v *kmstest.Vault, key string, version int) *kms.Signer {
	t.Helper()
	s, err := kms.OpenVault(t.Context(), kms.VaultOptions{Address: v.URL, Key: key, Version: version, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSignEveryKeyType: a signature by each supported key type verifies
// with the public key the Signer states, which is the one Vault holds.
func TestSignEveryKeyType(t *testing.T) {
	v := kmstest.New(t)
	sum := sha256.Sum256([]byte("an index"))
	for _, kind := range []string{"rsa-2048", "ecdsa-p256", "ecdsa-p384", "ed25519"} {
		want := v.AddKey(t, kind, kind)
		s := open(t, v, kind, 1)
		if s.Type() != kind || !strings.Contains(s.Name(), "transit/"+kind+" version 1") {
			t.Errorf("%s: Type %q, Name %q", kind, s.Type(), s.Name())
		}
		if err := s.Check(t.Context()); err != nil {
			t.Errorf("%s: Check: %v", kind, err)
		}
		switch pub := s.Public().(type) {
		case *rsa.PublicKey:
			if !pub.Equal(want) {
				t.Errorf("%s: another public key", kind)
			}
			sig, err := s.Sign(nil, sum[:], crypto.SHA256)
			if err != nil || rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
				t.Errorf("%s: PKCS#1 v1.5 signature does not verify: %v", kind, err)
			}
			sig, err = s.Sign(nil, sum[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthAuto})
			if err != nil || rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, nil) != nil {
				t.Errorf("%s: PSS signature does not verify: %v", kind, err)
			}
			big := sha512.Sum512([]byte("an index"))
			sig, err = s.Sign(nil, big[:], crypto.SHA512)
			if err != nil || rsa.VerifyPKCS1v15(pub, crypto.SHA512, big[:], sig) != nil {
				t.Errorf("%s: SHA-512 signature does not verify: %v", kind, err)
			}
		case *ecdsa.PublicKey:
			sig, err := s.Sign(nil, sum[:], crypto.SHA256)
			if err != nil || !pub.Equal(want) || !ecdsa.VerifyASN1(pub, sum[:], sig) {
				t.Errorf("%s: signature does not verify: %v", kind, err)
			}
		case ed25519.PublicKey:
			sig, err := s.Sign(nil, []byte("the message itself"), crypto.Hash(0))
			if err != nil || !pub.Equal(want) || !ed25519.Verify(pub, []byte("the message itself"), sig) {
				t.Errorf("%s: signature does not verify: %v", kind, err)
			}
			if _, err := s.Sign(nil, sum[:], crypto.SHA256); !errors.Is(err, kms.ErrKey) {
				t.Errorf("%s: a prehashed signature was not refused: %v", kind, err)
			}
		default:
			t.Errorf("%s: public key of type %T", kind, pub)
		}
	}
}

// TestSignRefusals: what cannot be signed is refused before a request.
func TestSignRefusals(t *testing.T) {
	v := kmstest.New(t)
	v.AddKey(t, "k", "rsa-2048")
	s := open(t, v, "k", 1)
	before := v.Count("POST /v1/transit/sign/k")
	sum := sha256.Sum256(nil)
	for name, tc := range map[string]struct {
		digest []byte
		opts   crypto.SignerOpts
	}{
		"sha1":           {make([]byte, 20), crypto.SHA1},
		"no hash":        {sum[:], crypto.Hash(0)},
		"wrong length":   {sum[:10], crypto.SHA256},
		"nil opts":       {sum[:], nil},
		"md5 with a sum": {sum[:], crypto.MD5},
	} {
		if _, err := s.Sign(nil, tc.digest, tc.opts); !errors.Is(err, kms.ErrKey) {
			t.Errorf("%s: err = %v, want ErrKey", name, err)
		}
	}
	if got := v.Count("POST /v1/transit/sign/k"); got != before {
		t.Errorf("%d requests were sent for what cannot be signed", got-before)
	}
}

// TestVersionIsPinned: a rotation in Vault does not change what signs or
// which public key is stated, and the public key is read once.
func TestVersionIsPinned(t *testing.T) {
	v := kmstest.New(t)
	first := v.AddKey(t, "k", "rsa-2048")
	s := open(t, v, "k", 1)
	second := v.AddKey(t, "k", "rsa-2048")
	sum := sha256.Sum256([]byte("x"))
	for range 3 {
		sig, err := s.Sign(nil, sum[:], crypto.SHA256)
		if err != nil || rsa.VerifyPKCS1v15(first.(*rsa.PublicKey), crypto.SHA256, sum[:], sig) != nil {
			t.Fatalf("after a rotation version 1 no longer signs: %v", err)
		}
	}
	if !s.Public().(*rsa.PublicKey).Equal(first) {
		t.Error("the public key changed with the rotation")
	}
	if got := v.Count("GET /v1/transit/keys/k"); got != 1 {
		t.Errorf("the public key was read %d times, want once", got)
	}
	s2 := open(t, v, "k", 2)
	if !s2.Public().(*rsa.PublicKey).Equal(second) {
		t.Error("version 2 states another key than Vault's second")
	}
	if _, err := kms.OpenVault(t.Context(), kms.VaultOptions{Address: v.URL, Key: "k", Version: 3, Token: token}); !errors.Is(err, kms.ErrKey) {
		t.Errorf("a version that does not exist: %v", err)
	}
}

// TestOpenRefusals: every way a key cannot be opened says which it is, and
// whether trying again can help.
func TestOpenRefusals(t *testing.T) {
	v := kmstest.New(t)
	v.AddKey(t, "k", "rsa-2048")
	v.AddKey(t, "sym", "aes256-gcm96")
	base := kms.VaultOptions{Address: v.URL, Key: "k", Version: 1, Token: token}
	with := func(f func(*kms.VaultOptions)) kms.VaultOptions {
		o := base
		f(&o)
		return o
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	for name, tc := range map[string]struct {
		o    kms.VaultOptions
		want error
		text string
	}{
		"unknown key":       {with(func(o *kms.VaultOptions) { o.Key = "nope" }), kms.ErrKey, "404"},
		"symmetric key":     {with(func(o *kms.VaultOptions) { o.Key = "sym" }), kms.ErrKey, "aes256-gcm96"},
		"wrong token":       {with(func(o *kms.VaultOptions) { o.Token = func() (string, error) { return "other", nil } }), kms.ErrKey, "403"},
		"empty token":       {with(func(o *kms.VaultOptions) { o.Token = func() (string, error) { return " \n", nil } }), nil, "token is empty"},
		"token unreadable":  {with(func(o *kms.VaultOptions) { o.Token = func() (string, error) { return "", errors.New("no such file") } }), nil, "no such file"},
		"no token source":   {with(func(o *kms.VaultOptions) { o.Token = nil }), kms.ErrKey, "token"},
		"version zero":      {with(func(o *kms.VaultOptions) { o.Version = 0 }), kms.ErrKey, "version"},
		"key with a slash":  {with(func(o *kms.VaultOptions) { o.Key = "../sys/seal" }), kms.ErrKey, "key name"},
		"address with user": {with(func(o *kms.VaultOptions) { o.Address = "https://u:p@vault.example" }), kms.ErrKey, "address"},
		"address not a URL": {with(func(o *kms.VaultOptions) { o.Address = "vault.example:8200" }), kms.ErrKey, "address"},
		"nothing listens":   {with(func(o *kms.VaultOptions) { o.Address = goneURL }), kms.ErrUnavailable, "vault key transit/k"},
		"wrong mount":       {with(func(o *kms.VaultOptions) { o.Mount = "elsewhere" }), kms.ErrKey, "404"},
	} {
		_, err := kms.OpenVault(t.Context(), tc.o)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: err = %v, want %v with %q", name, err, tc.want, tc.text)
		}
		if err != nil && (strings.Contains(err.Error(), kmstest.Token) || strings.Contains(err.Error(), "u:p@")) {
			t.Errorf("%s: the error holds a secret: %v", name, err)
		}
	}
}

// TestUnavailableAndTampered: a sealed Vault is ErrUnavailable, a refusal
// is not, and a signature that is not the key's is caught by Check.
func TestUnavailableAndTampered(t *testing.T) {
	v := kmstest.New(t)
	v.AddKey(t, "k", "ecdsa-p256")
	var mu sync.Mutex
	seen := map[string]int{}
	s, err := kms.OpenVault(t.Context(), kms.VaultOptions{Address: v.URL, Key: "k", Version: 1, Token: token,
		Observe: func(op, outcome string, _ time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			seen[op+" "+outcome]++
		}})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("x"))
	v.SetFailure(http.StatusServiceUnavailable)
	if _, err := s.Sign(nil, sum[:], crypto.SHA256); !errors.Is(err, kms.ErrUnavailable) || !strings.Contains(err.Error(), "sealed") {
		t.Errorf("sealed: %v", err)
	}
	v.SetFailure(http.StatusForbidden)
	if _, err := s.Sign(nil, sum[:], crypto.SHA256); !errors.Is(err, kms.ErrKey) || errors.Is(err, kms.ErrUnavailable) {
		t.Errorf("forbidden: %v", err)
	}
	v.SetFailure(0)
	v.SetCorrupt(true)
	if err := s.Check(t.Context()); !errors.Is(err, kms.ErrKey) || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("a tampered signature passed Check: %v", err)
	}
	v.SetCorrupt(false)
	if err := s.Check(t.Context()); err != nil {
		t.Errorf("Check after recovery: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.SignContext(ctx, sum[:], crypto.SHA256); !errors.Is(err, kms.ErrUnavailable) {
		t.Errorf("cancelled: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{"public_key ok", "sign ok", "sign unavailable", "sign error"} {
		if seen[want] == 0 {
			t.Errorf("Observe was never told %q: %v", want, seen)
		}
	}
}

// TestNamespaceAndSlowVault: the namespace header is sent, and a Vault
// that does not answer within the timeout is unavailable.
func TestNamespaceAndSlowVault(t *testing.T) {
	v := kmstest.New(t)
	v.AddKey(t, "k", "ed25519")
	v.SetNamespace("team-a")
	if _, err := kms.OpenVault(t.Context(), kms.VaultOptions{Address: v.URL, Key: "k", Version: 1, Token: token}); err == nil {
		t.Error("opened without the namespace")
	}
	if _, err := kms.OpenVault(t.Context(), kms.VaultOptions{Address: v.URL, Namespace: "team-a", Key: "k", Version: 1, Token: token}); err != nil {
		t.Errorf("with the namespace: %v", err)
	}
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	_, err := kms.OpenVault(t.Context(), kms.VaultOptions{Address: slow.URL, Key: "k", Version: 1, Token: token, Timeout: 50 * time.Millisecond})
	if !errors.Is(err, kms.ErrUnavailable) {
		t.Errorf("slow Vault: %v", err)
	}
}

// TestOversizedAndMalformedAnswers are not taken for keys or signatures.
func TestOversizedAndMalformedAnswers(t *testing.T) {
	for name, body := range map[string]string{
		"not json":       "<html>",
		"no data":        `{"auth": null}`,
		"data of a list": `{"data": []}`,
		"oversized":      `{"data": {"type": "` + strings.Repeat("a", 2<<20) + `"}}`,
		"key not pem":    `{"data": {"type": "rsa-2048", "keys": {"1": {"public_key": "nope"}}}}`,
		"type mismatch":  `{"data": {"type": "ed25519", "keys": {"1": {"public_key": "AAAA"}}}}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		_, err := kms.OpenVault(t.Context(), kms.VaultOptions{Address: srv.URL, Key: "k", Version: 1, Token: token})
		srv.Close()
		if err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

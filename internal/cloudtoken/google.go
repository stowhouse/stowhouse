package cloudtoken

import (
	"context"
	"crypto"
	"crypto/rand"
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
	"os"
	"time"
)

// GoogleMetadata is the Source of the tokens of the service account
// attached to the workload (GKE Workload Identity, Compute Engine, Cloud
// Run), from the metadata server. The server caches the token itself and
// hands out a new one shortly before the old one expires.
type GoogleMetadata struct {
	meta metadata
	now  func() time.Time
}

// NewGoogleMetadata returns the Source at endpoint, or the usual address
// when it is empty. A nil now means time.Now.
func NewGoogleMetadata(endpoint string, now func() time.Time) *GoogleMetadata {
	return &GoogleMetadata{meta: newMetadata(endpoint), now: clockOr(now)}
}

// CloseIdle releases idle connections to the metadata server.
func (s *GoogleMetadata) CloseIdle() { s.meta.client.CloseIdleConnections() }

// Fetch implements Source.
func (s *GoogleMetadata) Fetch(ctx context.Context) (string, time.Time, error) {
	const what = "metadata server service account token"
	status, body, err := s.meta.get(ctx, "/computeMetadata/v1/instance/service-accounts/default/token", "Metadata-Flavor", "Google")
	switch {
	case err != nil:
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	case status == http.StatusNotFound:
		return "", time.Time{}, errors.New(what + ": status 404 (is a service account attached?)")
	case status != http.StatusOK:
		return "", time.Time{}, StatusError(what, status, "")
	}
	tok, expires, err := parseAccessToken(body, s.now())
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	return tok, expires, nil
}

const (
	// googleTokenURL is the only endpoint a key's assertion is sent to,
	// and its audience.
	googleTokenURL = "https://oauth2.googleapis.com/token" //nolint:gosec // A URL.
	googleUniverse = "googleapis.com"
	// maxKeyFile bounds a service account key file, which is about 2.5 KiB.
	maxKeyFile = 64 << 10
	// assertionTTL is the lifetime asked for, the longest Google grants.
	assertionTTL = time.Hour
	// assertionSkew dates an assertion back a little, for a clock that
	// runs ahead of Google's.
	assertionSkew = 30 * time.Second
	minKeyBits    = 2048
)

// GoogleKey is the Source of a service account's tokens from its JSON key
// file: a JWT signed with the key (RS256) is exchanged at Google's token
// endpoint (the OAuth 2 JWT bearer grant).
type GoogleKey struct {
	path, scope string
	client      *http.Client
	now         func() time.Time
}

// NewGoogleKey reads the key file once, to refuse one that cannot work,
// and returns its Source for tokens of scope. The file is read again for
// every token, so a rotated key needs no restart. client must follow no
// redirect.
func NewGoogleKey(path, scope string, client *http.Client, now func() time.Time) (*GoogleKey, error) {
	if _, err := readServiceAccountKey(path); err != nil {
		return nil, err
	}
	return &GoogleKey{path: path, scope: scope, client: client, now: clockOr(now)}, nil
}

// Signer reads the file and returns the service account's name and a
// function that signs with its key (RSA PKCS #1 v1.5, SHA-256). Neither
// sends anything.
func (s *GoogleKey) Signer() (email string, sign func(data []byte) ([]byte, error), err error) {
	key, err := readServiceAccountKey(s.path)
	if err != nil {
		return "", nil, err
	}
	return key.email, key.sign, nil
}

func (k serviceAccountKey) sign(data []byte) ([]byte, error) {
	sum := sha256.Sum256(data)
	sig, err := rsa.SignPKCS1v15(rand.Reader, k.key, crypto.SHA256, sum[:])
	if err != nil {
		return nil, errors.New("signing with the key failed")
	}
	return sig, nil
}

// serviceAccountKey is what is used of a key file.
type serviceAccountKey struct {
	email, keyID string
	key          *rsa.PrivateKey
}

// readServiceAccountKey reads and checks a key file. Its errors name the
// file and never what is in it.
func readServiceAccountKey(path string) (serviceAccountKey, error) {
	fail := func(msg string) (serviceAccountKey, error) {
		return serviceAccountKey{}, fmt.Errorf("service account key file %s: %s", path, msg)
	}
	f, err := os.Open(path) //nolint:gosec // The path is operator configuration.
	if err != nil {
		return serviceAccountKey{}, fmt.Errorf("read service account key file: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return serviceAccountKey{}, fmt.Errorf("read service account key file %s: %w", path, err)
	}
	if len(b) > maxKeyFile {
		return fail(fmt.Sprintf("larger than %d bytes", maxKeyFile))
	}
	var doc struct {
		Type     string `json:"type"`
		Email    string `json:"client_email"`
		KeyID    string `json:"private_key_id"`
		Key      string `json:"private_key"`
		TokenURI string `json:"token_uri"`
		Universe string `json:"universe_domain"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return fail("not JSON")
	}
	switch {
	case doc.Type != "service_account":
		return fail(`its type is not "service_account"; other kinds of credential file are not supported`)
	case doc.Email == "" || doc.Key == "":
		return fail("client_email or private_key is missing")
	case doc.Universe != "" && doc.Universe != googleUniverse:
		return fail("its universe_domain is not " + googleUniverse)
	case doc.TokenURI != "" && doc.TokenURI != googleTokenURL:
		return fail("its token_uri is not " + googleTokenURL)
	}
	block, _ := pem.Decode([]byte(doc.Key))
	if block == nil {
		return fail("private_key is not PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, _ = k.(*rsa.PrivateKey)
	} else {
		key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if key == nil || key.N.BitLen() < minKeyBits {
		return fail(fmt.Sprintf("private_key is not an RSA key of at least %d bits", minKeyBits))
	}
	return serviceAccountKey{email: doc.Email, keyID: doc.KeyID, key: key}, nil
}

// assertion returns the signed JWT that asks for a token of scope.
func (k serviceAccountKey) assertion(scope string, now time.Time) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if k.keyID != "" {
		header["kid"] = k.keyID
	}
	iat := now.Add(-assertionSkew)
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(map[string]any{
		"iss": k.email, "scope": scope, "aud": googleTokenURL,
		"iat": iat.Unix(), "exp": iat.Add(assertionTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sig, err := k.sign([]byte(signed))
	if err != nil {
		return "", err
	}
	return signed + "." + enc.EncodeToString(sig), nil
}

// Fetch implements Source.
func (s *GoogleKey) Fetch(ctx context.Context) (string, time.Time, error) {
	const what = "Google service account key token"
	key, err := readServiceAccountKey(s.path)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	now := s.now()
	jwt, err := key.assertion(s.scope, now)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
	status, body, err := Post(ctx, s.client, googleTokenURL, "application/x-www-form-urlencoded", form.Encode(), nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	if status != http.StatusOK {
		var e struct {
			Code string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return "", time.Time{}, StatusError(what, status, e.Code)
	}
	tok, expires, err := parseAccessToken(body, now)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	return tok, expires, nil
}

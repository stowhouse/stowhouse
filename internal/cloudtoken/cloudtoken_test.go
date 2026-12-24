package cloudtoken

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/credcache"
	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

const (
	tenant    = "11111111-2222-3333-4444-555555555555"
	clientID  = "66666666-7777-8888-9999-000000000000"
	assertion = "projected.token.do-not-print"
	email     = "stowhouse@project.iam.gserviceaccount.com"
	resource  = "https://storage.azure.com"
	scope     = "https://www.googleapis.com/auth/devstorage.read_write"
)

// hosts answers https requests by host, without a network.
type hosts map[string]http.Handler

func (h hosts) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	handler, ok := h[r.URL.Scheme+"://"+r.URL.Host]
	if !ok {
		http.Error(w, "unexpected host", http.StatusTeapot)
	} else {
		handler.ServeHTTP(w, r)
	}
	resp := w.Result()
	resp.Request = r
	return resp, nil
}

func (h hosts) client() *http.Client { return credcache.HTTPClient(h) }

func write(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func checkToken(t *testing.T, s Source) {
	t.Helper()
	tok, expires, err := s.Fetch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "ACCESS-TOKEN") || time.Until(expires) < 59*time.Minute || time.Until(expires) > time.Hour {
		t.Errorf("token %q, expires in %v", tok, time.Until(expires))
	}
}

func checkError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "do-not-print") {
		t.Errorf("error = %v, want %q and no secret", err, want)
	}
}

func TestAzureWorkloadIdentity(t *testing.T) {
	const authority = "https://login.microsoftonline.us"
	token := write(t, "token", []byte(assertion+"\n"))
	h := hosts{authority: fakecloud.EntraToken(&fakecloud.Tokens{}, tenant, clientID, assertion)}
	env := map[string]string{envAzureTenantID: tenant, envAzureClientID: clientID, envAzureTokenFile: token,
		// Not read: the token would go where the variable says.
		"AZURE_AUTHORITY_HOST": "https://evil.example"}
	o := AzureOptions{Setting: "storage.blob.azure", Source: config.AzureWorkloadIdentity, Authority: authority, Resource: resource,
		Getenv: func(k string) string { return env[k] }, Client: h.client()}
	s, err := NewAzure(o)
	if err != nil {
		t.Fatal(err)
	}
	checkToken(t, s)
	if s.TenantID() != tenant {
		t.Errorf("TenantID = %q", s.TenantID())
	}

	// The projected token is read for every exchange.
	if err := os.WriteFile(token, []byte("other.do-not-print"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Fetch(t.Context())
	checkError(t, err, "status 400 invalid_client")

	for name, want := range map[string]string{envAzureTenantID: "storage.blob.azure.tenant_id", envAzureClientID: "client_id", envAzureTokenFile: "token_file"} {
		old := env[name]
		delete(env, name)
		_, err := NewAzure(o)
		checkError(t, err, want)
		checkError(t, err, name)
		env[name] = "relative-or-no-uuid"
		_, err = NewAzure(o)
		checkError(t, err, "is not a")
		env[name] = old
	}
	o.Source = "chain"
	_, err = NewAzure(o)
	checkError(t, err, "unknown source")
}

func TestMetadataSources(t *testing.T) {
	srv := httptest.NewServer(fakecloud.AzureMetadata(&fakecloud.Tokens{}))
	defer srv.Close()
	azure, err := NewAzure(AzureOptions{Source: config.AzureManagedIdentity, MetadataEndpoint: srv.URL, Resource: resource})
	if err != nil {
		t.Fatal(err)
	}
	checkToken(t, azure)
	azure.CloseIdle()

	gsrv := httptest.NewServer(fakecloud.GoogleMetadata(&fakecloud.Tokens{}))
	defer gsrv.Close()
	google := NewGoogleMetadata(gsrv.URL+"/", nil)
	checkToken(t, google)
	google.CloseIdle()

	for status, want := range map[int]string{404: "is a service account attached?", 500: "status 500"} {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "do-not-print", status) }))
		_, _, err := NewGoogleMetadata(bad.URL, nil).Fetch(t.Context())
		checkError(t, err, want)
		bad.Close()
	}
	// A name that resolves, or an address that is not the metadata
	// service's, is not dialed.
	_, _, err = NewGoogleMetadata("http://192.0.2.1", nil).Fetch(t.Context())
	checkError(t, err, "")
}

// keyFile returns the key file of a service account, changed by the
// members in with.
func keyFile(t *testing.T, key any, pemType string, with map[string]any) []byte {
	t.Helper()
	var der []byte
	var err error
	if rk, ok := key.(*rsa.PrivateKey); ok && pemType == "RSA PRIVATE KEY" {
		der = x509.MarshalPKCS1PrivateKey(rk)
	} else if der, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{"type": "service_account", "client_email": email, "private_key_id": "k1", "token_uri": googleTokenURL,
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}))}
	maps.Copy(doc, with)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGoogleKey(t *testing.T) {
	key, next := rsaKey(t), rsaKey(t)
	h := hosts{"https://oauth2.googleapis.com": fakecloud.GoogleToken(&fakecloud.Tokens{}, email, &key.PublicKey)}
	path := write(t, "key.json", keyFile(t, key, "PRIVATE KEY", nil))
	s, err := NewGoogleKey(path, scope, h.client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	checkToken(t, s)

	// The file is read for every token: a rotated key needs no restart.
	if err := os.WriteFile(path, keyFile(t, next, "RSA PRIVATE KEY", nil), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Fetch(t.Context())
	checkError(t, err, "status 400 invalid_grant")
	h["https://oauth2.googleapis.com"] = fakecloud.GoogleToken(&fakecloud.Tokens{}, email, &next.PublicKey)
	checkToken(t, s)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Fetch(t.Context())
	checkError(t, err, path)
}

func TestGoogleKeyFileRefused(t *testing.T) {
	key := rsaKey(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	with := func(k string, v any) []byte { return keyFile(t, key, "PRIVATE KEY", map[string]any{k: v}) }
	for name, tt := range map[string]struct {
		file []byte
		want string
	}{
		"not JSON":        {[]byte("do-not-print"), "not JSON"},
		"too large":       {make([]byte, maxKeyFile+1), "larger than"},
		"user credential": {with("type", "authorized_user"), "service_account"},
		"federation":      {with("type", "external_account"), "service_account"},
		"no email":        {with("client_email", ""), "client_email"},
		"no key":          {with("private_key", ""), "private_key is missing"},
		"not PEM":         {with("private_key", "do-not-print"), "not PEM"},
		"other endpoint":  {with("token_uri", "https://evil.example/token"), "token_uri"},
		"other universe":  {with("universe_domain", "example.com"), "universe_domain"},
		"EC key":          {keyFile(t, ec, "PRIVATE KEY", nil), "not an RSA key"},
		"damaged key":     {with("private_key", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), "not an RSA key"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewGoogleKey(write(t, "key.json", tt.file), scope, nil, nil)
			checkError(t, err, tt.want)
		})
	}
	_, err = NewGoogleKey("/does/not/exist", scope, nil, nil)
	checkError(t, err, "/does/not/exist")
}

// TestTokenAnswers checks that what an endpoint answers is not repeated.
func TestTokenAnswers(t *testing.T) {
	path := write(t, "key.json", keyFile(t, rsaKey(t), "PRIVATE KEY", nil))
	for body, want := range map[string]string{
		"do-not-print":                                    "not the expected JSON",
		`{"token":"do-not-print"}`:                        "no access token",
		`{"access_token":"do-not-print\n x"}`:             "no access token",
		`{"access_token":"do-not-print"}`:                 "no valid lifetime",
		`{"access_token":"do-not-print","expires_in":-1}`: "no valid lifetime",
	} {
		h := hosts{"https://oauth2.googleapis.com": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })}
		s, err := NewGoogleKey(path, scope, h.client(), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = s.Fetch(context.Background())
		checkError(t, err, want)
	}
	// Neither is a redirect followed.
	h := hosts{"https://oauth2.googleapis.com": http.RedirectHandler("https://evil.example/token", http.StatusTemporaryRedirect),
		"https://evil.example": http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the assertion went to another host") })}
	s, err := NewGoogleKey(path, scope, h.client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Fetch(t.Context())
	checkError(t, err, "307")
}

// TestGoogleKeySigner: URLs are signed with the key now in the file.
func TestGoogleKeySigner(t *testing.T) {
	key, next := rsaKey(t), rsaKey(t)
	path := write(t, "key.json", keyFile(t, key, "PRIVATE KEY", nil))
	s, err := NewGoogleKey(path, scope, hosts{}.client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(pub *rsa.PublicKey) {
		t.Helper()
		who, sign, err := s.Signer()
		if err != nil || who != email {
			t.Fatalf("Signer = %q, %v", who, err)
		}
		sig, err := sign([]byte("to sign"))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte("to sign"))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			t.Error(err)
		}
	}
	check(&key.PublicKey)
	if err := os.WriteFile(path, keyFile(t, next, "PRIVATE KEY", nil), 0o600); err != nil {
		t.Fatal(err)
	}
	check(&next.PublicKey)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Signer()
	checkError(t, err, path)
}

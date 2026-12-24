package sigstore

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSignBlobNeedsToken(t *testing.T) {
	if _, err := SignBlob(t.Context(), []byte("m"), SignOptions{}); err == nil || !strings.Contains(err.Error(), "identity token") {
		t.Errorf("no token: %v", err)
	}
}

// TestSignBlobFulcioRefuses checks that a Fulcio that refuses the token
// fails the signature, asks Fulcio only (no log entry is made for a
// signature without a certificate) and does not echo the token.
func TestSignBlobFulcioRefuses(t *testing.T) {
	var fulcio, rekor atomic.Int32
	f := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fulcio.Add(1)
		http.Error(w, "token rejected", http.StatusUnauthorized)
	}))
	defer f.Close()
	r := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { rekor.Add(1) }))
	defer r.Close()
	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"iss":"https://issuer.test","sub":"signer","aud":"sigstore"}`)) + ".secret-signature"
	_, err := SignBlob(t.Context(), []byte("manifest"), SignOptions{IDToken: token, FulcioURL: f.URL, RekorURL: r.URL})
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("error %v: want one, without the token", err)
	}
	if fulcio.Load() == 0 || rekor.Load() != 0 {
		t.Errorf("fulcio asked %d times, rekor %d", fulcio.Load(), rekor.Load())
	}
}

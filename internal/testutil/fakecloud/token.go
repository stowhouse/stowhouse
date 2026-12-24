package fakecloud

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (t *Tokens) answer(w http.ResponseWriter, quoted bool) {
	expires := "3600"
	if quoted {
		expires = `"3600"`
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":%s}`, t.Issue(), expires)
}

func refuse(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintf(w, `{"error":%q,"error_description":"the request was refused"}`, code)
}

// EntraToken is the token endpoint of a Microsoft Entra tenant that takes
// assertion as the federated credential of client.
func EntraToken(t *Tokens, tenant, client, assertion string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/"+tenant+"/oauth2/v2.0/token" ||
			r.FormValue("grant_type") != "client_credentials" || r.FormValue("client_id") != client ||
			r.FormValue("scope") != "https://storage.azure.com/.default" ||
			r.FormValue("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
			r.FormValue("client_assertion") != assertion {
			refuse(w, "invalid_client")
			return
		}
		t.answer(w, false)
	})
}

// AzureMetadata is the instance metadata service of a machine with a
// managed identity.
func AzureMetadata(t *Tokens) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metadata/identity/oauth2/token" || r.Header.Get("Metadata") != "true" || r.FormValue("resource") != "https://storage.azure.com" {
			refuse(w, "invalid_request")
			return
		}
		t.answer(w, true)
	})
}

// GoogleMetadata is the metadata server of a machine with a service
// account.
func GoogleMetadata(t *Tokens) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" || r.Header.Get("Metadata-Flavor") != "Google" {
			refuse(w, "invalid_request")
			return
		}
		t.answer(w, false)
	})
}

// GoogleToken is Google's token endpoint for the service account email with
// the key key.
func GoogleToken(t *Tokens, email string, key *rsa.PublicKey) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/token" || r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			refuse(w, "unsupported_grant_type")
			return
		}
		if err := checkAssertion(r.FormValue("assertion"), email, key); err != nil {
			refuse(w, "invalid_grant")
			return
		}
		t.answer(w, false)
	})
}

func checkAssertion(jwt, email string, key *rsa.PublicKey) error {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%d parts", len(parts))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return err
	}
	var header struct{ Alg, Typ string }
	var claims struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	for i, v := range []any{&header, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, v); err != nil {
			return err
		}
	}
	now := time.Now().Unix()
	if header.Alg != "RS256" || claims.Iss != email || claims.Scope != "https://www.googleapis.com/auth/devstorage.read_write" ||
		claims.Aud != "https://oauth2.googleapis.com/token" || claims.Iat > now || claims.Exp <= now || claims.Exp-claims.Iat > 3600 {
		return fmt.Errorf("claims %+v", claims)
	}
	return nil
}

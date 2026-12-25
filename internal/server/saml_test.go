package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/saml/samltest"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const samlKeyEnv = "STOWHOUSE_SERVER_TEST_SAML_KEY" //nolint:gosec // A variable's name.

// TestSAMLWiring: a node with one of ui.saml_providers alone reads the
// provider's metadata from the file and its request signing key from the
// environment, does not start without either, and signs in whom the provider
// vouches for, over HTTP, with signed requests.
func TestSAMLWiring(t *testing.T) {
	idp := samltest.NewIDP("https://idp.example.com/saml", "https://idp.example.com/sso")
	dir := t.TempDir()
	mdFile := filepath.Join(dir, "idp.xml")
	if err := os.WriteFile(mdFile, idp.Metadata(), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	w, store, ln := newWorld(t), testutil.NewStore(), listen(t)
	base := "http://" + ln.Addr().String()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\nui:\n  enabled: false\n  saml_providers:\n    - name: corp\n"+
		"      idp_entity_id: https://idp.example.com/saml\n      idp_metadata_file: "+mdFile+"\n"+
		"      request_signing_key_env: "+samlKeyEnv+"\n      admin_groups: [admins]\n")
	cfg.UI.Enabled, cfg.Server.BaseURL = true, base
	openMeta := func(context.Context, config.Metadata) (meta.Store, error) { return store, nil } //nolint:unparam // The signature of Options.OpenMeta.
	opts := func() Options {
		return Options{Config: cfg, OpenMeta: openMeta, Logger: newJSONLogger(&testutil.SyncBuffer{}), AuditOutput: &testutil.SyncBuffer{}}
	}
	for _, bad := range []string{"", "not a key", strings.Replace(keyPEM, "PRIVATE KEY", "CERTIFICATE", 2)} {
		t.Setenv(samlKeyEnv, bad)
		if _, err := New(t.Context(), opts()); err == nil || !strings.Contains(err.Error(), samlKeyEnv) || bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("New with the key %.20q: %v", bad, err)
		}
	}
	t.Setenv(samlKeyEnv, keyPEM)
	missing := *cfg
	missing.UI.SAMLProviders = []config.SAMLProvider{cfg.UI.SAMLProviders[0]}
	missing.UI.SAMLProviders[0].IDPMetadataFile = filepath.Join(dir, "missing.xml")
	o := opts()
	o.Config = &missing
	if _, err := New(t.Context(), o); err == nil || !strings.Contains(err.Error(), "idp_metadata_file") {
		t.Errorf("New without the metadata file: %v", err)
	}

	r := startOn(t, ln, Options{Config: cfg, OpenMeta: openMeta})
	md := send(t, http.MethodGet, base+"/ui/auth/saml/corp/metadata", "", nil)
	if md.code != http.StatusOK {
		t.Fatalf("metadata = %d", md.code)
	}
	resp := send(t, http.MethodGet, base+session.LoginPath+"?return=%2Fui%2Ftokens", "", nil)
	if resp.code != http.StatusFound || len(resp.cookies) != 1 {
		t.Fatalf("login = %d with %d cookies\n%s", resp.code, len(resp.cookies), r.logs.String())
	}
	req, err := samltest.ParseRequest(resp.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(req.Signed))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], req.Signature); err != nil {
		t.Fatalf("the request's signature: %v", err)
	}
	answer := idp.Signed(samltest.Spec{Audience: base + "/ui/auth/saml/corp/metadata", Recipient: base + "/ui/auth/saml/corp/acs",
		InResponseTo: req.ID, NameID: "ada@example.com", SignAssertion: true,
		Attributes: []samltest.Attribute{{Name: "groups", Values: []string{"admins", "secret-group"}}}})
	form := url.Values{"SAMLResponse": {samltest.Encode(answer)}, "RelayState": {req.RelayState}}.Encode()
	// The browser sends the form from the provider's page: another origin.
	hdr := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://idp.example.com"}
	got := send(t, http.MethodPost, base+"/ui/auth/saml/corp/acs", form, hdr, resp.cookies...)
	sc := respCookie(got, session.InsecureCookieName)
	if got.code != http.StatusSeeOther || got.header.Get("Location") != "/ui/tokens" || sc == nil {
		t.Fatalf("sign-in = %d to %q\n%s", got.code, got.header.Get("Location"), r.logs.String())
	}
	hr, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/ui/", nil)
	hr.AddCookie(sc)
	if id, err := r.srv.Sessions().Identify(hr); err != nil || id.Principal != "saml:corp:ada@example.com" || id.Role != oidc.RoleAdmin {
		t.Errorf("Identify = %+v, %v", id, err)
	}
	// The pages of the UI open with the session.
	if page := send(t, http.MethodGet, base+"/ui/tokens", "", nil, sc); page.code != http.StatusOK {
		t.Errorf("the page after sign-in = %d", page.code)
	}
	// The same form again signs nobody in.
	if again := send(t, http.MethodPost, base+"/ui/auth/saml/corp/acs", form, hdr, resp.cookies...); again.code != http.StatusBadRequest || respCookie(again, session.InsecureCookieName) != nil {
		t.Errorf("the form again = %d", again.code)
	}
	if !strings.Contains(r.audit.String(), "SAML sign-in (corp), role admin") {
		t.Errorf("not audited:\n%s", r.audit.String())
	}
	if !strings.Contains(r.logs.String(), accessLogMessage) {
		t.Error("no access log to look at")
	}
	for _, s := range []string{"secret-group", req.RelayState, samltest.Encode(answer)[:40], keyPEM[40:80]} {
		if strings.Contains(r.logs.String(), s) || strings.Contains(r.audit.String(), s) {
			t.Errorf("%q is in a log", s)
		}
	}
}

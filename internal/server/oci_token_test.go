package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	tokenTeam    = "stw_server_team_reader" //nolint:gosec // Test token.
	tokenDeleter = "stw_server_deleter"     //nolint:gosec // Test token.
	registryKey  = "registry-token-test-key-0123456789abcdef"
)

// registryAuthBlock is a closed node's tokens: writer reads and writes
// everything, deleter deletes as well, and team reads and writes
// images/team/** alone (limitTokens names the repository once it exists).
func registryAuthBlock() string {
	return "auth:\n  tokens:\n" +
		"    - {name: writer, sha256: " + auth.Hash(tokenWriter) + ", repositories: [\"*\"], scopes: [read, write]}\n" +
		"    - {name: deleter, sha256: " + auth.Hash(tokenDeleter) + ", repositories: [\"*\"], scopes: [read, write, delete]}\n" +
		"    - {name: team, sha256: " + auth.Hash(tokenTeam) + ", repositories: [\"*\"], scopes: [read, write], paths: [\"team/**\"]}\n"
}

// limitTokens grants deleter and team the repository images alone.
func limitTokens(cfg *config.Config) {
	for i := range cfg.Auth.Tokens {
		if tok := &cfg.Auth.Tokens[i]; tok.Name != "writer" {
			tok.Repositories = []string{"images"}
		}
	}
}

// registryNode boots a closed node with the oci repositories images and
// other (closed), pub (open to anonymous reads) and all (a group of
// images and pub that writes to images), with the token flow on and
// challenge as its challenge. edit may change the configuration before it
// is validated.
func registryNode(t *testing.T, challenge string, edit func(*config.Config)) (*running, *fakeStore) {
	t.Helper()
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", registryAuthBlock())
	all := config.Repository{Name: "all", Format: config.FormatOCI, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"images", "pub"}, WritableMember: "images"}}
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"), imagesRepo("other"), anonymous(imagesRepo("pub"), true), all)
	limitTokens(cfg)
	key := filepath.Join(t.TempDir(), "registry.key")
	if err := os.WriteFile(key, []byte(registryKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.OCI.TokenAuth.KeyFile, cfg.OCI.TokenAuth.Challenge = key, challenge
	if edit != nil {
		edit(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	return r, store
}

// ociClient speaks the token flow as docker and containerd do: a request
// without credentials first, and when it is answered 401 with a Bearer
// challenge, a token from the challenge's realm for its service and
// scope, with the client's credentials as Basic when it has any, and the
// request again with the token.
type ociClient struct {
	r *running
	// host is the Host the client addresses, "" for the node's own.
	host string
	// secret is the stowhouse token the client is logged in with, "" for
	// none.
	secret string
	// scope, when set, replaces the scope of the challenge in the token
	// request.
	scope string
	// challenge is the last Bearer challenge, token the last token and
	// tokenStatus the status of the last token request.
	challenge   map[string]string
	token       string
	tokenStatus int
}

var challengeParam = regexp.MustCompile(`(\w+)="([^"]*)"`)

// bearerChallenge returns the parameters of the Bearer challenge in h, nil
// without one.
func bearerChallenge(h http.Header) map[string]string {
	for _, v := range h.Values("WWW-Authenticate") {
		if rest, ok := strings.CutPrefix(v, "Bearer "); ok {
			out := map[string]string{}
			for _, m := range challengeParam.FindAllStringSubmatch(rest, -1) {
				out[m[1]] = m[2]
			}
			return out
		}
	}
	return nil
}

// raw sends one request to the node, with Host c.host.
func (c *ociClient) raw(t *testing.T, method, target, body string, hdr ...string) (int, http.Header, string) {
	t.Helper()
	if strings.HasPrefix(target, "/") {
		target = c.r.url + target
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if c.host != "" {
		// The realm of a challenge names the host; the connection still
		// goes to the node.
		req.Host = c.host
		u, _ := url.Parse(c.r.url)
		req.URL.Host = u.Host
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(b)
}

// fetchToken asks realm for a token for scope and returns the status and
// the token.
func (c *ociClient) fetchToken(t *testing.T, realm, service, scope string) (int, string) {
	t.Helper()
	q := url.Values{"service": {service}}
	if scope != "" {
		q["scope"] = strings.Fields(scope)
	}
	var hdr []string
	if c.secret != "" {
		hdr = basic(c.secret)
	}
	code, h, body := c.raw(t, http.MethodGet, realm+"?"+q.Encode(), "", hdr...)
	if code != http.StatusOK {
		return code, ""
	}
	var out struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		IssuedAt    string `json:"issued_at"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Token == "" || out.Token != out.AccessToken {
		t.Fatalf("token response %q: %v", body, err)
	}
	if _, err := time.Parse(time.RFC3339, out.IssuedAt); err != nil || out.ExpiresIn <= 0 || out.ExpiresIn > 300 {
		t.Errorf("token response times: %q", body)
	}
	if h.Get("Cache-Control") != "no-store" {
		t.Errorf("token response Cache-Control %q", h.Get("Cache-Control"))
	}
	return code, out.Token
}

// do sends a request as the client would: through the token flow when the
// node asks for it.
func (c *ociClient) do(t *testing.T, method, path, body string, hdr ...string) (int, http.Header, string) {
	t.Helper()
	code, h, out := c.raw(t, method, path, body, hdr...)
	c.challenge = bearerChallenge(h)
	if code != http.StatusUnauthorized || c.challenge == nil {
		return code, h, out
	}
	scope := c.challenge["scope"]
	if c.scope != "" {
		scope = c.scope
	}
	if c.tokenStatus, c.token = c.fetchToken(t, c.challenge["realm"], c.challenge["service"], scope); c.tokenStatus != http.StatusOK {
		return code, h, out
	}
	code, h, out = c.raw(t, method, path, body, append(hdr, "Authorization", "Bearer "+c.token)...)
	if again := bearerChallenge(h); again != nil {
		c.challenge = again
	}
	return code, h, out
}

// doFunc sends one request of a push.
type doFunc func(t *testing.T, method, path, body string, hdr ...string) (int, http.Header, string)

// pushImage pushes a one-layer image under image at tag through the token
// flow and returns the manifest and the layer's digest.
func (c *ociClient) pushImage(t *testing.T, image, tag, layer string) (manifest string, layerDigest blob.Digest) {
	t.Helper()
	return pushImageWith(t, c.do, image, tag, layer)
}

// pushImageWith pushes a one-layer image under image at tag with do: the
// config as one request, the layer through an upload session whose
// Location is followed as it was received, then the manifest.
func pushImageWith(t *testing.T, do doFunc, image, tag, layer string) (manifest string, layerDigest blob.Digest) {
	t.Helper()
	const cfg = `{"os":"linux"}`
	cfgDigest := blob.Sum([]byte(cfg))
	if code, _, body := do(t, http.MethodPost, image+"/blobs/uploads/?digest="+cfgDigest.String(), cfg); code != http.StatusCreated {
		t.Fatalf("push config to %s = %d %s", image, code, body)
	}
	code, h, body := do(t, http.MethodPost, image+"/blobs/uploads/", "")
	if code != http.StatusAccepted {
		t.Fatalf("open upload = %d %s", code, body)
	}
	loc := h.Get("Location")
	if !strings.HasPrefix(loc, image+"/blobs/uploads/") {
		t.Fatalf("upload Location %q is not below %s", loc, image)
	}
	layerDigest = blob.Sum([]byte(layer))
	if code, h, body = do(t, http.MethodPut, loc+"?digest="+layerDigest.String(), layer); code != http.StatusCreated {
		t.Fatalf("finish upload = %d %s", code, body)
	}
	if loc := h.Get("Location"); loc != image+"/blobs/"+layerDigest.String() {
		t.Errorf("blob Location %q is not below %s", loc, image)
	}
	manifest = fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},`+
		`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`, oci.MediaTypeImageManifest, cfgDigest, len(cfg), layerDigest, len(layer))
	code, h, body = do(t, http.MethodPut, image+"/manifests/"+tag, manifest, "Content-Type", oci.MediaTypeImageManifest)
	if code != http.StatusCreated {
		t.Fatalf("push manifest = %d %s", code, body)
	}
	if loc := h.Get("Location"); !strings.HasPrefix(loc, image+"/manifests/sha256:") {
		t.Errorf("manifest Location %q is not below %s", loc, image)
	}
	return manifest, layerDigest
}

// TestOCITokenFlow walks the whole flow over HTTP: the challenge, the
// token, a push and a pull with it, and the audit log naming the token
// the registry token was issued for.
func TestOCITokenFlow(t *testing.T) {
	r, _ := registryNode(t, config.OCIChallengeBearer, nil)
	host := strings.TrimPrefix(r.url, "http://")
	writer := &ociClient{r: r, secret: tokenWriter}
	const image = "/v2/images/team/app"

	// The challenge names the endpoint, the service and what the request
	// needs, and nothing asks for Basic.
	code, h, body := writer.raw(t, http.MethodGet, image+"/manifests/1.0", "")
	want := `Bearer realm="` + r.url + `/v2/token",service="` + host + `",scope="repository:images/team/app:pull"`
	if got := h.Values("WWW-Authenticate"); code != http.StatusUnauthorized || len(got) != 1 || got[0] != want || !strings.Contains(body, `"UNAUTHORIZED"`) {
		t.Fatalf("pull without credentials = %d %q %s\nwant %q", code, got, body, want)
	}
	code, h, _ = writer.raw(t, http.MethodPost, image+"/blobs/uploads/", "")
	if c := bearerChallenge(h); code != http.StatusUnauthorized || c["scope"] != "repository:images/team/app:pull,push" {
		t.Errorf("push without credentials = %d %v", code, c)
	}
	code, h, _ = writer.raw(t, http.MethodDelete, image+"/manifests/1.0", "")
	if c := bearerChallenge(h); code != http.StatusUnauthorized || c["scope"] != "repository:images/team/app:delete" {
		t.Errorf("delete without credentials = %d %v", code, c)
	}

	manifest, layer := writer.pushImage(t, image, "1.0", "layer bytes")
	if !strings.HasPrefix(writer.token, auth.RegistryTokenPrefix) || strings.Contains(writer.token, tokenWriter) {
		t.Fatalf("the push did not go through a registry token")
	}
	for path, want := range map[string]string{
		image + "/manifests/1.0":                   manifest,
		image + "/blobs/" + layer.String():         "layer bytes",
		image + "/tags/list":                       `"1.0"`,
		image + "/referrers/" + layer.String():     `"manifests"`,
		"/v2/all/team/app/manifests/1.0":           manifest,
		"/v2/all/team/app/blobs/" + layer.String(): "layer bytes",
	} {
		reader := &ociClient{r: r, secret: tokenTeam}
		if strings.HasPrefix(path, "/v2/all/") {
			// team is granted the member alone, not the group.
			reader.secret = tokenWriter
		}
		if code, _, body := reader.do(t, http.MethodGet, path, ""); code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("GET %s through the flow = %d %s", path, code, body)
		}
		if !strings.HasSuffix(reader.challenge["scope"], ":pull") {
			t.Errorf("GET %s asked for %q", path, reader.challenge["scope"])
		}
	}
	// A push through the group goes to its writable member.
	writer.pushImage(t, "/v2/all/team/via-group", "1", "group layer")
	if code, _, _ := writer.do(t, http.MethodGet, "/v2/images/team/via-group/manifests/1", ""); code != http.StatusOK {
		t.Errorf("pushed through the group, pulled from the member = %d", code)
	}
	// The audit log names the token, not the registry token.
	if log := r.audit.String(); !strings.Contains(log, `"principal":"writer"`) || strings.Contains(log, auth.RegistryTokenPrefix) {
		t.Errorf("audit log: %s", log)
	}
	// Basic works as it did, whatever the challenge says.
	if code, _, body := writer.raw(t, http.MethodGet, image+"/manifests/1.0", "", basic(tokenWriter)...); code != http.StatusOK || body != manifest {
		t.Errorf("pull with Basic = %d", code)
	}
	if code, _, _ := writer.raw(t, http.MethodGet, image+"/manifests/1.0", "", bearer(tokenWriter)...); code != http.StatusOK {
		t.Errorf("pull with the token itself as Bearer = %d", code)
	}
	// The OAuth2 form is not served: 404 sends a client to GET.
	if code, _, _ := writer.raw(t, http.MethodPost, "/v2/token", "grant_type=password", "Content-Type", "application/x-www-form-urlencoded"); code != http.StatusNotFound {
		t.Errorf("POST /v2/token = %d, want 404", code)
	}
}

// TestOCITokenLogin is `docker login` and what follows: GET /v2/ is
// challenged without a scope, bad credentials get no token, good ones
// get one that GET /v2/ accepts.
func TestOCITokenLogin(t *testing.T) {
	r, _ := registryNode(t, config.OCIChallengeBearer, nil)
	c := &ociClient{r: r, secret: tokenWriter}
	code, h, _ := c.raw(t, http.MethodGet, "/v2/", "")
	ch := bearerChallenge(h)
	if _, scoped := ch["scope"]; code != http.StatusUnauthorized || ch["realm"] != r.url+"/v2/token" || scoped {
		t.Fatalf("GET /v2/ = %d %v", code, h.Values("WWW-Authenticate"))
	}
	if code, _, _ := c.do(t, http.MethodGet, "/v2/", ""); code != http.StatusOK {
		t.Errorf("GET /v2/ after the flow = %d", code)
	}
	bad := &ociClient{r: r, secret: "stw_" + "not_a_token"}
	if code, _, _ := bad.do(t, http.MethodGet, "/v2/", ""); code != http.StatusUnauthorized || bad.tokenStatus != http.StatusUnauthorized {
		t.Errorf("bad credentials: GET /v2/ = %d, token endpoint = %d", code, bad.tokenStatus)
	}
	code, h, body := bad.raw(t, http.MethodGet, "/v2/token?service=x", "", basic("stw_not_a_token")...)
	if code != http.StatusUnauthorized || h.Get("WWW-Authenticate") != `Basic realm="stowhouse"` || !strings.Contains(body, "UNAUTHORIZED") {
		t.Errorf("token endpoint with bad credentials = %d %v %s", code, h.Values("WWW-Authenticate"), body)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("token endpoint X-Content-Type-Options = %q, want nosniff", got)
	}
	// Nobody's token does not log in to a registry with closed
	// repositories.
	anon := &ociClient{r: r}
	if code, _, _ := anon.do(t, http.MethodGet, "/v2/", ""); code != http.StatusUnauthorized || anon.tokenStatus != http.StatusOK {
		t.Errorf("anonymous: GET /v2/ = %d, token endpoint = %d", code, anon.tokenStatus)
	}
}

// TestOCITokenScopes: a registry token does what it was issued for and
// no more, and it is issued for no more than its parent may do.
func TestOCITokenScopes(t *testing.T) {
	r, store := registryNode(t, config.OCIChallengeBearer, nil)
	seedImage(t, r, store, "images", "team/app", "1.0")
	seedImage(t, r, store, "images", "team/base", "1.0")
	seedImage(t, r, store, "images", "secret/plans", "1.0")
	seedImage(t, r, store, "other", "team/app", "1.0")
	writer := &ociClient{r: r, secret: tokenWriter}
	if code, _, _ := writer.do(t, http.MethodGet, "/v2/images/team/app/manifests/1.0", ""); code != http.StatusOK {
		t.Fatalf("pull = %d", code)
	}
	pull := []string{"Authorization", "Bearer " + writer.token}

	// The pull token of one image: every other use is refused as one the
	// token was not issued for, with the scope to ask for.
	for name, c := range map[string]struct {
		method, path, scope string
	}{
		"push":             {http.MethodPost, "/v2/images/team/app/blobs/uploads/", "repository:images/team/app:pull,push"},
		"manifest push":    {http.MethodPut, "/v2/images/team/app/manifests/2.0", "repository:images/team/app:pull,push"},
		"delete":           {http.MethodDelete, "/v2/images/team/app/manifests/1.0", "repository:images/team/app:delete"},
		"another image":    {http.MethodGet, "/v2/images/team/base/manifests/1.0", "repository:images/team/base:pull"},
		"another repo":     {http.MethodGet, "/v2/other/team/app/manifests/1.0", "repository:other/team/app:pull"},
		"through a group":  {http.MethodGet, "/v2/all/team/app/manifests/1.0", "repository:all/team/app:pull"},
		"an upload status": {http.MethodGet, "/v2/images/team/app/blobs/uploads/abc", "repository:images/team/app:pull,push"},
		"the catalog":      {http.MethodGet, "/v2/_catalog", "registry:catalog:*"},
		"an odd method":    {http.MethodPatch, "/v2/images/team/app/manifests/1.0", "repository:images/team/app:pull,push"},
	} {
		code, h, body := writer.raw(t, c.method, c.path, "", pull...)
		ch := bearerChallenge(h)
		if code != http.StatusUnauthorized || ch["error"] != "insufficient_scope" || ch["scope"] != c.scope || !strings.Contains(body, "UNAUTHORIZED") {
			t.Errorf("%s = %d %v %s", name, code, h.Values("WWW-Authenticate"), body)
		}
	}
	// Nothing outside /v2/ takes it.
	for _, path := range []string{"/repository/npm/left-pad", "/api/v1/repositories"} {
		if code, _, _ := writer.raw(t, http.MethodGet, path, "", pull...); code == http.StatusOK {
			t.Errorf("GET %s with a registry token = %d", path, code)
		}
	}
	// A path that is no route is answered as the handler answers it.
	if code, _, body := writer.raw(t, http.MethodGet, "/v2/images/team/app/nothing", "", pull...); code != http.StatusNotFound || !strings.Contains(body, "NAME_UNKNOWN") {
		t.Errorf("no route = %d %s", code, body)
	}
	if code, _, _ := writer.raw(t, http.MethodGet, "/v2/nope/team/app/manifests/1", "", pull...); code != http.StatusNotFound {
		t.Errorf("no repository = %d", code)
	}

	// team reads and writes images/team/** alone: asking for more gets a
	// token for what it may do.
	team := &ociClient{r: r, secret: tokenTeam}
	for path, want := range map[string]int{
		"/v2/images/team/app/manifests/1.0":     200,
		"/v2/images/secret/plans/manifests/1.0": 401,
		"/v2/other/team/app/manifests/1.0":      401,
	} {
		team.scope = ""
		code, _, _ := team.do(t, http.MethodGet, path, "")
		if code != want || team.tokenStatus != http.StatusOK {
			t.Errorf("team GET %s = %d (token endpoint %d), want %d", path, code, team.tokenStatus, want)
		}
		if want == 401 && team.challenge["error"] != "insufficient_scope" {
			t.Errorf("team GET %s: %v", path, team.challenge)
		}
	}
	team.scope = "repository:images/team/app:pull,push,delete repository:images/secret/plans:* repository:other/team/app:pull,push registry:catalog:*"
	if code, _, _ := team.do(t, http.MethodDelete, "/v2/images/team/app/manifests/1.0", ""); code != http.StatusUnauthorized || team.challenge["error"] != "insufficient_scope" {
		t.Errorf("team delete = %d %v: the token was issued for a delete its parent may not do", code, team.challenge)
	}
	wide := []string{"Authorization", "Bearer " + team.token}
	for path, want := range map[string]int{
		"/v2/images/team/app/manifests/1.0":     200,
		"/v2/images/secret/plans/manifests/1.0": 401,
		"/v2/other/team/app/manifests/1.0":      401,
	} {
		if code, _, _ := team.raw(t, http.MethodGet, path, "", wide...); code != want {
			t.Errorf("team's widest token: GET %s = %d, want %d", path, code, want)
		}
	}
	if code, _, _ := team.raw(t, http.MethodPost, "/v2/images/team/app/blobs/uploads/", "", wide...); code != http.StatusAccepted {
		t.Errorf("team's widest token: push = %d", code)
	}
	// The catalog lists what the parent may read.
	code, _, body := team.raw(t, http.MethodGet, "/v2/_catalog", "", wide...)
	if code != http.StatusOK || !strings.Contains(body, `"images/team/app"`) || strings.Contains(body, "secret") || strings.Contains(body, "other/") {
		t.Errorf("team's catalog = %d %s", code, body)
	}

	// A delete with a token issued for it, by a parent that may.
	del := &ociClient{r: r, secret: tokenDeleter}
	if code, _, body := del.do(t, http.MethodDelete, "/v2/images/team/base/manifests/1.0", ""); code != http.StatusAccepted {
		t.Errorf("delete through the flow = %d %s", code, body)
	}
	// More scopes than one request may name.
	many := strings.Repeat("repository:images/team/app:pull ", maxOCIScopes+1)
	if code, _ := (&ociClient{r: r, secret: tokenWriter}).fetchToken(t, r.url+"/v2/token", "x", many); code != http.StatusBadRequest {
		t.Errorf("%d scopes = %d, want 400", maxOCIScopes+1, code)
	}
}

// signRegistryToken signs claims as the node does, for the tests that need
// a token the endpoint would not issue.
func signRegistryToken(claims string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(claims))
	m := hmac.New(sha256.New, []byte(registryKey))
	m.Write([]byte("stowhouse registry token v1\n" + payload))
	return auth.RegistryTokenPrefix + payload + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// TestOCITokenRefused: an expired, a changed and a foreign token are
// answered as invalid, with a challenge to get another; and a token
// stops with the token it was issued for.
func TestOCITokenRefused(t *testing.T) {
	r, store := registryNode(t, config.OCIChallengeBearer, nil)
	seedImage(t, r, store, "images", "team/app", "1.0")
	const path = "/v2/images/team/app/manifests/1.0"
	c := &ociClient{r: r, secret: tokenWriter}
	if code, _, _ := c.do(t, http.MethodGet, path, ""); code != http.StatusOK {
		t.Fatalf("pull = %d", code)
	}
	now := time.Now().Unix()
	access := `"a":[{"r":"images","n":"team/app","l":true}]`
	parent := `"k":"t","p":"writer","h":"` + auth.Hash(tokenWriter) + `"`
	good := signRegistryToken(fmt.Sprintf(`{"v":1,%s,"iat":%d,"exp":%d,%s,"jti":"t1"}`, parent, now, now+60, access))
	if code, _, body := c.raw(t, http.MethodGet, path, "", bearer(good)...); code != http.StatusOK {
		t.Fatalf("a token signed by the test = %d %s: the cases below prove nothing", code, body)
	}
	changed := []byte(c.token)
	changed[len(auth.RegistryTokenPrefix)+5] ^= 1
	for name, tok := range map[string]string{
		"expired":          signRegistryToken(fmt.Sprintf(`{"v":1,%s,"iat":%d,"exp":%d,%s,"jti":"t2"}`, parent, now-600, now-300, access)),
		"changed":          string(changed),
		"cut":              c.token[:len(c.token)-3],
		"too long-lived":   signRegistryToken(fmt.Sprintf(`{"v":1,%s,"iat":%d,"exp":%d,%s,"jti":"t3"}`, parent, now, now+86400, access)),
		"from the future":  signRegistryToken(fmt.Sprintf(`{"v":1,%s,"iat":%d,"exp":%d,%s,"jti":"t4"}`, parent, now+3000, now+3060, access)),
		"another version":  signRegistryToken(fmt.Sprintf(`{"v":2,%s,"iat":%d,"exp":%d,%s,"jti":"t5"}`, parent, now, now+60, access)),
		"an unknown field": signRegistryToken(fmt.Sprintf(`{"v":1,%s,"iat":%d,"exp":%d,%s,"jti":"t6","admin":true}`, parent, now, now+60, access)),
		"another name":     signRegistryToken(fmt.Sprintf(`{"v":1,"k":"t","p":"deleter","h":%q,"iat":%d,"exp":%d,%s,"jti":"t7"}`, auth.Hash(tokenWriter), now, now+60, access)),
		"no such parent":   signRegistryToken(fmt.Sprintf(`{"v":1,"k":"t","p":"writer","h":%q,"iat":%d,"exp":%d,%s,"jti":"t8"}`, auth.Hash("stw_gone"), now, now+60, access)),
		"no kind":          signRegistryToken(fmt.Sprintf(`{"v":1,"k":"x","p":"writer","iat":%d,"exp":%d,%s,"jti":"t9"}`, now, now+60, access)),
		"nobody, named":    signRegistryToken(fmt.Sprintf(`{"v":1,"k":"a","p":"writer","iat":%d,"exp":%d,%s,"jti":"t10"}`, now, now+60, access)),
	} {
		code, h, body := c.raw(t, http.MethodGet, path, "", bearer(tok)...)
		ch := bearerChallenge(h)
		if code != http.StatusUnauthorized || ch["error"] != "invalid_token" || ch["scope"] != "repository:images/team/app:pull" || !strings.Contains(body, "UNAUTHORIZED") {
			t.Errorf("%s = %d %v %s", name, code, h.Values("WWW-Authenticate"), body)
		}
	}
	// Nobody's token reads a closed repository no more than nobody does,
	// whatever it says it was issued for.
	nobody := signRegistryToken(fmt.Sprintf(`{"v":1,"k":"a","iat":%d,"exp":%d,%s,"jti":"t11"}`, now, now+60, access))
	if code, _, _ := c.raw(t, http.MethodGet, path, "", bearer(nobody)...); code != http.StatusUnauthorized {
		t.Errorf("nobody's token on a closed repository = %d", code)
	}

	// A robot token's registry token ends when the robot is revoked.
	const robot = "stw_server_registry_robot" //nolint:gosec // Test token.
	if _, err := store.CreateRobotToken(t.Context(), meta.RobotToken{Name: "ci-bot", SHA256: auth.Hash(robot),
		Repositories: []string{"images"}, Scopes: []string{"read"}, CreatedAt: time.Now(), CreatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := r.srv.authn.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
	bot := &ociClient{r: r, secret: robot}
	if code, _, _ := bot.do(t, http.MethodGet, path, ""); code != http.StatusOK {
		t.Fatalf("the robot's pull = %d", code)
	}
	held := bearer(bot.token)
	if code, _, _ := bot.raw(t, http.MethodGet, path, "", held...); code != http.StatusOK {
		t.Fatalf("the robot's registry token = %d", code)
	}
	r.srv.authn.ForgetRobotToken(auth.Hash(robot))
	code, h, _ := bot.raw(t, http.MethodGet, path, "", held...)
	if ch := bearerChallenge(h); code != http.StatusUnauthorized || ch["error"] != "invalid_token" {
		t.Errorf("after the revoke = %d %v", code, h.Values("WWW-Authenticate"))
	}
	if code, _, _ := bot.do(t, http.MethodGet, path, ""); code != http.StatusUnauthorized || bot.tokenStatus != http.StatusUnauthorized {
		t.Errorf("the revoked robot asks again: %d, token endpoint %d", code, bot.tokenStatus)
	}
}

// TestOCITokenAnonymous: without credentials the flow gives a token that
// pulls from a repository open to anonymous reads, alone and through a
// group, and from no other.
func TestOCITokenAnonymous(t *testing.T) {
	r, store := registryNode(t, config.OCIChallengeBearer, func(c *config.Config) {
		c.Repositories = append(c.Repositories, config.Repository{Name: "open", Format: config.FormatOCI, Type: config.TypeGroup,
			AnonymousRead: new(true), Group: &config.Group{Members: []string{"pub"}}})
	})
	seedImage(t, r, store, "pub", "lib/tool", "1.0")
	seedImage(t, r, store, "images", "team/app", "1.0")
	anon := &ociClient{r: r}
	for path, want := range map[string]int{
		"/v2/pub/lib/tool/manifests/1.0":    200,
		"/v2/open/lib/tool/manifests/1.0":   200,
		"/v2/images/team/app/manifests/1.0": 401,
		// A group with a closed member is closed.
		"/v2/all/lib/tool/manifests/1.0": 401,
	} {
		// An open repository does not challenge, so the token is asked for
		// as a client that was challenged elsewhere on the host asks.
		name := strings.TrimSuffix(strings.TrimPrefix(path, "/v2/"), "/manifests/1.0")
		code, tok := anon.fetchToken(t, r.url+"/v2/token", "x", "repository:"+name+":pull")
		if code != http.StatusOK {
			t.Fatalf("token endpoint without credentials = %d", code)
		}
		if code, _, _ := anon.raw(t, http.MethodGet, path, "", bearer(tok)...); code != want {
			t.Errorf("GET %s with nobody's token = %d, want %d", path, code, want)
		}
		if code, _, _ := anon.do(t, http.MethodGet, path, ""); code != want {
			t.Errorf("GET %s without credentials, through the flow = %d, want %d", path, code, want)
		}
	}
	// It is open without the flow too, as before.
	if code, _, _ := anon.raw(t, http.MethodGet, "/v2/pub/lib/tool/manifests/1.0", ""); code != http.StatusOK {
		t.Errorf("anonymous GET without a token = %d", code)
	}
	// Nobody pushes, with any scope asked for.
	anon.scope = "repository:pub/lib/tool:pull,push,delete"
	if code, _, _ := anon.do(t, http.MethodPost, "/v2/pub/lib/tool/blobs/uploads/", ""); code != http.StatusUnauthorized || anon.challenge["error"] != "insufficient_scope" {
		t.Errorf("anonymous push = %d %v", code, anon.challenge)
	}
}

// TestOCITokenMount: a cross-repository mount needs pull on the source as
// well as push on the target; without it the blob is not mounted and an
// upload session opens, as for a source the principal may not read.
func TestOCITokenMount(t *testing.T) {
	r, _ := registryNode(t, config.OCIChallengeBearer, nil)
	writer := &ociClient{r: r, secret: tokenWriter}
	_, layer := writer.pushImage(t, "/v2/other/team/base", "1.0", "shared layer")
	mount := "/v2/images/team/app/blobs/uploads/?mount=" + layer.String() + "&from=other/team/base"

	// The challenge asks for both.
	code, h, _ := writer.raw(t, http.MethodPost, mount, "")
	if ch := bearerChallenge(h); code != http.StatusUnauthorized || ch["scope"] != "repository:images/team/app:pull,push repository:other/team/base:pull" {
		t.Fatalf("mount without credentials = %d %v", code, h.Values("WWW-Authenticate"))
	}
	// With the target's scope alone: a session, not a mount.
	writer.scope = "repository:images/team/app:pull,push"
	code, h, body := writer.do(t, http.MethodPost, mount, "")
	if code != http.StatusAccepted || !strings.Contains(h.Get("Location"), "/blobs/uploads/") {
		t.Fatalf("mount with the target's scope alone = %d %s", code, body)
	}
	if code, _, _ := writer.raw(t, http.MethodHead, "/v2/images/team/app/blobs/"+layer.String(), "", basic(tokenWriter)...); code != http.StatusNotFound {
		t.Errorf("the blob was mounted without pull on its source: HEAD = %d", code)
	}
	// With both: mounted.
	writer.scope = ""
	code, h, body = writer.do(t, http.MethodPost, mount, "")
	if code != http.StatusCreated || !strings.HasSuffix(h.Get("Location"), "/v2/images/team/app/blobs/"+layer.String()) {
		t.Fatalf("mount with both scopes = %d %v %s", code, h, body)
	}
	// team may not read other: its token is issued without that scope, so
	// the mount is a session.
	team := &ociClient{r: r, secret: tokenTeam}
	mount = "/v2/images/team/mine/blobs/uploads/?mount=" + layer.String() + "&from=other/team/base"
	if code, _, body := team.do(t, http.MethodPost, mount, ""); code != http.StatusAccepted {
		t.Errorf("team's mount from a repository it may not read = %d %s", code, body)
	}
}

// TestOCIChallengeModes: with the default challenge a node with a key
// asks for Basic as before and takes registry tokens all the same; with
// both, the Bearer challenge comes first and Basic after it.
func TestOCIChallengeModes(t *testing.T) {
	for _, mode := range []string{config.OCIChallengeBasic, config.OCIChallengeBoth} {
		t.Run(mode, func(t *testing.T) {
			r, store := registryNode(t, mode, nil)
			seedImage(t, r, store, "images", "team/app", "1.0")
			seedImage(t, r, store, "pub", "lib/tool", "1.0")
			const path = "/v2/images/team/app/manifests/1.0"
			c := &ociClient{r: r, secret: tokenWriter}
			// The catalog answers nobody with what nobody may read, and
			// the challenge.
			for p, want := range map[string]int{path: 401, "/v2/": 401, "/v2/_catalog": 200} {
				code, h, _ := c.raw(t, http.MethodGet, p, "")
				got := h.Values("WWW-Authenticate")
				switch {
				case code != want:
					t.Errorf("GET %s = %d", p, code)
				case mode == config.OCIChallengeBasic && (len(got) != 1 || got[0] != `Basic realm="stowhouse"`):
					t.Errorf("GET %s challenges %q", p, got)
				case mode == config.OCIChallengeBoth && (len(got) != 2 || !strings.HasPrefix(got[0], `Bearer realm="`+r.url+`/v2/token"`) || got[1] != `Basic realm="stowhouse"`):
					t.Errorf("GET %s challenges %q", p, got)
				}
			}
			code, tok := c.fetchToken(t, r.url+"/v2/token", "x", "repository:images/team/app:pull")
			if code != http.StatusOK {
				t.Fatalf("token endpoint = %d", code)
			}
			if code, _, _ := c.raw(t, http.MethodGet, path, "", bearer(tok)...); code != http.StatusOK {
				t.Errorf("pull with a registry token = %d", code)
			}
			// A client that presented a registry token is told how to get
			// another, whatever the mode.
			code, h, _ := c.raw(t, http.MethodPost, "/v2/images/team/app/blobs/uploads/", "", bearer(tok)...)
			if ch := bearerChallenge(h); code != http.StatusUnauthorized || ch["error"] != "insufficient_scope" {
				t.Errorf("push with a pull token = %d %q", code, h.Values("WWW-Authenticate"))
			}
			if code, _, _ := c.raw(t, http.MethodGet, path, "", basic(tokenWriter)...); code != http.StatusOK {
				t.Errorf("pull with Basic = %d", code)
			}
		})
	}
	// Without a key there is no endpoint and no token is taken.
	w := newWorld(t)
	cfg := w.configWith(t, "public", registryAuthBlock())
	cfg.Repositories = append(cfg.Repositories, imagesRepo("images"))
	limitTokens(cfg)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	c := &ociClient{r: r}
	if code, _, _ := c.raw(t, http.MethodGet, "/v2/token", "", basic(tokenWriter)...); code != http.StatusNotFound {
		t.Errorf("GET /v2/token without a key = %d", code)
	}
	now := time.Now().Unix()
	tok := signRegistryToken(fmt.Sprintf(`{"v":1,"k":"t","p":"writer","h":%q,"iat":%d,"exp":%d,"jti":"x"}`, auth.Hash(tokenWriter), now, now+60))
	code, h, _ := c.raw(t, http.MethodGet, "/v2/", "", bearer(tok)...)
	if got := h.Values("WWW-Authenticate"); code != http.StatusUnauthorized || len(got) != 1 || got[0] != `Basic realm="stowhouse"` {
		t.Errorf("a registry token without a key = %d %q", code, got)
	}
}

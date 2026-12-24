package upstream

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	cloudBase  = "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com"
	cloudAPI   = "https://api.ecr.eu-west-1.amazonaws.com/"
	cloudLayer = "https://prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com/layer?X-Amz-Signature=presigned"
)

// fakeCloud answers for an ECR registry, its API and its layer bucket, by
// absolute URL, and keeps the Authorization each URL was sent.
type fakeCloud struct {
	mu     sync.Mutex
	clock  *clock
	issued int
	// apiStatus is the API's status; accept the password the registry
	// takes; realm, when set, is a bearer realm offered instead of Basic.
	apiStatus     int
	accept, realm string
	sent          map[string][]string
}

func basicAuth(password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("AWS:"+password))
}

func (f *fakeCloud) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, authz := r.URL.String(), r.Header.Get("Authorization")
	f.sent[u] = append(f.sent[u], authz)
	resp := &http.Response{Request: r, StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	body := func(s string) { resp.Body, resp.ContentLength = io.NopCloser(strings.NewReader(s)), int64(len(s)) }
	switch {
	case u == cloudAPI:
		resp.StatusCode = f.apiStatus
		if f.apiStatus == http.StatusOK {
			f.issued++
			body(fmt.Sprintf(`{"authorizationData":[{"authorizationToken":%q,"expiresAt":%d}]}`,
				base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "AWS:pw%d", f.issued)), f.clock.Now().Add(12*time.Hour).Unix()))
		}
	case u == cloudLayer:
		body(tarball)
	case strings.HasPrefix(u, cloudBase+"/token"):
		if authz != basicAuth(f.accept) {
			resp.StatusCode = http.StatusUnauthorized
			break
		}
		body(`{"token":"registry-token","expires_in":300}`)
	case authz == "Bearer registry-token":
		body(`{"tags":["1"]}`)
	case !strings.HasPrefix(u, cloudBase+"/"):
		return nil, errors.New("no such host")
	case authz != basicAuth(f.accept) || f.realm != "":
		resp.StatusCode = http.StatusUnauthorized
		resp.Header.Set("WWW-Authenticate", `Basic realm="`+cloudBase+`/",service="ecr.amazonaws.com"`)
		if f.realm != "" {
			resp.Header.Set("WWW-Authenticate", `Bearer realm="`+f.realm+`",service="x",scope="repository:a:pull"`)
		}
	case strings.Contains(u, "/blobs/"):
		resp.StatusCode = http.StatusTemporaryRedirect
		resp.Header.Set("Location", cloudLayer)
	default:
		body(`{"tags":["1"]}`)
	}
	return resp, nil
}

func (f *fakeCloud) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeCloud) sentTo(prefix string) (out []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for u, a := range f.sent {
		if strings.HasPrefix(u, prefix) {
			out = append(out, a...)
		}
	}
	return out
}

func cloudOptions(t *testing.T, f *fakeCloud, mutate func(*config.Upstream)) Options {
	t.Helper()
	blobs, err := blob.NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })
	cfg := testConfig()
	cfg.URL = cloudBase
	cfg.ArtifactHosts = []string{"prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com"}
	cfg.Credentials = &config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{Source: config.S3CredentialsEnv}}
	if mutate != nil {
		mutate(&cfg)
	}
	return Options{Repo: "ecr", Config: cfg, Blobs: blobs, Meta: newFakeMeta(), HTTPClient: &http.Client{Transport: f}, Now: f.clock.Now,
		Getenv: func(k string) string {
			return map[string]string{"AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": "SECRETKEY"}[k]
		}}
}

func newFakeCloud() *fakeCloud {
	return &fakeCloud{clock: &clock{t: t0}, apiStatus: http.StatusOK, accept: "pw1", sent: map[string][]string{}}
}

func fetchDoc(c *Client, key string) error {
	doc, err := c.Document(context.Background(), DocumentRequest{Key: key, URL: "/v2/" + key + "/tags/list"})
	if err == nil {
		_ = doc.Body.Close()
	}
	return err
}

// TestCloudCredentials: the credential of the server's cloud identity goes
// to the registry as Basic, never along the redirect of a layer, is fetched
// once, and is replaced before it expires and after a refusal.
func TestCloudCredentials(t *testing.T) {
	f := newFakeCloud()
	c, err := New(cloudOptions(t, f, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := fetchDoc(c, "a"); err != nil {
		t.Fatal(err)
	}
	d := blob.Sum([]byte(tarball))
	a, err := c.Artifact(context.Background(), ArtifactRequest{URL: "/v2/a/blobs/" + d.String(), Expect: d,
		Key: meta.ArtifactKey{Filename: "blob", Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "a", Version: d.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Body.Close()
	if got := f.sentTo("https://prod-"); len(got) != 1 || got[0] != "" {
		t.Errorf("the layer bucket was sent Authorization %q", got)
	}
	for _, got := range f.sentTo(cloudBase) {
		if got != basicAuth("pw1") {
			t.Errorf("the registry was sent %q", got)
		}
	}
	if f.issued != 1 {
		t.Errorf("%d tokens were issued", f.issued)
	}

	f.clock.Advance(11*time.Hour + 56*time.Minute)
	f.set(func() { f.accept = "pw2" })
	if err := fetchDoc(c, "b"); err != nil || f.issued != 2 {
		t.Errorf("near the expiry: %v, %d tokens issued", err, f.issued)
	}

	// The registry stops taking the token before its time: that request is
	// refused, and the next one has a new token.
	f.clock.Advance(time.Hour)
	f.set(func() { f.accept = "pw3" })
	var se *StatusError
	if err := fetchDoc(c, "c"); !errors.As(err, &se) || se.Code != http.StatusUnauthorized {
		t.Errorf("a refused token: err = %v", err)
	}
	if err := fetchDoc(c, "d"); err != nil || f.issued != 3 {
		t.Errorf("after a refusal: %v, %d tokens issued", err, f.issued)
	}
}

// TestCloudCredentialsUnavailable: with no credential to be had the
// upstream is unavailable, so cached documents are served stale, nothing
// is sent to the registry without credentials, and no error holds a key.
func TestCloudCredentialsUnavailable(t *testing.T) {
	f := newFakeCloud()
	c, err := New(cloudOptions(t, f, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := fetchDoc(c, "a"); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(12*time.Hour - 30*time.Minute)
	if err := fetchDoc(c, "a"); err != nil { // cached again, near the token's end
		t.Fatal(err)
	}
	f.clock.Advance(40 * time.Minute)
	f.set(func() { f.apiStatus = http.StatusBadRequest; f.sent = map[string][]string{} })
	doc, err := c.Document(context.Background(), DocumentRequest{Key: "a", URL: "/v2/a/tags/list"})
	if err != nil || !doc.Stale {
		t.Fatalf("cached document = %+v, %v, want it stale", doc, err)
	}
	_ = doc.Body.Close()
	err = fetchDoc(c, "b")
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "ecr credentials: GetAuthorizationToken: status 400") || strings.Contains(err.Error(), "SECRETKEY") {
		t.Errorf("err = %v", err)
	}
	if got := f.sentTo(cloudBase); len(got) != 0 {
		t.Errorf("the registry was sent requests with %q", got)
	}
}

// TestCloudCredentialsBearer: a registry that issues bearer tokens, as
// Artifact Registry and ACR do, gets the credential at its token realm, and
// one refused there is replaced.
func TestCloudCredentialsBearer(t *testing.T) {
	f := newFakeCloud()
	f.realm = cloudBase + "/token"
	c, err := New(cloudOptions(t, f, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := fetchDoc(c, "a"); err != nil {
		t.Fatal(err)
	}
	if got := f.sentTo(cloudBase + "/token"); len(got) != 1 || got[0] != basicAuth("pw1") {
		t.Errorf("the realm was sent %q", got)
	}
	f.clock.Advance(time.Hour)
	f.set(func() { f.accept = "pw2" })
	if err := fetchDoc(c, "b"); err == nil {
		t.Error("a refused credential fetched a document")
	}
	if err := fetchDoc(c, "c"); err != nil || f.issued != 2 {
		t.Errorf("after a refusal at the realm: %v, %d credentials issued", err, f.issued)
	}
}

// TestCloudCredentialsRealm: a challenge naming a realm off the registry's
// origin gets neither a request nor the credential.
func TestCloudCredentialsRealm(t *testing.T) {
	f := newFakeCloud()
	f.accept, f.realm = "none", "https://evil.example/token"
	c, err := New(cloudOptions(t, f, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := fetchDoc(c, "a"); !errors.Is(err, ErrURLRefused) {
		t.Errorf("err = %v, want ErrURLRefused", err)
	}
	if got := f.sentTo("https://evil.example"); len(got) != 0 {
		t.Errorf("the realm was asked with %q", got)
	}
}

func TestCloudCredentialsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*config.Upstream)
		want   string
	}{
		"another host": {func(u *config.Upstream) { u.URL = "https://registry.example" }, "is not an Amazon ECR"},
		"lookalike":    {func(u *config.Upstream) { u.URL = cloudBase + ".evil.example" }, "is not an Amazon ECR"},
		"realm hosts":  {func(u *config.Upstream) { u.TokenRealmHosts = []string{"auth.example"} }, "token_realm_hosts"},
	} {
		if _, err := New(cloudOptions(t, newFakeCloud(), tc.mutate)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
	rc := config.RuntimeRepositories{Enabled: true, CredentialEnv: []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}}
	creds := &config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{Source: config.S3CredentialsEnv}}
	if err := CheckRuntimeCredentials(rc, creds, func(string) string { return "x" }, ""); err == nil || !strings.Contains(err.Error(), "cloud identity") {
		t.Errorf("CheckRuntimeCredentials = %v", err)
	}
}

// TestCloudCredentialsNetwork: the requests for a registry's credential
// take the repository's own way out (ADR 0076), its proxy and its CA
// bundle, like those to the registry and to the layer bucket. The client
// certificate stays with the registry and the credential off the bucket.
func TestCloudCredentialsNetwork(t *testing.T) {
	host := func(u string) string { return strings.SplitN(u, "/", 4)[2] }
	layer := func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "" {
			t.Errorf("the layer bucket was sent Authorization %q", a)
		}
		_, _ = io.WriteString(w, tarball)
	}
	n := newTLSNet(t, false, map[string]http.HandlerFunc{
		host(cloudAPI): func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":%q,"expiresAt":%d}]}`,
				base64.StdEncoding.EncodeToString([]byte("AWS:pw1")), time.Now().Add(12*time.Hour).Unix())
		},
		host(cloudBase): func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Header.Get("Authorization") != basicAuth("pw1"):
				w.Header().Set("WWW-Authenticate", `Basic realm="ecr"`)
				w.WriteHeader(http.StatusUnauthorized)
			case strings.Contains(r.URL.Path, "/blobs/"):
				http.Redirect(w, r, cloudLayer, http.StatusTemporaryRedirect)
			default:
				_, _ = io.WriteString(w, `{"tags":["1"]}`)
			}
		},
		host(cloudLayer): layer,
	})
	n.user, n.pass = "robot", "s3cret-pw"
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	n.ca.writeClient("client-1", cert, key)
	env := map[string]string{"PU": n.user, "PP": n.pass, "AWS_ACCESS_KEY_ID": "AKID", "AWS_SECRET_ACCESS_KEY": "SECRETKEY"}
	c, err := newNetClient(t, noProxy(), env, func(u *config.Upstream) {
		u.URL, u.ArtifactHosts = cloudBase, []string{host(cloudLayer)}
		u.Credentials = &config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{Source: config.S3CredentialsEnv}}
		u.ProxyURL, u.ProxyUsernameEnv, u.ProxyPasswordEnv = n.url(), "PU", "PP"
		u.CAFile, u.ClientCertFile, u.ClientKeyFile = n.caFile(), cert, key
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fetchDoc(c.Client, "a"); err != nil {
		t.Fatal(err)
	}
	d := blob.Sum([]byte(tarball))
	a, err := c.Artifact(t.Context(), ArtifactRequest{URL: "/v2/a/blobs/" + d.String(), Expect: d,
		Key: meta.ArtifactKey{Filename: "blob", Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "a", Version: d.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Body.Close()

	want := []string{
		host(cloudAPI) + " / - HTTP/2.0", host(cloudBase) + " /v2/a/tags/list client-1 HTTP/2.0",
		host(cloudBase) + " /v2/a/blobs/" + d.String() + " client-1 HTTP/2.0", host(cloudLayer) + " /layer - HTTP/2.0",
	}
	if got := n.requests(); !slices.Equal(got, want) {
		t.Errorf("requests =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.connects) != 3 || len(n.leaked) > 0 {
		t.Errorf("the proxy was asked for %v; its credentials reached %v", n.connects, n.leaked)
	}
}

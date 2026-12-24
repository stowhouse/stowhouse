//go:build e2e

package e2e

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	ecrHost   = "123456789012.dkr.ecr.eu-west-1.amazonaws.com"
	ecrAPI    = "api.ecr.eu-west-1.amazonaws.com"
	ecrSTS    = "sts.eu-west-1.amazonaws.com"
	ecrLayers = "prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com"
)

// ociECRConfig is a node with a proxy of an Amazon ECR registry, using the
// role of the pod it runs in. %[1]s is the token's sha256; the doubled
// verbs are boot's.
const ociECRConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: ecr
    format: oci
    type: proxy
    upstream:
      url: https://` + ecrHost + `
      metadata_ttl: 1s
      credentials: {aws_ecr: {source: web-identity}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[1]s, repositories: ["*"], scopes: [read]}
`

// fakeAWS is the part of AWS an ECR pull touches: STS, the ECR API, a
// registry taking only the password the API issued, and the layer bucket
// it redirects blobs to. The images are a fake registry's.
type fakeAWS struct {
	images *url.URL
	mu     sync.Mutex
	calls  map[string]int      // requests by host
	auth   map[string][]string // the Authorization headers by host
	ecrPw  string
	token  string // the web identity token expected
	bad    []string
}

func (f *fakeAWS) record(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[r.Host]++
	f.auth[r.Host] = append(f.auth[r.Host], r.Header.Get("Authorization"))
}

func (f *fakeAWS) wrong(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bad = append(f.bad, fmt.Sprintf(format, args...))
}

func (f *fakeAWS) hosts() map[string]http.Handler {
	images := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(f.images); r.Out.Header.Del("Authorization") },
		ModifyResponse: func(r *http.Response) error {
			if p, ok := strings.CutPrefix(r.Header.Get("Location"), "/cdn/"); ok {
				r.Header.Set("Location", "https://"+ecrLayers+"/cdn/"+p+"?X-Amz-Signature=presigned")
			}
			return nil
		},
	}
	handle := func(h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.record(r); h(w, r) })
	}
	return map[string]http.Handler{
		ecrSTS: handle(func(w http.ResponseWriter, r *http.Request) {
			if r.FormValue("WebIdentityToken") != f.token || r.FormValue("RoleArn") != "arn:aws:iam::123456789012:role/pull" { //nolint:gosec // Test fake.
				f.wrong("sts was sent %v", r.Form)
			}
			_, _ = fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAFAKE</AccessKeyId>`+
				`<SecretAccessKey>sts-secret-key</SecretAccessKey><SessionToken>sts-session-token</SessionToken><Expiration>%s</Expiration>`+
				`</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		}),
		ecrAPI: handle(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ASIAFAKE/") || r.Header.Get("X-Amz-Security-Token") != "sts-session-token" ||
				r.Header.Get("X-Amz-Target") != "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken" {
				f.wrong("the ECR API was sent %v", r.Header)
			}
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":%q,"expiresAt":%d.5,"proxyEndpoint":"https://%s"}]}`,
				base64.StdEncoding.EncodeToString([]byte("AWS:"+f.ecrPw)), time.Now().Add(12*time.Hour).Unix(), ecrHost)
		}),
		ecrHost: handle(func(w http.ResponseWriter, r *http.Request) {
			if u, p, _ := r.BasicAuth(); u != "AWS" || p != f.ecrPw {
				w.Header().Set("WWW-Authenticate", `Basic realm="https://`+ecrHost+`/",service="ecr.amazonaws.com"`)
				http.Error(w, "Not Authorized", http.StatusUnauthorized)
				return
			}
			images.ServeHTTP(w, r)
		}),
		ecrLayers: handle(func(w http.ResponseWriter, r *http.Request) {
			// S3 refuses a presigned request that has an Authorization too.
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "Only one auth mechanism allowed", http.StatusBadRequest)
				return
			}
			images.ServeHTTP(w, r)
		}),
	}
}

// TestOCIProxyECR pulls an image with crane through a proxy of a fake ECR
// registry, authenticated with the node's web identity. Like
// TestGenericProxy it is not parallel: the node takes its proxy, its CA
// and the AWS variables from the environment.
func TestOCIProxyECR(t *testing.T) {
	if os.Getenv(dsnEnv) == "" {
		t.Skipf("%s unset: the node must be a process of its own, to take HTTPS_PROXY and SSL_CERT_FILE", dsnEnv)
	}
	crane := testutil.LookClient(t, "crane")
	reg := fakeupstream.NewOCI(t)
	reg.RequireAuth(false)
	img := reg.AddImage(t, "team/app", "1.0", "linux/amd64", "linux/arm64")
	images, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	aws := &fakeAWS{images: images, calls: map[string]int{}, auth: map[string][]string{}, ecrPw: "ecr-password-" + randHex(6), token: "web-identity-" + randHex(6)}
	proxy, ca := tlsInternet(t, aws.hosts())
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(aws.token), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"HTTPS_PROXY": proxy, "https_proxy": proxy, "NO_PROXY": "", "no_proxy": "", "SSL_CERT_FILE": ca,
		"AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/pull", "AWS_WEB_IDENTITY_TOKEN_FILE": tokenFile,
	} {
		t.Setenv(k, v)
	}
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(ociECRConfig, digest), 60*time.Second)
	c := newCraneEnv(t, crane, n.url, token)

	layout := filepath.Join(t.TempDir(), "layout")
	if out, err := c.run(t, "pull", "--format=oci", c.ref("ecr", "team/app:1.0"), layout); err != nil {
		t.Fatalf("crane pull: %v\n%s\n%s", err, out, n.logs.String())
	}
	for _, d := range append(append([]string{img.Index}, img.Manifests...), img.Blobs...) {
		if !exists(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(d, "sha256:"))) {
			t.Errorf("pulled layout lacks %s", d)
		}
	}
	if out, err := c.run(t, "ls", c.ref("ecr", "team/app")); err != nil || out != "1.0" {
		t.Errorf("crane ls = %q, %v", out, err)
	}
	if out, err := c.run(t, "catalog", c.host); err != nil || out != "ecr/team/app" {
		t.Errorf("crane catalog = %q, %v", out, err)
	}

	aws.mu.Lock()
	defer aws.mu.Unlock()
	if len(aws.bad) > 0 {
		t.Errorf("wrong requests: %q", aws.bad)
	}
	if aws.calls[ecrSTS] != 1 || aws.calls[ecrAPI] != 1 || aws.calls[ecrLayers] == 0 {
		t.Errorf("requests by host = %v; want one of STS and of the ECR API, and some of the layer bucket", aws.calls)
	}
	for _, a := range aws.auth[ecrLayers] {
		if a != "" {
			t.Errorf("the layer bucket was sent Authorization %q", a)
		}
	}
	for _, s := range []string{aws.ecrPw, aws.token, "sts-secret-key", "sts-session-token", base64.StdEncoding.EncodeToString([]byte("AWS:" + aws.ecrPw))} {
		if strings.Contains(n.logs.String(), s) {
			t.Errorf("the log holds the secret %s", s)
		}
	}
}

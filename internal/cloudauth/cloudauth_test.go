package cloudauth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/credcache"
)

const (
	ecrURL = "https://123456789012.dkr.ecr.eu-west-1.amazonaws.com"
	garURL = "https://europe-west1-docker.pkg.dev"
	acrURL = "https://acme.azurecr.io"
	uuid   = "11111111-2222-3333-4444-555555555555"

	// Secrets the fakes get or give; no error may hold one.
	secretKey    = "SECRETKEYSECRETKEY"
	sessionToken = "SESSIONTOKENSESSION"
	projected    = "projected.service.token"
	entraToken   = "entra-access-token"
	ecrPassword  = "ecr-password"
	googleToken  = "ya29.google-token" //nolint:gosec // Fake.
)

var secrets = []string{secretKey, sessionToken, projected, entraToken, ecrPassword, googleToken}

// call is a request a fake cloud got.
type call struct {
	method, url, body string
	header            http.Header
}

// cloud is a fake of the clouds' public endpoints: an http.RoundTripper
// that answers by "METHOD https://host/path" and records what it was sent,
// so a test sees the hosts asked, not only the requests.
type cloud struct {
	t  *testing.T
	mu sync.Mutex
	// answers maps a request to its answer.
	answers map[string]func(call) (int, string)
	calls   []call
}

func newCloud(t *testing.T) *cloud {
	return &cloud{t: t, answers: map[string]func(call) (int, string){}}
}

func (c *cloud) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	got := call{method: r.Method, url: r.URL.String(), body: string(body), header: r.Header.Clone()}
	c.mu.Lock()
	c.calls = append(c.calls, got)
	answer := c.answers[r.Method+" "+got.url]
	c.mu.Unlock()
	if answer == nil {
		c.t.Errorf("unexpected request %s %s", r.Method, got.url)
		return nil, errors.New("no such host")
	}
	status, out := answer(got)
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(out)), Request: r}, nil
}

func (c *cloud) client() *http.Client { return credcache.HTTPClient(c) }

func (c *cloud) seen() []call {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]call(nil), c.calls...)
}

// clock is a settable clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newClock() *clock { return &clock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)} }

func env(kv ...string) func(string) string {
	return func(k string) string {
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i] == k {
				return kv[i+1]
			}
		}
		return ""
	}
}

func tokenFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(projected+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func noSecrets(t *testing.T, err error) {
	t.Helper()
	for _, s := range secrets {
		if err != nil && (strings.Contains(err.Error(), s) || strings.Contains(err.Error(), url.QueryEscape(s))) {
			t.Errorf("the error holds a secret: %v", err)
		}
	}
}

func ecrAnswer(password string, expires time.Time) (int, string) {
	return 200, fmt.Sprintf(`{"authorizationData":[{"authorizationToken":%q,"expiresAt":%d.123,"proxyEndpoint":%q}]}`,
		base64.StdEncoding.EncodeToString([]byte("AWS:"+password)), expires.Unix(), ecrURL)
}

var staticAWS = env("AWS_ACCESS_KEY_ID", "AKID", "AWS_SECRET_ACCESS_KEY", secretKey, "AWS_SESSION_TOKEN", sessionToken)

func ecrProvider(t *testing.T, c *cloud, clk *clock, upstream string) *Provider {
	t.Helper()
	p, err := New(Options{Repo: "r", URL: upstream, Getenv: staticAWS, Client: c.client(), Now: clk.now,
		Credentials: &config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{Source: config.S3CredentialsEnv}}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestECR signs GetAuthorizationToken for the region's own endpoint and
// caches the answer until shortly before it expires.
func TestECR(t *testing.T) {
	for upstream, api := range map[string]string{
		ecrURL: "https://api.ecr.eu-west-1.amazonaws.com/",
		"https://123456789012.dkr.ecr-fips.us-gov-west-1.amazonaws.com": "https://ecr-fips.us-gov-west-1.amazonaws.com/",
		"https://123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn":      "https://api.ecr.cn-north-1.amazonaws.com.cn/",
	} {
		c, clk := newCloud(t), newClock()
		n := 0
		c.answers["POST "+api] = func(call) (int, string) {
			n++
			return ecrAnswer(fmt.Sprint(ecrPassword, n), clk.now().Add(12*time.Hour))
		}
		p := ecrProvider(t, c, clk, upstream)
		get := func(want string) {
			t.Helper()
			cred, err := p.Get(t.Context())
			if err != nil || cred.Username != "AWS" || cred.Password != want {
				t.Fatalf("Get = %v, %v, want password %s", cred, err, want)
			}
		}
		get(ecrPassword + "1")
		clk.advance(11 * time.Hour)
		get(ecrPassword + "1")
		clk.advance(56 * time.Minute)
		get(ecrPassword + "2")
		calls := c.seen()
		if len(calls) != 2 {
			t.Fatalf("%d requests, want 2", len(calls))
		}
		h := calls[0].header
		region := strings.Split(strings.TrimPrefix(upstream, "https://"), ".")[3]
		if calls[0].body != "{}" || h.Get("X-Amz-Target") != ecrTarget || h.Get("Content-Type") != "application/x-amz-json-1.1" ||
			h.Get("X-Amz-Security-Token") != sessionToken || h.Get("X-Amz-Content-Sha256") != "" ||
			!strings.HasPrefix(h.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/20260102/"+region+"/ecr/aws4_request,"+
				"SignedHeaders=accept;content-type;host;x-amz-date;x-amz-security-token;x-amz-target,Signature=") {
			t.Errorf("request = %q %v", calls[0].body, h)
		}
	}
}

// TestECRWebIdentity gets the AWS credentials from STS in the registry's
// region, through the same client.
func TestECRWebIdentity(t *testing.T) {
	c := newCloud(t)
	exp := time.Now().Add(time.Hour).UTC()
	c.answers["POST https://sts.eu-west-1.amazonaws.com/"] = func(got call) (int, string) {
		if f, _ := url.ParseQuery(got.body); f.Get("WebIdentityToken") != projected || f.Get("RoleArn") != "arn:aws:iam::1:role/pull" {
			t.Errorf("sts body = %q", got.body)
		}
		return 200, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIA</AccessKeyId><SecretAccessKey>` + secretKey +
			`</SecretAccessKey><SessionToken>` + sessionToken + `</SessionToken><Expiration>` + exp.Format(time.RFC3339) + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`
	}
	c.answers["POST https://api.ecr.eu-west-1.amazonaws.com/"] = func(got call) (int, string) {
		if !strings.Contains(got.header.Get("Authorization"), "Credential=ASIA/") || got.header.Get("X-Amz-Security-Token") != sessionToken {
			t.Errorf("ecr header = %v", got.header)
		}
		return ecrAnswer(ecrPassword, exp)
	}
	p, err := New(Options{URL: ecrURL, Client: c.client(), Getenv: env("AWS_ROLE_ARN", "arn:aws:iam::1:role/pull", "AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile(t)),
		Credentials: &config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{Source: config.S3CredentialsWebIdentity}}})
	if err != nil {
		t.Fatal(err)
	}
	if cred, err := p.Get(t.Context()); err != nil || cred.Password != ecrPassword {
		t.Errorf("Get = %v, %v", cred, err)
	}
	c.answers["POST https://sts.eu-west-1.amazonaws.com/"] = func(call) (int, string) {
		return 403, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>no ` + projected + `</Message></Error></ErrorResponse>`
	}
	p, err = New(Options{URL: ecrURL, Client: c.client(), Getenv: env("AWS_ROLE_ARN", "arn:aws:iam::1:role/pull", "AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile(t)),
		Credentials: &config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{Source: config.S3CredentialsWebIdentity}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Get(t.Context())
	if err == nil || !strings.Contains(err.Error(), "ecr credentials: aws credentials (web-identity): sts AssumeRoleWithWebIdentity: status 403 AccessDenied") {
		t.Errorf("err = %v", err)
	}
	noSecrets(t, err)
}

func TestECRErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		body, want string
	}{
		"denied":     {400, `{"__type":"AccessDeniedException","message":"` + secretKey + `"}`, "status 400 AccessDeniedException (the AWS identity needs ecr:GetAuthorizationToken)"},
		"prefixed":   {400, `{"__type":"com.amazon.coral.service#ExpiredTokenException"}`, "status 400 ExpiredTokenException"},
		"odd code":   {400, `{"__type":"` + secretKey + ` \n` + sessionToken + `"}`, "GetAuthorizationToken: status 400"},
		"outage":     {503, `<html>`, "status 503"},
		"no JSON":    {200, `AWS:` + ecrPassword, "not the expected JSON"},
		"no data":    {200, `{"authorizationData":[]}`, "not the expected JSON"},
		"not base64": {200, `{"authorizationData":[{"authorizationToken":"AWS:` + ecrPassword + `"}]}`, "no authorization token"},
		"other user": {200, `{"authorizationData":[{"authorizationToken":"` + base64.StdEncoding.EncodeToString([]byte("me:"+ecrPassword)) + `"}]}`, "no authorization token"},
		"control":    {200, `{"authorizationData":[{"authorizationToken":"` + base64.StdEncoding.EncodeToString([]byte("AWS:"+ecrPassword+"\r\nX: y")) + `"}]}`, "no usable password"},
		"expired":    {200, `{"authorizationData":[{"authorizationToken":"` + base64.StdEncoding.EncodeToString([]byte("AWS:"+ecrPassword)) + `","expiresAt":1.5e9}]}`, "expired at 2017"},
	} {
		c, clk := newCloud(t), newClock()
		c.answers["POST https://api.ecr.eu-west-1.amazonaws.com/"] = func(call) (int, string) { return tc.status, tc.body }
		p := ecrProvider(t, c, clk, ecrURL)
		cred, err := p.Get(t.Context())
		var ce *Error
		if !errors.As(err, &ce) || ce.Registry != "ecr" || !strings.Contains(err.Error(), tc.want) || cred != (Credential{}) {
			t.Errorf("%s: Get = %v, %v, want %q", name, cred, err, tc.want)
		}
		noSecrets(t, err)
		// A failure is remembered for a moment, not asked again per request.
		_, _ = p.Get(t.Context())
		if n := len(c.seen()); n != 1 {
			t.Errorf("%s: %d requests", name, n)
		}
		clk.advance(credcache.RetryDelay)
		_, _ = p.Get(t.Context())
		if n := len(c.seen()); n != 2 {
			t.Errorf("%s: %d requests after the retry delay", name, n)
		}
	}
}

// metadataServer fakes a metadata service on loopback.
func metadataServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestGoogle(t *testing.T) {
	status, body := 200, `{"access_token":"`+googleToken+`","expires_in":3599,"token_type":"Bearer"}`
	ep := metadataServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/computeMetadata/v1/instance/service-accounts/default/token" || r.Header.Get("Metadata-Flavor") != "Google" {
			t.Errorf("request = %s %s %v", r.Method, r.URL, r.Header)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
	provider := func() *Provider {
		p, err := New(Options{URL: garURL, Client: newCloud(t).client(), Getenv: env(),
			Credentials: &config.UpstreamCredentials{GoogleArtifactRegistry: &config.GoogleArtifactRegistryCredentials{MetadataEndpoint: ep}}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	cred, err := provider().Get(t.Context())
	if err != nil || cred != (Credential{"oauth2accesstoken", googleToken}) {
		t.Errorf("Get = %v, %v", cred, err)
	}
	for _, f := range []string{fmt.Sprint(cred), fmt.Sprintf("%+v", cred), fmt.Sprintf("%#v", cred)} {
		if strings.Contains(f, googleToken) {
			t.Errorf("formatted credential %q", f)
		}
	}
	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{404, googleToken, "is a service account attached?"},
		{500, googleToken, "status 500"},
		{200, googleToken, "not the expected JSON"},
		{200, `{"access_token":"","expires_in":3599}`, "no access token"},
		{200, `{"access_token":"` + googleToken + `"}`, "no valid lifetime"},
		{302, "", "status 302"},
	} {
		status, body = tc.status, tc.body
		_, err := provider().Get(t.Context())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%d %s: err = %v, want %q", tc.status, tc.body, err, tc.want)
		}
		noSecrets(t, err)
	}
}

// jwt returns an unsigned token that expires at exp.
func jwt(exp time.Time) string {
	return "h." + base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"exp":%d}`, exp.Unix())) + ".s"
}

func TestACRWorkloadIdentity(t *testing.T) {
	for host, authority := range map[string]string{
		"acme.azurecr.io": "https://login.microsoftonline.com",
		"acme.azurecr.us": "https://login.microsoftonline.us",
		"acme.azurecr.cn": "https://login.chinacloudapi.cn",
	} {
		c, clk := newCloud(t), newClock()
		file := tokenFile(t)
		c.answers["POST "+authority+"/"+uuid+"/oauth2/v2.0/token"] = func(got call) (int, string) {
			f, _ := url.ParseQuery(got.body)
			for k, want := range map[string]string{
				"grant_type": "client_credentials", "client_id": uuid, "scope": "https://containerregistry.azure.net/.default",
				"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": projected,
			} {
				if f.Get(k) != want {
					t.Errorf("%s = %q, want %q", k, f.Get(k), want)
				}
			}
			return 200, `{"access_token":"` + entraToken + `","expires_in":3599}`
		}
		c.answers["POST https://"+host+"/oauth2/exchange"] = func(got call) (int, string) {
			f, _ := url.ParseQuery(got.body)
			if f.Get("grant_type") != "access_token" || f.Get("service") != host || f.Get("tenant") != uuid || f.Get("access_token") != entraToken {
				t.Errorf("exchange = %v", f)
			}
			return 200, `{"refresh_token":"` + jwt(clk.now().Add(3*time.Hour)) + `"}`
		}
		p, err := New(Options{URL: "https://" + host, Client: c.client(), Now: clk.now,
			// AZURE_AUTHORITY_HOST must not redirect the token.
			Getenv:      env("AZURE_TENANT_ID", uuid, "AZURE_CLIENT_ID", uuid, "AZURE_FEDERATED_TOKEN_FILE", file, "AZURE_AUTHORITY_HOST", "https://evil.example"),
			Credentials: &config.UpstreamCredentials{AzureACR: &config.AzureACRCredentials{Source: config.AzureWorkloadIdentity}}})
		if err != nil {
			t.Fatal(err)
		}
		first, err := p.Get(t.Context())
		if err != nil || first.Username != acrUser || first.Password != jwt(clk.now().Add(3*time.Hour)) {
			t.Fatalf("Get = %v, %v", first, err)
		}
		clk.advance(2 * time.Hour)
		if again, err := p.Get(t.Context()); err != nil || again != first || len(c.seen()) != 2 {
			t.Errorf("Get inside the lifetime = %v, %v after %d requests", again, err, len(c.seen()))
		}
		clk.advance(56 * time.Minute)
		if next, err := p.Get(t.Context()); err != nil || next == first {
			t.Errorf("Get near the expiry = %v, %v", next, err)
		}
	}
}

func TestACRManagedIdentityAndErrors(t *testing.T) {
	status, body := 200, `{"access_token":"`+entraToken+`","expires_in":"86399","resource":"https://containerregistry.azure.net"}`
	var query url.Values
	ep := metadataServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metadata/identity/oauth2/token" || r.Header.Get("Metadata") != "true" {
			t.Errorf("request = %s %v", r.URL, r.Header)
		}
		query = r.URL.Query()
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
	c := newCloud(t)
	exchange := func(got call) (int, string) {
		if f, _ := url.ParseQuery(got.body); f.Has("tenant") || f.Get("access_token") != entraToken {
			t.Errorf("exchange = %v", f)
		}
		return 200, `{"refresh_token":"opaque-refresh"}`
	}
	c.answers["POST https://acme.azurecr.io/oauth2/exchange"] = exchange
	get := func(client string) (Credential, error) {
		p, err := New(Options{URL: acrURL, Client: c.client(), Getenv: env("AZURE_CLIENT_ID", "not-read"),
			Credentials: &config.UpstreamCredentials{AzureACR: &config.AzureACRCredentials{Source: config.AzureManagedIdentity, ClientID: client, MetadataEndpoint: ep}}})
		if err != nil {
			t.Fatal(err)
		}
		return p.Get(t.Context())
	}
	for _, client := range []string{"", uuid} {
		cred, err := get(client)
		if err != nil || cred != (Credential{acrUser, "opaque-refresh"}) {
			t.Errorf("Get = %v, %v", cred, err)
		}
		if query.Get("api-version") != "2018-02-01" || query.Get("resource") != "https://containerregistry.azure.net" || query.Get("client_id") != client || query.Has("client_id") != (client != "") {
			t.Errorf("query = %v", query)
		}
	}
	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{400, `{"error":"invalid_request","error_description":"Identity not found ` + entraToken + `"}`, "status 400 invalid_request"},
		{400, `{"error":"invalid_client","error_codes":[700016]}`, "status 400 invalid_client (AADSTS700016)"},
		{200, `{"access_token":"` + entraToken + `","expires_in":"soon"}`, "not the expected JSON"},
	} {
		status, body = tc.status, tc.body
		_, err := get("")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("err = %v, want %q", err, tc.want)
		}
		noSecrets(t, err)
	}
	status, body = 200, `{"access_token":"`+entraToken+`","expires_in":"86399"}`
	for _, tc := range []struct {
		status     int
		body, want string
	}{{401, entraToken, "registry token exchange: status 401"}, {200, `{"refresh_token":""}`, "no refresh token"}, {200, entraToken, "no refresh token"}} {
		c.answers["POST https://acme.azurecr.io/oauth2/exchange"] = func(call) (int, string) { return tc.status, tc.body }
		_, err := get("")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("err = %v, want %q", err, tc.want)
		}
		noSecrets(t, err)
	}
}

// TestNewRefuses: a Provider is never built for a host that is not the
// block's cloud's registry, even when validation was skipped, nor with a
// setting missing.
func TestNewRefuses(t *testing.T) {
	ecr := &config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{Source: config.S3CredentialsEnv}}
	google := &config.UpstreamCredentials{GoogleArtifactRegistry: &config.GoogleArtifactRegistryCredentials{}}
	managed := &config.UpstreamCredentials{AzureACR: &config.AzureACRCredentials{Source: config.AzureManagedIdentity}}
	workload := &config.UpstreamCredentials{AzureACR: &config.AzureACRCredentials{Source: config.AzureWorkloadIdentity}}
	for _, tc := range []struct {
		name, url string
		creds     *config.UpstreamCredentials
		env       func(string) string
		want      string
	}{
		{"ecr elsewhere", "https://evil.example", ecr, staticAWS, "is not an Amazon ECR"},
		{"ecr suffix", ecrURL + ".evil.example", ecr, staticAWS, "is not an Amazon ECR"},
		{"ecr http", strings.Replace(ecrURL, "https", "http", 1), ecr, staticAWS, "must be https"},
		{"google on acr", acrURL, google, env(), "is not a Google"},
		{"acr on google", garURL, managed, env(), "is not an Azure"},
		{"ecr no key", ecrURL, ecr, env(), "environment variable AWS_ACCESS_KEY_ID is unset or empty"},
		{"ecr no secret", ecrURL, ecr, env("AWS_ACCESS_KEY_ID", "AKID"), "environment variable AWS_SECRET_ACCESS_KEY is unset or empty"},
		{"acr no tenant", acrURL, workload, env(), "environment variable AZURE_TENANT_ID is unset or empty"},
		{"acr bad tenant", acrURL, workload, env("AZURE_TENANT_ID", "x/../y"), "tenant_id is not a UUID"},
		{"acr relative file", acrURL, workload, env("AZURE_TENANT_ID", uuid, "AZURE_CLIENT_ID", uuid, "AZURE_FEDERATED_TOKEN_FILE", "t"), "is not an absolute path"},
		{"no block", ecrURL, &config.UpstreamCredentials{}, env(), "no cloud block"},
	} {
		if _, err := New(Options{URL: tc.url, Credentials: tc.creds, Getenv: tc.env, Client: newCloud(t).client()}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// TestProviderFailureAndRefusal: concurrent callers share one fetch, a
// failed refresh is survived until the expiry, and a refused credential is
// replaced once it is not brand new.
func TestProviderFailureAndRefusal(t *testing.T) {
	c, clk := newCloud(t), newClock()
	n, down := 0, false
	c.answers["POST https://api.ecr.eu-west-1.amazonaws.com/"] = func(call) (int, string) {
		if down {
			return 503, ""
		}
		n++
		return ecrAnswer(fmt.Sprint(ecrPassword, n), clk.now().Add(12*time.Hour))
	}
	p := ecrProvider(t, c, clk, ecrURL)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if cred, err := p.Get(context.Background()); err != nil || cred.Password != ecrPassword+"1" {
				t.Errorf("Get = %v, %v", cred, err)
			}
		})
	}
	wg.Wait()
	if len(c.seen()) != 1 {
		t.Errorf("20 callers made %d requests", len(c.seen()))
	}
	password := func() string {
		cred, _ := p.Get(t.Context())
		return cred.Password
	}
	p.Refused(ecrPassword + "1")
	if got := password(); got != ecrPassword+"1" {
		t.Errorf("a brand new credential was replaced: %s", got)
	}
	clk.advance(2 * minRefusedAge)
	p.Refused("another")
	if got := password(); got != ecrPassword+"1" {
		t.Errorf("another password's refusal replaced it: %s", got)
	}
	p.Refused(ecrPassword + "1")
	if got := password(); got != ecrPassword+"2" {
		t.Errorf("after a refusal: %s", got)
	}
	c.mu.Lock()
	down = true
	c.mu.Unlock()
	clk.advance(12*time.Hour - time.Minute)
	if got := password(); got != ecrPassword+"2" {
		t.Errorf("with the API down inside the lifetime: %s", got)
	}
	clk.advance(time.Minute)
	if cred, err := p.Get(t.Context()); err == nil {
		t.Errorf("an expired credential was used: %v", cred)
	}
}

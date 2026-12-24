package blob

import (
	"context"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/credcache"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

// Values a test would recognise in an error or a log line. None may ever
// appear there.
//
//nolint:gosec // Test values, not credentials.
const (
	testSecretKey    = "SECRET-KEY-do-not-print"
	testSessionToken = "SESSION-TOKEN-do-not-print"
	testIDToken      = "eyJ.ID-TOKEN-do-not-print.sig"
	testIMDSToken    = "IMDS-TOKEN-do-not-print"
)

func assertNoSecrets(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{testSecretKey, testSessionToken, testIDToken, testIMDSToken} {
		if strings.Contains(err.Error(), s) || strings.Contains(fmt.Sprintf("%#v", err), s) {
			t.Errorf("error leaks %q: %v", s, err)
		}
	}
}

// fakeSource is a credentialSource whose answers the test scripts.
type fakeSource struct {
	mu      sync.Mutex
	calls   int
	next    func(n int) (Credentials, time.Time, error)
	started chan struct{} // When set, receives once per fetch as it starts.
	release chan struct{} // When set, a fetch waits for it.
}

func (f *fakeSource) name() string { return "fake" }

func (f *fakeSource) fetch(ctx context.Context) (Credentials, time.Time, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	if f.started != nil {
		f.started <- struct{}{}
	}
	if f.release != nil {
		select {
		case <-f.release:
		case <-ctx.Done():
			return Credentials{}, time.Time{}, ctx.Err()
		}
	}
	return f.next(n)
}

func (f *fakeSource) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func keyN(n int) Credentials {
	return Credentials{AccessKeyID: fmt.Sprintf("AK%d", n), SecretAccessKey: testSecretKey, SessionToken: testSessionToken}
}

func TestCredentialCacheRefreshesBeforeExpiry(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	src := &fakeSource{next: func(n int) (Credentials, time.Time, error) {
		return keyN(n), clock.now().Add(time.Hour), nil
	}}
	c := newCredentialCache(src, clock.now, nil)
	ctx := context.Background()

	for range 3 {
		got, err := c.Retrieve(ctx)
		if err != nil || got.AccessKeyID != "AK1" {
			t.Fatalf("Retrieve = %v, %v", got, err)
		}
	}
	if src.count() != 1 {
		t.Fatalf("fetches = %d, want 1: credentials are served from memory", src.count())
	}
	// One second before the refresh window: still the first credentials.
	clock.advance(time.Hour - credcache.RefreshWindow - time.Second)
	if got, _ := c.Retrieve(ctx); got.AccessKeyID != "AK1" || src.count() != 1 {
		t.Fatalf("before the window: %v after %d fetches", got, src.count())
	}
	// Inside the window: replaced, though the old ones had not expired.
	clock.advance(2 * time.Second)
	if got, err := c.Retrieve(ctx); err != nil || got.AccessKeyID != "AK2" || src.count() != 2 {
		t.Fatalf("inside the window: %v, %v after %d fetches", got, err, src.count())
	}
}

func TestCredentialCacheSurvivesFailedRefreshUntilExpiry(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	expires := clock.now().Add(time.Hour)
	down := errors.New("endpoint down")
	src := &fakeSource{next: func(n int) (Credentials, time.Time, error) {
		if n == 1 {
			return keyN(1), expires, nil
		}
		return Credentials{}, time.Time{}, down
	}}
	var reported []error
	c := newCredentialCache(src, clock.now, func(err error) { reported = append(reported, err) })
	ctx := context.Background()
	if _, err := c.Retrieve(ctx); err != nil {
		t.Fatal(err)
	}

	clock.advance(time.Hour - time.Minute) // Inside the window, not expired.
	got, err := c.Retrieve(ctx)
	if err != nil || got.AccessKeyID != "AK1" {
		t.Fatalf("Retrieve during a failed refresh = %v, %v; want the current credentials", got, err)
	}
	if len(reported) != 1 || !errors.Is(reported[0], down) {
		t.Fatalf("reported = %v, want the refresh failure once", reported)
	}
	// The source is not asked again before the retry delay.
	if _, err := c.Retrieve(ctx); err != nil || src.count() != 2 {
		t.Fatalf("within the retry delay: err %v, %d fetches, want 2", err, src.count())
	}
	clock.advance(credcache.RetryDelay + time.Second)
	if _, err := c.Retrieve(ctx); err != nil || src.count() != 3 {
		t.Fatalf("after the retry delay: err %v, %d fetches, want 3", err, src.count())
	}

	// Expired: the failure is now the caller's.
	clock.advance(time.Minute)
	_, err = c.Retrieve(ctx)
	var ce *CredentialsError
	if !errors.As(err, &ce) || !errors.Is(err, down) || ce.Source != "fake" {
		t.Fatalf("Retrieve after expiry = %v, want a CredentialsError wrapping the failure", err)
	}
	calls := src.count()
	if _, err := c.Retrieve(ctx); err == nil || src.count() != calls {
		t.Fatalf("a failure is remembered for the retry delay: err %v, fetches %d -> %d", err, calls, src.count())
	}
	assertNoSecrets(t, err)
}

func TestCredentialCacheRejectsExpiredAnswer(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	src := &fakeSource{next: func(int) (Credentials, time.Time, error) {
		return keyN(1), clock.now().Add(-time.Minute), nil
	}}
	_, err := newCredentialCache(src, clock.now, nil).Retrieve(context.Background())
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("err = %v, want expired", err)
	}
	assertNoSecrets(t, err)
}

func TestCredentialCacheShortLivedAndNoExpiry(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	expiry := 2 * time.Minute // Shorter than the refresh window.
	src := &fakeSource{next: func(n int) (Credentials, time.Time, error) {
		if expiry == 0 {
			return keyN(n), time.Time{}, nil
		}
		return keyN(n), clock.now().Add(expiry), nil
	}}
	c := newCredentialCache(src, clock.now, nil)
	ctx := context.Background()
	for range 5 {
		if _, err := c.Retrieve(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if src.count() != 1 {
		t.Fatalf("short-lived credentials fetched %d times in a row, want 1", src.count())
	}
	clock.advance(61 * time.Second) // Past half of what remained.
	expiry = 0
	if got, _ := c.Retrieve(ctx); got.AccessKeyID != "AK2" {
		t.Fatalf("got %v, want a refresh halfway through a short lifetime", got)
	}
	// No stated expiry: never refused, rechecked now and then.
	clock.advance(credcache.Recheck - time.Second)
	if got, _ := c.Retrieve(ctx); got.AccessKeyID != "AK2" {
		t.Fatalf("got %v before the recheck interval", got)
	}
	clock.advance(2 * time.Second)
	if got, _ := c.Retrieve(ctx); got.AccessKeyID != "AK3" {
		t.Fatalf("got %v after the recheck interval", got)
	}
}

func TestCredentialCacheSingleFetchAndCancel(t *testing.T) {
	src := &fakeSource{
		started: make(chan struct{}, 16),
		release: make(chan struct{}),
		next: func(n int) (Credentials, time.Time, error) {
			return keyN(n), time.Now().Add(time.Hour), nil
		},
	}
	c := newCredentialCache(src, nil, nil)

	// The caller that starts the fetch gives up; the fetch goes on for
	// the others.
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := c.Retrieve(ctx)
		first <- err
	}()
	<-src.started

	const waiters = 8
	var wg sync.WaitGroup
	errs := make(chan error, waiters)
	for range waiters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := c.Retrieve(context.Background())
			if err == nil && got.AccessKeyID != "AK1" {
				err = fmt.Errorf("got %v", got)
			}
			errs <- err
		}()
	}
	cancel()
	close(src.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	// The canceled caller returned its own cancellation; the fetch it
	// started went on and served everyone else.
	if err := <-first; err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("the canceled caller = %v, want nil or context.Canceled", err)
	}
	if src.count() != 1 {
		t.Errorf("fetches = %d, want 1 for %d concurrent callers", src.count(), waiters+1)
	}
}

func writeToken(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const stsOK = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>system:serviceaccount:stowhouse:stowhouse</SubjectFromWebIdentityToken>
    <Credentials>
      <AccessKeyId>%s</AccessKeyId>
      <SecretAccessKey>%s</SecretAccessKey>
      <SessionToken>%s</SessionToken>
      <Expiration>%s</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>`

func TestWebIdentitySource(t *testing.T) {
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	var seen []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/" || r.URL.RawQuery != "" {
			t.Errorf("request = %s %s, want POST / with nothing in the URL", r.Method, r.URL)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("AssumeRoleWithWebIdentity must not be signed")
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		seen = append(seen, r.PostForm)
		fmt.Fprintf(w, stsOK, "ASIAWEB", testSecretKey, testSessionToken, expires.Format(time.RFC3339))
	}))
	defer srv.Close()

	tokenFile := writeToken(t, testIDToken)
	src, err := newWebIdentitySource(nil, srv.URL, "arn:aws:iam::123456789012:role/stowhouse", "stowhouse", tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	creds, got, err := src.fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Credentials{AccessKeyID: "ASIAWEB", SecretAccessKey: testSecretKey, SessionToken: testSessionToken}
	if creds != want || !got.Equal(expires) {
		t.Fatalf("fetch = %v expiring %v, want %v expiring %v", creds, got, want, expires)
	}
	form := seen[0]
	for k, v := range map[string]string{
		"Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15",
		"RoleArn": "arn:aws:iam::123456789012:role/stowhouse", "RoleSessionName": "stowhouse",
		"WebIdentityToken": testIDToken,
	} {
		if form.Get(k) != v {
			t.Errorf("form %s = %q, want %q", k, form.Get(k), v)
		}
	}

	// The kubelet rotates the token file: each fetch reads it again.
	if err := os.WriteFile(tokenFile, []byte("rotated-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := src.fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := seen[1].Get("WebIdentityToken"); got != "rotated-token" {
		t.Errorf("second fetch sent token %q, want the rotated one", got)
	}
}

func TestWebIdentitySourceErrors(t *testing.T) {
	tokenFile := writeToken(t, testIDToken)
	for _, tt := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"sts error", http.StatusForbidden,
			"<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithWebIdentity with\n " +
				testIDToken + "</Message></Error></ErrorResponse>",
			"status 403 AccessDenied: Not authorized to perform sts:AssumeRoleWithWebIdentity with <redacted>"},
		{"token echoed in the code", http.StatusBadRequest,
			"<ErrorResponse><Error><Code>Bad\n\tToken " + testIDToken + " " + url.QueryEscape(testIDToken) + strings.Repeat("x", 500) +
				"</Code><Message>m</Message></Error></ErrorResponse>",
			"status 400 Bad Token <redacted> <redacted>xxx"},
		{"error without xml", http.StatusBadGateway, testIDToken, "status 502"},
		{"not xml", http.StatusOK, testSecretKey, "not the expected XML"},
		{"no keys", http.StatusOK, fmt.Sprintf(stsOK, "", "", testSessionToken, "2026-12-01T00:00:00Z"), "no access key ID"},
		{"bad expiration", http.StatusOK, fmt.Sprintf(stsOK, "AK", testSecretKey, testSessionToken, "tomorrow"), "Expiration"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			src, err := newWebIdentitySource(nil, srv.URL, "arn:aws:iam::1:role/r", "stowhouse", tokenFile)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = src.fetch(context.Background())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
			assertNoSecrets(t, err)
		})
	}

	t.Run("redirect not followed", func(t *testing.T) {
		var elsewhere atomic.Int32
		other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
		defer other.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		}))
		defer srv.Close()
		src, err := newWebIdentitySource(nil, srv.URL, "arn:aws:iam::1:role/r", "stowhouse", tokenFile)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := src.fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "status 307") {
			t.Fatalf("err = %v, want status 307", err)
		}
		if elsewhere.Load() != 0 {
			t.Error("the token was sent to the redirect target")
		}
	})

	t.Run("token file", func(t *testing.T) {
		src, err := newWebIdentitySource(nil, "https://sts.example", "arn:aws:iam::1:role/r", "stowhouse", filepath.Join(t.TempDir(), "missing"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := src.fetch(context.Background()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("err = %v, want not exist", err)
		}
		src.tokenFile = writeToken(t, "")
		if _, _, err := src.fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "is empty") {
			t.Fatalf("err = %v, want empty token file", err)
		}
	})

	t.Run("endpoint must be https", func(t *testing.T) {
		for _, ep := range []string{"http://sts.us-east-1.amazonaws.com", "http://10.0.0.1", "ftp://sts", "https://sts.example/path", "https://u:p@sts.example"} {
			if _, err := newWebIdentitySource(nil, ep, "arn:aws:iam::1:role/r", "s", "/t"); err == nil {
				t.Errorf("endpoint %q accepted", ep)
			}
		}
	})
}

func TestPodIdentitySource(t *testing.T) {
	expires := time.Now().Add(6 * time.Hour).UTC().Truncate(time.Second)
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/credentials" {
			t.Errorf("request = %s %s", r.Method, r.URL)
		}
		if r.Header.Get("Authorization") != testIDToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"AccessKeyId":"ASIAPOD","SecretAccessKey":%q,"Token":%q,"AccountId":"123456789012","Expiration":%q}`,
			testSecretKey, testSessionToken, expires.Format(time.RFC3339))
	}))
	defer srv.Close()

	c := &config.S3Blob{
		Region: "us-east-1", Bucket: "bkt", Credentials: config.S3CredentialsPodIdentity,
	}
	env := map[string]string{
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     srv.URL + "/v1/credentials",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": writeToken(t, testIDToken),
	}
	src, err := credentialSourceFromConfig(c, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	creds, got, err := src.fetch(context.Background())
	want := Credentials{AccessKeyID: "ASIAPOD", SecretAccessKey: testSecretKey, SessionToken: testSessionToken}
	if err != nil || creds != want || !got.Equal(expires) {
		t.Fatalf("fetch = %v, %v, %v", creds, got, err)
	}

	status = http.StatusInternalServerError
	_, _, err = src.fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("err = %v, want status 500", err)
	}
	assertNoSecrets(t, err)

	env["AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"] = writeToken(t, "wrong-token")
	src, err = credentialSourceFromConfig(c, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = src.fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("err = %v, want status 401", err)
	}
}

// fakeIMDS is an IMDSv2-only instance metadata service.
type fakeIMDS struct {
	mu       sync.Mutex
	requests []string
	noToken  bool   // The token PUT answers 403, as with IMDS disabled.
	role     string // Empty means no instance profile (404).
	doc      string
}

func (f *fakeIMDS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	const base = "/latest/meta-data/iam/security-credentials/"
	switch {
	case r.URL.Path == "/latest/api/token":
		if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" || f.noToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, testIMDSToken)
	case r.Header.Get("X-aws-ec2-metadata-token") != testIMDSToken:
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path == base && f.role != "":
		_, _ = io.WriteString(w, f.role+"\n")
	case r.URL.Path == base+f.role && f.role != "":
		_, _ = io.WriteString(w, f.doc)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestIMDSSource(t *testing.T) {
	expires := time.Now().Add(6 * time.Hour).UTC().Truncate(time.Second)
	f := &fakeIMDS{role: "stowhouse-node", doc: fmt.Sprintf(
		`{"Code":"Success","LastUpdated":"2026-12-01T00:00:00Z","Type":"AWS-HMAC","AccessKeyId":"ASIAIMDS","SecretAccessKey":%q,"Token":%q,"Expiration":%q}`,
		testSecretKey, testSessionToken, expires.Format(time.RFC3339))}
	srv := httptest.NewServer(f)
	defer srv.Close()

	c := &config.S3Blob{
		Region: "us-east-1", Bucket: "bkt", Credentials: config.S3CredentialsInstanceMetadata,
		InstanceMetadata: config.S3InstanceMetadata{Endpoint: srv.URL},
	}
	src, err := credentialSourceFromConfig(c, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	creds, got, err := src.fetch(context.Background())
	want := Credentials{AccessKeyID: "ASIAIMDS", SecretAccessKey: testSecretKey, SessionToken: testSessionToken}
	if err != nil || creds != want || !got.Equal(expires) {
		t.Fatalf("fetch = %v, %v, %v", creds, got, err)
	}
	wantReqs := "PUT /latest/api/token,GET /latest/meta-data/iam/security-credentials/,GET /latest/meta-data/iam/security-credentials/stowhouse-node"
	if got := strings.Join(f.requests, ","); got != wantReqs {
		t.Errorf("requests = %s\nwant %s", got, wantReqs)
	}

	for _, tt := range []struct {
		name  string
		tweak func()
		want  string
	}{
		{"failed code", func() { f.doc = `{"Code":"AssumeRoleUnauthorizedAccess","Message":"` + testSecretKey + `"}` }, "Code is AssumeRoleUnauthorizedAccess"},
		{"code holding a credential", func() { f.doc = `{"Code":"` + testSecretKey + `"}` }, "Code is not Success"},
		{"not json", func() { f.doc = testSecretKey }, "not the expected JSON"},
		{"no instance profile", func() { f.role = "" }, "is an instance profile attached?"},
		{"role name with a path", func() { f.role = "../../user-data" }, "not a role name"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.tweak()
			_, _, err := src.fetch(context.Background())
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
			assertNoSecrets(t, err)
		})
	}

	t.Run("no fallback to IMDSv1", func(t *testing.T) {
		f.mu.Lock()
		f.noToken, f.requests = true, nil
		f.mu.Unlock()
		_, _, err := src.fetch(context.Background())
		if err == nil || !strings.Contains(err.Error(), "session token: status 403") {
			t.Fatalf("err = %v, want the token request's 403", err)
		}
		if got := strings.Join(f.requests, ","); got != "PUT /latest/api/token" {
			t.Errorf("requests = %s, want only the token PUT", got)
		}
	})
}

// The credential endpoints on the node are reached only on a link-local,
// fd00:ec2::/32 or loopback IP literal: a URL from the file or from the
// environment that points anywhere else is refused before any request.
func TestCredentialSourceFromConfigGuards(t *testing.T) {
	tok := writeToken(t, testIDToken)
	for _, tt := range []struct {
		name string
		c    config.S3Blob
		env  map[string]string
		want string
	}{
		{"pod identity private address", config.S3Blob{Credentials: config.S3CredentialsPodIdentity},
			map[string]string{envContainerFullURI: "http://10.0.0.5/v1/credentials", envContainerTokenFile: tok}, "not a link-local"},
		{"pod identity public host name", config.S3Blob{Credentials: config.S3CredentialsPodIdentity},
			map[string]string{envContainerFullURI: "http://creds.example.com/v1/credentials", envContainerTokenFile: tok}, "must be an IP address"},
		{"pod identity https", config.S3Blob{Credentials: config.S3CredentialsPodIdentity},
			map[string]string{envContainerFullURI: "https://169.254.170.23/v1/credentials", envContainerTokenFile: tok}, "must be an http URL"},
		{"pod identity no url", config.S3Blob{Credentials: config.S3CredentialsPodIdentity},
			map[string]string{envContainerTokenFile: tok}, "AWS_CONTAINER_CREDENTIALS_FULL_URI is unset"},
		{"pod identity no token file", config.S3Blob{Credentials: config.S3CredentialsPodIdentity},
			map[string]string{envContainerFullURI: "http://169.254.170.23/v1/credentials"}, "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE is unset"},
		{"pod identity relative token file", config.S3Blob{Credentials: config.S3CredentialsPodIdentity},
			map[string]string{envContainerFullURI: "http://169.254.170.23/v1/credentials", envContainerTokenFile: "token"}, "absolute path"},
		{"imds public address", config.S3Blob{Credentials: config.S3CredentialsInstanceMetadata,
			InstanceMetadata: config.S3InstanceMetadata{Endpoint: "http://93.184.216.34"}}, nil, "not a link-local"},
		{"imds path", config.S3Blob{Credentials: config.S3CredentialsInstanceMetadata,
			InstanceMetadata: config.S3InstanceMetadata{Endpoint: "http://169.254.169.254/latest"}}, nil, "must not have a path"},
		{"web identity no role", config.S3Blob{Credentials: config.S3CredentialsWebIdentity},
			map[string]string{envWebIdentityTokenFile: tok}, "AWS_ROLE_ARN is unset"},
		{"web identity no token file", config.S3Blob{Credentials: config.S3CredentialsWebIdentity},
			map[string]string{envRoleARN: "arn:aws:iam::1:role/r"}, "AWS_WEB_IDENTITY_TOKEN_FILE is unset"},
		{"web identity session name", config.S3Blob{Credentials: config.S3CredentialsWebIdentity},
			map[string]string{envRoleARN: "arn:aws:iam::1:role/r", envWebIdentityTokenFile: tok, envRoleSessionName: "a b"}, "role session name"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.c.Region = "us-east-1"
			_, err := credentialSourceFromConfig(&tt.c, func(k string) string { return tt.env[k] })
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}

	t.Run("rejected url is not echoed", func(t *testing.T) {
		for _, c := range []config.S3Blob{
			{Credentials: config.S3CredentialsPodIdentity, PodIdentity: config.S3PodIdentity{
				CredentialsURL: "http://user:" + testSecretKey + "@10.0.0.5/v1?t=" + testIDToken, TokenFile: tok}},
			{Credentials: config.S3CredentialsInstanceMetadata, InstanceMetadata: config.S3InstanceMetadata{
				Endpoint: "http://user:" + testSecretKey + "@169.254.169.254/?t=" + testIDToken}},
			{Credentials: config.S3CredentialsWebIdentity, WebIdentity: config.S3WebIdentity{
				RoleARN: "arn:aws:iam::1:role/r", TokenFile: tok, STSEndpoint: "https://user:" + testSecretKey + "@sts.example/?t=" + testIDToken}},
		} {
			c.Region = "us-east-1"
			_, err := credentialSourceFromConfig(&c, func(string) string { return "" })
			if err == nil {
				t.Errorf("%s: accepted", c.Credentials)
			}
			assertNoSecrets(t, err)
		}
	})

	t.Run("defaults", func(t *testing.T) {
		env := map[string]string{envRoleARN: "arn:aws:iam::1:role/r", envWebIdentityTokenFile: tok}
		src, err := credentialSourceFromConfig(&config.S3Blob{Region: "eu-west-1", Credentials: config.S3CredentialsWebIdentity},
			func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		w := src.(*webIdentitySource)
		if w.endpoint != "https://sts.eu-west-1.amazonaws.com/" || w.sessionName != "stowhouse" || w.roleARN != env[envRoleARN] || w.tokenFile != tok {
			t.Errorf("web identity source = %+v", w)
		}
		env = map[string]string{envRoleARN: "arn:aws-cn:iam::1:role/r", envWebIdentityTokenFile: tok}
		src, err = credentialSourceFromConfig(&config.S3Blob{Region: "cn-north-1", Credentials: config.S3CredentialsWebIdentity},
			func(k string) string { return env[k] })
		if err != nil {
			t.Fatal(err)
		}
		if got := src.(*webIdentitySource).endpoint; got != "https://sts.cn-north-1.amazonaws.com.cn/" {
			t.Errorf("China region STS endpoint = %q", got)
		}
		src, err = credentialSourceFromConfig(&config.S3Blob{Region: "eu-west-1", Credentials: config.S3CredentialsInstanceMetadata},
			func(string) string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		if got := src.(*imdsSource).endpoint; got != "http://169.254.169.254" {
			t.Errorf("imds endpoint = %q", got)
		}
		for _, ep := range []string{"http://[fd00:ec2::254]", "http://169.254.169.254/"} {
			c := &config.S3Blob{Credentials: config.S3CredentialsInstanceMetadata, InstanceMetadata: config.S3InstanceMetadata{Endpoint: ep}}
			if _, err := credentialSourceFromConfig(c, func(string) string { return "" }); err != nil {
				t.Errorf("endpoint %q: %v", ep, err)
			}
		}
	})
}

// The guard also holds at the socket: the node credential client never
// connects to an address outside the metadata ranges and never uses a
// proxy, whatever URL it was given.
func TestCredentialClientDialGuard(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	src := &imdsSource{client: credcache.HTTPClient(netguard.MetadataTransport()), endpoint: "http://192.0.2.10"}
	_, _, err := src.fetch(context.Background())
	if !errors.Is(err, netguard.ErrMetadataBlocked) {
		t.Fatalf("err = %v, want ErrMetadataBlocked", err)
	}
}

// rotatingS3 is a minimal S3 that accepts DeleteObject signed with the
// credentials of the current generation only, and answers ExpiredToken to
// any other, as S3 does once temporary credentials have run out.
type rotatingS3 struct {
	t       *testing.T
	current atomic.Int32
	expired atomic.Int32 // Requests refused as expired.
}

func (r *rotatingS3) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	check := &fakeS3{creds: keyN(int(r.current.Load())), region: fakeTestRegion}
	if !strings.Contains(req.Header.Get("Authorization"), "Credential="+check.creds.AccessKeyID+"/") {
		r.expired.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `<Error><Code>ExpiredToken</Code><Message>The provided token has expired.</Message></Error>`)
		return
	}
	if code, msg := check.checkSignature(req); code != "" {
		r.t.Errorf("signature: %s %s", code, msg)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// End to end through the configuration: the store takes its credentials
// from STS, signs with them, and fetches new ones when S3 says they have
// expired, without the caller seeing a failure.
func TestS3WithWebIdentityCredentials(t *testing.T) {
	s3srv := &rotatingS3{t: t}
	s3srv.current.Store(1)
	s3http := httptest.NewServer(s3srv)
	defer s3http.Close()

	var issued atomic.Int32
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c := keyN(int(issued.Add(1)))
		fmt.Fprintf(w, stsOK, c.AccessKeyID, c.SecretAccessKey, c.SessionToken, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	}))
	defer sts.Close()

	env := map[string]string{envRoleARN: "arn:aws:iam::1:role/r", envWebIdentityTokenFile: writeToken(t, testIDToken)}
	store, err := newStore(context.Background(), config.Blob{Type: config.BlobS3, S3: &config.S3Blob{
		Endpoint: s3http.URL, Region: fakeTestRegion, Bucket: "stow-blobs", PathStyle: true, TempDir: t.TempDir(),
		Credentials: config.S3CredentialsWebIdentity,
		WebIdentity: config.S3WebIdentity{STSEndpoint: sts.URL},
	}}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if issued.Load() != 0 {
		t.Error("building the store asked STS; it must send no request")
	}

	d := Sum([]byte("hello"))
	ctx := context.Background()
	for range 3 {
		if err := store.Delete(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if issued.Load() != 1 {
		t.Fatalf("STS calls = %d, want 1 for three requests", issued.Load())
	}

	// The credentials run out at S3 before their stated expiry.
	s3srv.current.Store(2)
	if err := store.Delete(ctx, d); err != nil {
		t.Fatalf("Delete after the credentials expired: %v", err)
	}
	if issued.Load() != 2 || s3srv.expired.Load() != 1 {
		t.Errorf("STS calls = %d, expired answers = %d; want 2 and 1", issued.Load(), s3srv.expired.Load())
	}
}

// A store whose credentials cannot be fetched fails the request with a
// CredentialsError, without sending anything to S3 and without retrying
// as it would a transport failure.
func TestS3CredentialsFailureIsNotRetried(t *testing.T) {
	f := newFakeS3(t)
	opts := f.start(true)
	src := &fakeSource{next: func(int) (Credentials, time.Time, error) {
		return Credentials{}, time.Time{}, errors.New("no role")
	}}
	opts.Credentials = Credentials{}
	opts.CredentialsProvider = newCredentialCache(src, nil, nil)
	slept := 0
	opts.sleep = func(context.Context, time.Duration) error { slept++; return nil }
	s, err := NewS3(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	_, err = s.Stat(context.Background(), Sum([]byte("x")))
	var ce *CredentialsError
	if !errors.As(err, &ce) {
		t.Fatalf("Stat = %v, want a CredentialsError", err)
	}
	_, _, err = s.Get(context.Background(), Sum([]byte("x")))
	if !errors.As(err, &ce) {
		t.Fatalf("Get = %v, want a CredentialsError", err)
	}
	if slept != 0 || src.count() != 1 || len(f.log()) != 0 {
		t.Errorf("retries = %d, fetches = %d, S3 requests = %q; want 0, 1 and none", slept, src.count(), f.log())
	}
}

// Rotated credentials are picked up by the store: each request is signed
// with what the provider holds at that moment.
func TestS3SignsWithCurrentCredentials(t *testing.T) {
	f := newFakeS3(t)
	opts := f.start(true)
	clock := &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	var served []string
	src := &fakeSource{next: func(n int) (Credentials, time.Time, error) {
		served = append(served, fmt.Sprintf("fetch %d", n))
		return f.creds, clock.now().Add(time.Hour), nil
	}}
	opts.Credentials = Credentials{}
	opts.CredentialsProvider = newCredentialCache(src, clock.now, nil)
	s, err := NewS3(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	if _, err := s.Put(ctx, strings.NewReader("hello"), Digest{}); err != nil {
		t.Fatal(err)
	}
	clock.advance(56 * time.Minute)
	if ok, err := s.Exists(ctx, Sum([]byte("hello"))); err != nil || !ok {
		t.Fatalf("Exists = %v, %v", ok, err)
	}
	if len(served) != 2 {
		t.Errorf("fetches = %v, want one at first use and one inside the refresh window", served)
	}
}

// The caller that starts a fetch does not wait for it past its own
// context: a readiness check with a short deadline returns on time though
// the endpoint is stalled, and the fetch still completes for the others.
func TestCredentialCacheInitiatorHonoursItsContext(t *testing.T) {
	src := &fakeSource{
		started: make(chan struct{}, 4),
		release: make(chan struct{}),
		next:    func(n int) (Credentials, time.Time, error) { return keyN(n), time.Now().Add(time.Hour), nil },
	}
	c := newCredentialCache(src, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Retrieve(ctx)
	var ce *CredentialsError
	if !errors.As(err, &ce) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Retrieve = %v, want a CredentialsError wrapping the deadline", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Retrieve took %v with a 50ms deadline", took)
	}
	close(src.release)
	got, err := c.Retrieve(context.Background())
	if err != nil || got.AccessKeyID != "AK1" || src.count() != 1 {
		t.Fatalf("after the stall: %v, %v, %d fetches; want the first fetch's credentials", got, err, src.count())
	}
}

// An ExpiredToken answer to a request signed with credentials that have
// since been replaced does not discard the new ones.
func TestCredentialCacheInvalidateOnlyTheRefusedKey(t *testing.T) {
	src := &fakeSource{next: func(n int) (Credentials, time.Time, error) { return keyN(n), time.Now().Add(time.Hour), nil }}
	c := newCredentialCache(src, nil, nil)
	ctx := context.Background()
	if _, err := c.Retrieve(ctx); err != nil {
		t.Fatal(err)
	}
	c.invalidate("AK1") // Request A, signed with AK1, was refused.
	if got, _ := c.Retrieve(ctx); got.AccessKeyID != "AK2" {
		t.Fatalf("got %v, want new credentials after the refusal", got)
	}
	c.invalidate("AK1") // Request B's refusal arrives late.
	c.invalidate("")
	if got, _ := c.Retrieve(ctx); got.AccessKeyID != "AK2" || src.count() != 2 {
		t.Fatalf("got %v after %d fetches; a late refusal of AK1 must keep AK2", got, src.count())
	}
}

// slowProvider takes a while to answer, as a refresh at STS does.
type slowProvider struct {
	creds Credentials
	wait  time.Duration
}

func (p slowProvider) Retrieve(context.Context) (Credentials, error) {
	time.Sleep(p.wait)
	return p.creds, nil
}

// Delete's deadline fence (ADR 0038) holds when the request is sent, not
// only before the credentials are fetched: time spent fetching them counts.
func TestS3DeleteChecksDeadlineAfterCredentials(t *testing.T) {
	f := newFakeS3(t)
	opts := f.start(true)
	opts.ResponseHeaderTimeout = 250 * time.Millisecond // One attempt may take 5.25s.
	opts.CredentialsProvider = slowProvider{creds: f.creds, wait: 300 * time.Millisecond}
	opts.Credentials = Credentials{}
	s, err := NewS3(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Enough for an attempt now, not enough once the credentials arrive.
	ctx, cancel := context.WithTimeout(context.Background(), s.deleteBound+150*time.Millisecond)
	defer cancel()
	err = s.Delete(ctx, Sum([]byte("x")))
	if !errors.Is(err, ErrDeleteDeadline) {
		t.Fatalf("Delete = %v, want ErrDeleteDeadline", err)
	}
	if got := f.log(); len(got) != 0 {
		t.Fatalf("requests sent = %q, want none", got)
	}
	// With time to spare the delete goes through.
	if err := s.Delete(context.Background(), Sum([]byte("x"))); err != nil {
		t.Fatal(err)
	}
}

// A request that may not be retried (MaxRetries negative) still drops the
// credentials S3 refused, so the next request signs with new ones.
func TestS3ExpiredTokenInvalidatesWithoutRetryBudget(t *testing.T) {
	s3srv := &rotatingS3{t: t}
	s3srv.current.Store(2)
	srv := httptest.NewServer(s3srv)
	defer srv.Close()
	src := &fakeSource{next: func(n int) (Credentials, time.Time, error) { return keyN(n), time.Now().Add(time.Hour), nil }}
	s, err := NewS3(S3Options{
		Endpoint: srv.URL, Region: fakeTestRegion, Bucket: "stow-blobs", PathStyle: true, TempDir: t.TempDir(),
		CredentialsProvider: newCredentialCache(src, nil, nil), MaxRetries: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	d := Sum([]byte("x"))
	var se *S3Error
	if err := s.Delete(context.Background(), d); !errors.As(err, &se) || se.Code != "ExpiredToken" {
		t.Fatalf("first Delete = %v, want ExpiredToken (no retries allowed)", err)
	}
	if err := s.Delete(context.Background(), d); err != nil {
		t.Fatalf("second Delete = %v, want success with new credentials", err)
	}
	if src.count() != 2 {
		t.Errorf("fetches = %d, want 2", src.count())
	}
}

// What a credential endpoint sends back never reaches an error: neither
// through the transport's own error text (a redirect's Location, a
// malformed answer) nor as the role name instance metadata returned.
func TestCredentialErrorsHoldNoPeerText(t *testing.T) {
	t.Run("malformed response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 "+testSessionToken+"\r\nBad Header "+testSecretKey+"\r\n\r\n")
			_ = conn.Close()
		}))
		defer srv.Close()
		src := &podIdentitySource{client: credcache.HTTPClient(netguard.MetadataTransport()), url: srv.URL, tokenFile: writeToken(t, testIDToken)}
		_, _, err := src.fetch(context.Background())
		if err == nil || !strings.Contains(err.Error(), "details withheld") {
			t.Fatalf("err = %v, want the fixed transport diagnostic", err)
		}
		assertNoSecrets(t, err)
	})
	t.Run("role name", func(t *testing.T) {
		f := &fakeIMDS{role: "role-" + testSecretKey, doc: "{"}
		srv := httptest.NewServer(f)
		defer srv.Close()
		src := &imdsSource{client: credcache.HTTPClient(netguard.MetadataTransport()), endpoint: srv.URL}
		_, _, err := src.fetch(context.Background())
		if err == nil {
			t.Fatal("fetch succeeded")
		}
		assertNoSecrets(t, err)
	})
}

// A ranged read S3 refuses as expired drops the credentials it was signed
// with, as every other request does, so the next one signs with new ones.
func TestS3GetRangeExpiredTokenInvalidates(t *testing.T) {
	s3srv := &rotatingS3{t: t}
	s3srv.current.Store(2)
	srv := httptest.NewServer(s3srv)
	defer srv.Close()
	src := &fakeSource{next: func(n int) (Credentials, time.Time, error) { return keyN(n), time.Now().Add(time.Hour), nil }}
	s, err := NewS3(S3Options{
		Endpoint: srv.URL, Region: fakeTestRegion, Bucket: "stow-blobs", PathStyle: true, TempDir: t.TempDir(),
		CredentialsProvider: newCredentialCache(src, nil, nil), MaxRetries: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	d := Sum([]byte("x"))
	var se *S3Error
	if _, _, err := s.GetRange(context.Background(), d, 0, 1); !errors.As(err, &se) || se.Code != "ExpiredToken" {
		t.Fatalf("first GetRange = %v, want ExpiredToken (no retries allowed)", err)
	}
	// rotatingS3 answers 204 to the current credentials, which is no
	// answer to a GetObject; what matters is that they were accepted.
	se = nil
	if _, _, err := s.GetRange(context.Background(), d, 0, 1); err == nil || (errors.As(err, &se) && se.Code == "ExpiredToken") {
		t.Fatalf("second GetRange = %v, want a request signed with new credentials", err)
	}
	if src.count() != 2 || s3srv.expired.Load() != 1 {
		t.Errorf("fetches = %d, refused as expired = %d; want 2 and 1", src.count(), s3srv.expired.Load())
	}
}

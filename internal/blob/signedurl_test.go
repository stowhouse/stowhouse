package blob

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

// TestPresignS3Example is the example of the S3 documentation,
// "Authenticating Requests: Using Query Parameters (AWS Signature Version
// 4)".
func TestPresignS3Example(t *testing.T) {
	u := mustURL(t, "https://examplebucket.s3.amazonaws.com/test.txt")
	s := sigV4Signer{region: "us-east-1", creds: Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}} //nolint:gosec // The documentation's example key.
	s.presign(u, nil, time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC), 24*time.Hour)
	const want = "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404" //nolint:gosec // The same.
	if u.String() != want {
		t.Errorf("presigned URL\n%s\nwant\n%s", u, want)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

var (
	signedNow  = time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	signedBlob = []byte("hello")
)

func atSignedNow() time.Time { return signedNow }

// The URLs below, for signedBlob at signedNow, were made with the vendors'
// SDKs (aws-sdk-go-v2 v1.47.5, azblob v1.6.0, the last
// that signs a user delegation SAS of our service version) from the same input.

func TestSignURLS3MatchesSDK(t *testing.T) {
	s, err := NewS3(S3Options{Endpoint: "http://10.0.0.7:9000", Region: "eu-west-1", Bucket: "stow-blobs", Prefix: "prod/", TempDir: t.TempDir(), now: atSignedNow,
		Credentials: Credentials{AccessKeyID: "AKFAKE", SecretAccessKey: "fake/secret", SessionToken: "fake+token/=="}, //nolint:gosec // Not a real key.
		SignedURLs:  &SignedURLOptions{Endpoint: "https://s3.eu-west-1.amazonaws.com", Lifetime: 5 * time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.SignURL(t.Context(), Sum(signedBlob), 5)
	if err != nil {
		t.Fatal(err)
	}
	const want = "https://stow-blobs.s3.eu-west-1.amazonaws.com/prod/sha256/2c/2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKFAKE%2F20261121%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Date=20261121T115900Z&X-Amz-Expires=360&X-Amz-Security-Token=fake%2Btoken%2F%3D%3D&X-Amz-SignedHeaders=host&response-cache-control=no-store&response-content-disposition=attachment&response-content-type=application%2Foctet-stream&X-Amz-Signature=1f4ffb412c5988ec726e540849652bcf84d5bdaf926f0a7faf6a2a462e65d255"
	if u.String() != want {
		t.Errorf("SignURL\n%s\nwant\n%s", u, want)
	}
}

func TestAzureSASMatchesSDK(t *testing.T) {
	name := blobKey("prod/", Sum(signedBlob))
	a := &azureAPI{account: "stowblobs", base: "/stowblobs/blobs", key: []byte("an account key for tests")}
	const common = "rscc=no-store&rscd=attachment&rsct=application%2Foctet-stream&se=2026-11-21T12%3A05%3A00Z"
	for _, tt := range []struct {
		name string
		key  *delegationKey
		want string
	}{
		{"account key", nil, common + "&sig=o36Wd0glkq1AKMIAp8KODPbqE12fyzeYtypQF%2FI8wg8%3D&sp=r&spr=https&sr=b&sv=2023-11-03"},
		{"user delegation", &delegationKey{value: []byte("a user delegation key"), oid: "11111111-1111-1111-1111-111111111111", tid: "22222222-2222-2222-2222-222222222222",
			start: "2026-11-21T11:59:00Z", expiry: "2026-11-21T18:00:00Z", service: "b", version: "2023-11-03"},
			common + "&sig=KQxPB6YAROZRTjwjxnULDmqekjb3mdIUNiARjdErDE8%3D&ske=2026-11-21T18%3A00%3A00Z&skoid=11111111-1111-1111-1111-111111111111&sks=b&skt=2026-11-21T11%3A59%3A00Z&sktid=22222222-2222-2222-2222-222222222222&skv=2023-11-03&sp=r&spr=https&sr=b&sv=2023-11-03"},
	} {
		if got := a.sas(name, signedNow.Add(5*time.Minute), "https", tt.key).Encode(); got != tt.want {
			t.Errorf("%s:\n%s\nwant\n%s", tt.name, got, tt.want)
		}
	}
}

// TestGoogleV4Conformance uses cases of
// github.com/googleapis/conformance-tests, storage/v1/v4_signatures.json. The
// test key they sign with is not kept here, so the string to sign is
// compared.
func TestGoogleV4Conformance(t *testing.T) {
	const email = "test-iam-credentials@dummy-project-id.iam.gserviceaccount.com"
	feb, mar := time.Date(2019, 2, 1, 9, 0, 0, 0, time.UTC), time.Date(2019, 3, 1, 9, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name, path string
		query      url.Values
		at         time.Time
		expires    time.Duration
		wantHash   string
		wantQuery  string
	}{
		{"Simple GET", "/test-bucket/test-object", nil, feb, 10 * time.Second, "00e2fb794ea93d7adb703edaebdd509821fcc7d4f1a79ac5c8d2b394df109320",
			"X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=test-iam-credentials%40dummy-project-id.iam.gserviceaccount.com%2F20190201%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20190201T090000Z&X-Goog-Expires=10&X-Goog-SignedHeaders=host&X-Goog-Signature=736967"},
		{"Vary expiration and timestamp", "/test-bucket/test-object", nil, mar, 20 * time.Second, "779f19fdb6fd381390e2d5af04947cf21750277ee3c20e0c97b7e46a1dff8907", ""},
		{"Forward Slashes should not be stripped", "/test-bucket//path/with/slashes/under_score/amper&sand/file.ext", nil, feb, 10 * time.Second,
			"63c601ecd6ccfec84f1113fc906609cbdf7651395f4300cecd96ddd2c35164f8", ""},
		{"Query Parameter Encoding", "/test-bucket/test-object", url.Values{"aA0é/=%-_.~": {"~ ._-%=/é0Aa"}}, feb, 10 * time.Second,
			"448f96c23dafa8210900554e138b2b5fd55bc53ef53b8637cecc3edec45a8fcf",
			"X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=test-iam-credentials%40dummy-project-id.iam.gserviceaccount.com%2F20190201%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20190201T090000Z&X-Goog-Expires=10&X-Goog-SignedHeaders=host&aA0%C3%A9%2F%3D%25-_.~=~%20._-%25%3D%2F%C3%A90Aa&X-Goog-Signature=736967"},
	} {
		u := &url.URL{Scheme: "https", Host: "storage.googleapis.com", Path: tt.path, RawPath: uriEncode(tt.path, false)}
		var signed string
		err := signGoogleV4(u, tt.query, email, func(b []byte) ([]byte, error) { signed = string(b); return []byte("sig"), nil }, tt.at, tt.expires)
		if err != nil {
			t.Fatal(err)
		}
		want := "GOOG4-RSA-SHA256\n" + tt.at.Format("20060102T150405Z") + "\n" + tt.at.Format("20060102") + "/auto/storage/goog4_request\n" + tt.wantHash
		if signed != want {
			t.Errorf("%s: signed\n%s\nwant\n%s", tt.name, signed, want)
		}
		if tt.wantQuery != "" && u.RawQuery != tt.wantQuery {
			t.Errorf("%s: query\n%s\nwant\n%s", tt.name, u.RawQuery, tt.wantQuery)
		}
	}
}

// testClock is a clock that a store and its fake share.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock { return &testClock{t: time.Now().Truncate(time.Second)} }

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type rsaSigner struct {
	key *rsa.PrivateKey
	err error
}

const signerEmail = "stowhouse@test-project.iam.gserviceaccount.com"

func (s rsaSigner) Signer() (string, func([]byte) ([]byte, error), error) {
	return signerEmail, func(b []byte) ([]byte, error) {
		sum := sha256.Sum256(b)
		return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	}, s.err
}

// signingFake is what the test needs of a fake.
type signingFake interface {
	http.Handler
	Refused() []string
}

// signingStores builds each kind of store that signs, on a fake with the
// same clock, with URLs for blobs of 5 bytes and more that live 5 minutes.
func signingStores(t *testing.T) map[string]func(t *testing.T, c *testClock) (Store, signingFake) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(t *testing.T, h http.Handler) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	signed := func(url string) *SignedURLOptions {
		return &SignedURLOptions{Endpoint: url, Lifetime: 5 * time.Minute, MinSize: 5}
	}
	azure := func(tweak func(*AzureOptions, *fakecloud.Azure)) func(*testing.T, *testClock) (Store, signingFake) {
		return func(t *testing.T, c *testClock) (Store, signingFake) {
			f := fakecloud.NewAzure(t)
			f.Now, f.Tokens = c.now, &fakecloud.Tokens{}
			url := serve(t, f)
			o := AzureOptions{CloudOptions: testCloudOptions(t), Endpoint: url, Account: f.Account, Container: f.Container}
			o.SignedURLs, o.now = signed(url), c.now
			tweak(&o, f)
			f.PathStyle = o.PathStyle
			s, err := NewAzure(o)
			if err != nil {
				t.Fatal(err)
			}
			return s, f
		}
	}
	return map[string]func(*testing.T, *testClock) (Store, signingFake){
		"s3": func(t *testing.T, c *testClock) (Store, signingFake) {
			f := fakecloud.NewS3(t)
			f.Now, f.SessionToken = c.now, "session+token/="
			url := serve(t, f)
			s, err := NewS3(S3Options{Endpoint: url, Region: f.Region, Bucket: f.Bucket, Prefix: "a b/", PathStyle: true, TempDir: t.TempDir(), now: c.now,
				Credentials: Credentials{AccessKeyID: f.AccessKeyID, SecretAccessKey: f.SecretAccessKey, SessionToken: f.SessionToken}, SignedURLs: signed(url)})
			if err != nil {
				t.Fatal(err)
			}
			return s, f
		},
		"azure account key": azure(func(o *AzureOptions, f *fakecloud.Azure) { o.AccountKey = f.KeyText() }),
		"azure user delegation": azure(func(o *AzureOptions, f *fakecloud.Azure) {
			o.Tokens, o.TokenName, o.PathStyle = &tokensOf{t: f.Tokens, ttl: 48 * time.Hour}, "test-identity", true
		}),
		"gcs": func(t *testing.T, c *testClock) (Store, signingFake) {
			f := fakecloud.NewGCS(t)
			f.Now, f.SignEmail, f.SignKey = c.now, signerEmail, &key.PublicKey
			url := serve(t, f)
			o := GCSOptions{CloudOptions: testCloudOptions(t), Endpoint: url, Bucket: f.Bucket, Tokens: &tokensOf{t: f.Tokens}, TokenName: "test-identity", URLSigner: rsaSigner{key: key}}
			o.SignedURLs, o.now = signed(url), c.now
			s, err := NewGCS(o)
			if err != nil {
				t.Fatal(err)
			}
			return s, f
		},
	}
}

// answer is what a store said to fetch.
type answer struct {
	StatusCode int
	Header     http.Header
}

// fetch sends one request without credentials, for a range unless rng is "".
func fetch(t *testing.T, method, url, rng string) (answer, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rng != "" {
		req.Header.Set("Range", rng)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{resp.StatusCode, resp.Header}, string(b)
}

func TestSignURL(t *testing.T) { testSignURL(t, false) }

// TestAzureSignURL is apart from TestSignURL for its name: with fips140=only
// Azure's uploads fail, and the Makefile leaves out the tests called TestAzure.
func TestAzureSignURL(t *testing.T) { testSignURL(t, true) }

func testSignURL(t *testing.T, azure bool) {
	for name, open := range signingStores(t) {
		if strings.HasPrefix(name, "azure ") != azure {
			continue
		}
		t.Run(name, func(t *testing.T) {
			c := newTestClock()
			s, f := open(t, c)
			t.Cleanup(func() { _ = s.Close() })
			content := []byte("<html>a layer</html>")
			info, err := s.Put(t.Context(), bytes.NewReader(content), Digest{})
			if err != nil {
				t.Fatal(err)
			}
			signer := s.(URLSigner)
			u, err := signer.SignURL(t.Context(), info.Digest, info.Size)
			if err != nil || u == nil {
				t.Fatalf("SignURL = %v, %v", u, err)
			}
			resp, body := fetch(t, http.MethodGet, u.String(), "")
			if resp.StatusCode != http.StatusOK || body != string(content) {
				t.Fatalf("GET = %d %q; refused: %q", resp.StatusCode, body, f.Refused())
			}
			if ct, cd := resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"); ct != "application/octet-stream" || cd != "attachment" {
				t.Errorf("Content-Type %q, Content-Disposition %q", ct, cd)
			}
			if resp, body := fetch(t, http.MethodGet, u.String(), "bytes=1-4"); resp.StatusCode != http.StatusPartialContent || body != "html" {
				t.Errorf("range = %d %q", resp.StatusCode, body)
			}

			// Nothing of it can be changed: not the blob, nor the headers.
			other := Sum([]byte("other")).Hex()
			for _, changed := range []string{
				strings.ReplaceAll(strings.ReplaceAll(u.String(), info.Digest.Hex(), other), "/"+info.Digest.Hex()[:2]+"/", "/"+other[:2]+"/"),
				strings.Replace(u.String(), "octet-stream", "xhtml", 1),
			} {
				if changed == u.String() {
					t.Fatal("the URL was not changed")
				}
				if resp, _ := fetch(t, http.MethodGet, changed, ""); resp.StatusCode != http.StatusForbidden {
					t.Errorf("changed URL = %d, want 403", resp.StatusCode)
				}
			}
			if resp, _ := fetch(t, http.MethodDelete, u.String(), ""); resp.StatusCode < 400 {
				t.Errorf("DELETE = %d", resp.StatusCode)
			}

			c.add(5*time.Minute - time.Second)
			if resp, _ := fetch(t, http.MethodGet, u.String(), ""); resp.StatusCode != http.StatusOK {
				t.Errorf("just before the end = %d; refused: %q", resp.StatusCode, f.Refused())
			}
			c.add(time.Second)
			if resp, _ := fetch(t, http.MethodGet, u.String(), ""); resp.StatusCode != http.StatusForbidden {
				t.Errorf("after the end = %d, want 403", resp.StatusCode)
			}

			if u, err := signer.SignURL(t.Context(), info.Digest, 4); u != nil || err != nil {
				t.Errorf("below min_size: %v, %v", u != nil, err)
			}
			if _, err := signer.SignURL(t.Context(), Digest{}, 10); !errors.Is(err, ErrInvalidDigest) {
				t.Errorf("zero digest: %v", err)
			}
		})
	}
}

// TestSignURLUnconfigured: stores sign only when told to.
func TestSignURLUnconfigured(t *testing.T) {
	az, _ := newTestAzure(t, nil)
	gcs, _ := newTestGCS(t, nil)
	s3, err := NewS3(S3Options{Region: "r", Bucket: "bucket", TempDir: t.TempDir(), Credentials: Credentials{AccessKeyID: "a", SecretAccessKey: "b"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []URLSigner{s3, az, gcs} {
		if u, err := s.SignURL(t.Context(), Sum(signedBlob), 1<<40); u != nil || err != nil {
			t.Errorf("%T: %v, %v", s, u != nil, err)
		}
	}
	if _, ok := any((*FS)(nil)).(URLSigner); ok {
		t.Error("FS signs URLs")
	}
}

func TestSignedURLOptionsRefused(t *testing.T) {
	for _, o := range []SignedURLOptions{
		{Endpoint: "", Lifetime: time.Hour},
		{Endpoint: "s3.example.com", Lifetime: time.Hour},
		{Endpoint: "https://s3.example.com/path", Lifetime: time.Hour},
		{Endpoint: "https://user@s3.example.com", Lifetime: time.Hour},
		{Endpoint: "https://s3.example.com", Lifetime: 59 * time.Second},
	} {
		if _, err := NewS3(S3Options{Region: "r", Bucket: "bucket", TempDir: t.TempDir(), Credentials: Credentials{AccessKeyID: "a", SecretAccessKey: "b"}, SignedURLs: &o}); err == nil {
			t.Errorf("%+v was accepted", o)
		}
	}
	_, err := NewGCS(GCSOptions{CloudOptions: CloudOptions{TempDir: t.TempDir(), SignedURLs: &SignedURLOptions{Endpoint: "https://storage.googleapis.com", Lifetime: time.Hour}},
		Endpoint: "https://storage.googleapis.com", Bucket: "bucket", Tokens: &tokensOf{}})
	if err == nil || !strings.Contains(err.Error(), "service account key") {
		t.Errorf("gcs without a key: %v", err)
	}
}

// TestSignedHost: the host is signed as clients send it, without the
// scheme's own port.
func TestSignedHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://S3.Example.com:443/": "s3.example.com", "http://127.0.0.1:80": "127.0.0.1",
		"https://s3.example.com:9000": "s3.example.com:9000", "https://s3.example.com:80": "s3.example.com:80",
	} {
		s, err := newURLSigning(&SignedURLOptions{Endpoint: in, Lifetime: time.Hour}, nil)
		if err != nil || s.endpoint.Host != want {
			t.Errorf("%s: %+v, %v, want host %s", in, s, err, want)
		}
	}
}

// expiringSource is a source of credentials that live for ttl.
type expiringSource struct {
	c   *testClock
	ttl time.Duration
	err error
}

func (expiringSource) name() string { return "test" }
func (s expiringSource) fetch(context.Context) (Credentials, time.Time, error) {
	return Credentials{AccessKeyID: "AK", SecretAccessKey: "a secret of some length", SessionToken: "ST"}, s.c.now().Add(s.ttl), s.err
}

// TestSignURLCredentialExpiry: a URL does not outlive the credentials that
// signed it, and none is made for less than a minute.
func TestSignURLCredentialExpiry(t *testing.T) {
	for _, tt := range []struct {
		ttl  time.Duration
		want string // X-Amz-Expires, with the minute the date is set back.
	}{
		{time.Hour, "660"},
		{4*time.Minute + 500*time.Millisecond, "300"},
		{time.Minute, "120"},
		{59 * time.Second, ""},
	} {
		c := newTestClock()
		s, err := NewS3(S3Options{Region: "r", Bucket: "bucket", TempDir: t.TempDir(), now: c.now,
			CredentialsProvider: newCredentialCache(expiringSource{c: c, ttl: tt.ttl}, c.now, nil),
			SignedURLs:          &SignedURLOptions{Endpoint: "https://s3.example.com", Lifetime: 10 * time.Minute}})
		if err != nil {
			t.Fatal(err)
		}
		u, err := s.SignURL(t.Context(), Sum(signedBlob), 5)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if u != nil {
			got = u.Query().Get("X-Amz-Expires")
			if u.Query().Get("X-Amz-Security-Token") != "ST" {
				t.Errorf("no session token in the URL")
			}
		}
		if got != tt.want {
			t.Errorf("credentials for %s: X-Amz-Expires %q, want %q", tt.ttl, got, tt.want)
		}
	}
	c := newTestClock()
	s, err := NewS3(S3Options{Region: "r", Bucket: "bucket", TempDir: t.TempDir(), CredentialsProvider: newCredentialCache(expiringSource{c: c, err: errors.New("no role")}, c.now, nil),
		SignedURLs: &SignedURLOptions{Endpoint: "https://s3.example.com", Lifetime: 10 * time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	var ce *CredentialsError
	if u, err := s.SignURL(t.Context(), Sum(signedBlob), 5); u != nil || !errors.As(err, &ce) {
		t.Errorf("without credentials: %v, %v", u != nil, err)
	}
}

// TestAzureDelegationKey: one key signs many URLs, and an identity that may
// not have one is told which role it lacks.
func TestAzureDelegationKey(t *testing.T) {
	c := newTestClock()
	st, fake := signingStores(t)["azure user delegation"](t, c)
	s, f := st.(*Azure), fake.(*fakecloud.Azure)
	d := Sum(signedBlob)
	expiry := func() time.Duration {
		t.Helper()
		u, err := s.SignURL(t.Context(), d, 5)
		if err != nil || u == nil {
			t.Fatalf("SignURL = %v, %v", u != nil, err)
		}
		e, err := time.Parse(time.RFC3339, u.Query().Get("se"))
		if err != nil {
			t.Fatal(err)
		}
		return e.Sub(c.now())
	}
	for range 3 {
		if got := expiry(); got != 5*time.Minute {
			t.Errorf("the URL lives %s", got)
		}
	}
	if n := f.Count("POST ?comp=userdelegationkey"); n != 1 {
		t.Errorf("%d keys were asked for, want 1", n)
	}
	c.add(delegationKeyLife - time.Minute)
	expiry()
	if n := f.Count("POST ?comp=userdelegationkey"); n != 2 {
		t.Errorf("%d keys were asked for after the first was old, want 2", n)
	}

	st, fake = signingStores(t)["azure user delegation"](t, c)
	fake.(*fakecloud.Azure).NoDelegation = true
	if u, err := st.(URLSigner).SignURL(t.Context(), d, 5); u != nil || err == nil || !strings.Contains(err.Error(), "Storage Blob Delegator") {
		t.Errorf("without the right: %v, %v", u != nil, err)
	}
}

func TestParseDelegationKeyWithholdsAnswer(t *testing.T) {
	for _, body := range []string{"SECRET", "<UserDelegationKey><Value>SECRET!</Value></UserDelegationKey>",
		"<UserDelegationKey><SignedExpiry>2026-11-21T18:00:00Z</SignedExpiry><Value>" + base64.StdEncoding.EncodeToString([]byte("SECRET")) + "</Value></UserDelegationKey>"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		o := AzureOptions{CloudOptions: testCloudOptions(t), Endpoint: srv.URL, Account: "stowblobs", Container: "blobs", Tokens: &tokensOf{t: &fakecloud.Tokens{}}}
		o.SignedURLs = &SignedURLOptions{Endpoint: srv.URL, Lifetime: time.Hour}
		s, err := NewAzure(o)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.SignURL(t.Context(), Sum(signedBlob), 5)
		if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "U0VDUkVU") {
			t.Errorf("%q: %v", body, err)
		}
		srv.Close()
	}
}

// TestDualSignURL: the store that has the blob signs.
func TestDualSignURL(t *testing.T) {
	open := func(host string) *S3 {
		f := fakecloud.NewS3(t)
		srv := httptest.NewServer(f)
		t.Cleanup(srv.Close)
		o := S3Options{Endpoint: srv.URL, Region: f.Region, Bucket: f.Bucket, PathStyle: true, TempDir: t.TempDir(), Credentials: Credentials{AccessKeyID: f.AccessKeyID, SecretAccessKey: f.SecretAccessKey}}
		if host != "" {
			o.SignedURLs = &SignedURLOptions{Endpoint: "https://" + host, Lifetime: time.Hour}
		}
		s, err := NewS3(o)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	put := func(s Store, content string) Digest {
		info, err := s.Put(t.Context(), strings.NewReader(content), Digest{})
		if err != nil {
			t.Fatal(err)
		}
		return info.Digest
	}
	fs, err := NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b, silent := open("new.example.com"), open("old.example.com"), open("")
	inA, inB, inSilent, inFS := put(a, "a"), put(b, "b"), put(silent, "s"), put(fs, "f")
	for _, tt := range []struct {
		name     string
		dual     *Dual
		d        Digest
		wantHost string
		wantErr  error
	}{
		{"in the first", NewDual(a, b), inA, "new.example.com", nil},
		{"in the second", NewDual(a, b), inB, "old.example.com", nil},
		{"in neither", NewDual(a, b), inFS, "", ErrNotFound},
		{"in one that does not sign", NewDual(a, silent), inSilent, "", nil},
		{"in an fs store", NewDual(a, fs), inFS, "", nil},
	} {
		u, err := tt.dual.SignURL(t.Context(), tt.d, 1)
		host := ""
		if u != nil {
			host = u.Host
		}
		if host != tt.wantHost || !errors.Is(err, tt.wantErr) {
			t.Errorf("%s: host %q, %v", tt.name, host, err)
		}
	}
}

func TestPresignKeepsSignatureLast(t *testing.T) {
	// The signature is appended, not sorted in, so what was signed is what
	// stands before it.
	u := mustURL(t, "https://h/b/k")
	(&sigV4Signer{region: "r", creds: Credentials{AccessKeyID: "a", SecretAccessKey: "a secret of some length"}}).presign(u, url.Values{"z": {"1 2"}}, signedNow, time.Minute)
	before, sig, ok := strings.Cut(u.RawQuery, "&X-Amz-Signature=")
	if raw, err := hex.DecodeString(sig); !ok || err != nil || len(raw) != sha256.Size || !strings.HasSuffix(before, "&z=1%202") {
		t.Errorf("query %s", u.RawQuery)
	}
}

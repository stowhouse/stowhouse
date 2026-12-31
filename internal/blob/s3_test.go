package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestS3(t *testing.T, pathStyle bool, tweak func(*S3Options)) (*S3, *fakeS3) {
	t.Helper()
	f := newFakeS3(t)
	opts := f.start(pathStyle)
	if tweak != nil {
		tweak(&opts)
	}
	s, err := NewS3(opts)
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, f
}

func TestS3Store(t *testing.T) {
	for _, style := range []struct {
		name      string
		pathStyle bool
	}{{"path style", true}, {"virtual host", false}} {
		t.Run(style.name, func(t *testing.T) {
			testStore(t, func(t *testing.T) Store {
				s, _ := newTestS3(t, style.pathStyle, func(o *S3Options) { o.MultipartThreshold = 1 << 20 })
				return s
			})
		})
	}
}

func TestS3KeyLayoutAndPrefix(t *testing.T) {
	s, f := newTestS3(t, true, func(o *S3Options) { o.Prefix = "prod env/$x+y:" })
	info, err := s.Put(context.Background(), strings.NewReader("hello"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	key := "prod env/$x+y:sha256/2c/2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if got, ok := f.object(key); !ok || string(got) != "hello" {
		t.Fatalf("object %q = %q, %v; requests %q", key, got, ok, f.log())
	}
	if s.key(info.Digest) != key {
		t.Errorf("key = %q", s.key(info.Digest))
	}
}

func TestS3PutSkipsExisting(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := context.Background()
	for range 2 {
		if _, err := s.Put(ctx, strings.NewReader("once"), Digest{}); err != nil {
			t.Fatal(err)
		}
	}
	puts := 0
	for _, r := range f.log() {
		if strings.HasPrefix(r, "PUT ") {
			puts++
		}
	}
	if puts != 1 {
		t.Errorf("PutObject sent %d times, want 1: %q", puts, f.log())
	}
}

func TestS3Multipart(t *testing.T) {
	s, f := newTestS3(t, false, func(o *S3Options) {
		o.MultipartThreshold = 1
		o.PartSize = 1 // Raised to the 5 MiB minimum.
	})
	content := make([]byte, 2*s3MinPartSize+123)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	info, err := s.Put(ctx, bytes.NewReader(content), Sum(content))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, ok := f.object(s.key(info.Digest))
	if !ok || !bytes.Equal(got, content) {
		t.Fatalf("assembled object wrong (%d bytes, ok %v)", len(got), ok)
	}
	parts := 0
	for _, r := range f.log() {
		if strings.HasPrefix(r, "PUT ") && strings.Contains(r, "partNumber=") {
			parts++
		}
	}
	if parts != 3 {
		t.Errorf("uploaded %d parts, want 3: %q", parts, f.log())
	}
	if f.openUploads() != 0 {
		t.Errorf("%d uploads left open", f.openUploads())
	}
}

func TestS3MultipartFailureAborts(t *testing.T) {
	tests := []struct {
		name      string
		intercept func(w http.ResponseWriter, r *http.Request) bool
		wantCode  string
	}{
		{
			name: "part rejected",
			intercept: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Query().Get("partNumber") == "2" {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, `<Error><Code>InternalError</Code><Message>try again</Message></Error>`)
					return true
				}
				return false
			},
			wantCode: "InternalError",
		},
		{
			name: "complete returns 200 with an error document",
			intercept: func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodPost && r.URL.Query().Has("uploadId") {
					_, _ = io.WriteString(w, `<?xml version="1.0"?>`+"\n"+`<Error><Code>SlowDown</Code><Message>reduce rate</Message></Error>`)
					return true
				}
				return false
			},
			wantCode: "SlowDown",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, f := newTestS3(t, true, func(o *S3Options) { o.MultipartThreshold, o.PartSize = 1, 1 })
			f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool { return tt.intercept(w, r) }
			content := make([]byte, 2*s3MinPartSize+1)
			_, err := s.Put(context.Background(), bytes.NewReader(content), Digest{})
			var s3err *S3Error
			if !errors.As(err, &s3err) || s3err.Code != tt.wantCode {
				t.Fatalf("Put error = %v, want S3Error %s", err, tt.wantCode)
			}
			if f.openUploads() != 0 {
				t.Errorf("upload not aborted; requests %q", f.log())
			}
			if _, ok := f.object(s.key(Sum(content))); ok {
				t.Error("object exists after failed upload")
			}
		})
	}
}

func TestS3Errors(t *testing.T) {
	ctx := context.Background()
	d := Sum([]byte("x"))
	tests := []struct {
		name     string
		status   int
		body     string
		op       func(*S3) error
		wantCode string
	}{
		{
			name: "access denied on get", status: http.StatusForbidden,
			body: `<Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>R1</RequestId></Error>`,
			op:   func(s *S3) error { _, _, err := s.Get(ctx, d); return err }, wantCode: "AccessDenied",
		},
		{
			name: "forbidden head has no body", status: http.StatusForbidden,
			op: func(s *S3) error { _, err := s.Exists(ctx, d); return err }, wantCode: "Forbidden",
		},
		{
			name: "non-XML proxy error", status: http.StatusBadGateway, body: "<html>bad gateway</html>",
			op: func(s *S3) error { return s.Delete(ctx, d) }, wantCode: "BadGateway",
		},
		{
			name: "redirect is not followed", status: http.StatusMovedPermanently,
			body: `<Error><Code>PermanentRedirect</Code><Message>use the right endpoint</Message></Error>`,
			op:   func(s *S3) error { _, _, err := s.Get(ctx, d); return err }, wantCode: "PermanentRedirect",
		},
		{
			name: "put rejected", status: http.StatusBadRequest,
			body: `<Error><Code>XAmzContentSHA256Mismatch</Code></Error>`,
			op: func(s *S3) error {
				_, err := s.Put(ctx, strings.NewReader("y"), Digest{})
				return err
			}, wantCode: "XAmzContentSHA256Mismatch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, f := newTestS3(t, true, nil)
			f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
				if tt.name == "put rejected" && r.Method != http.MethodPut {
					return false
				}
				if tt.status == http.StatusMovedPermanently {
					w.Header().Set("Location", "http://elsewhere.invalid/")
				}
				w.WriteHeader(tt.status)
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(w, tt.body)
				}
				return true
			}
			err := tt.op(s)
			var s3err *S3Error
			if !errors.As(err, &s3err) || s3err.Code != tt.wantCode || s3err.StatusCode != tt.status {
				t.Fatalf("error = %v, want S3Error %d %s", err, tt.status, tt.wantCode)
			}
			if errors.Is(err, ErrNotFound) {
				t.Error("error must not be ErrNotFound")
			}
		})
	}
}

func TestS3GetDetectsCorruption(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := context.Background()
	info, err := s.Put(ctx, strings.NewReader("original"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f.setObject(s.key(info.Digest), []byte("0riginal"))
	rc, _, err := s.Get(ctx, info.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := io.ReadAll(rc); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("read error = %v", err)
	}
}

func TestS3WrongCredentialsRejected(t *testing.T) {
	s, _ := newTestS3(t, true, func(o *S3Options) { o.Credentials.SecretAccessKey = "wrong" })
	_, _, err := s.Get(context.Background(), Sum([]byte("x")))
	var s3err *S3Error
	if !errors.As(err, &s3err) || s3err.Code != "SignatureDoesNotMatch" {
		t.Fatalf("error = %v, want SignatureDoesNotMatch", err)
	}
}

func TestS3UserAgent(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.UserAgent()
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	s, err := NewS3(S3Options{Endpoint: srv.URL, Region: "r", Bucket: "bkt", PathStyle: true,
		Credentials: Credentials{AccessKeyID: "a", SecretAccessKey: "b"}, UserAgent: "stowhouse/1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if ok, err := s.Exists(context.Background(), Sum([]byte("x"))); ok || err != nil {
		t.Fatalf("Exists = %v, %v", ok, err)
	}
	if got != "stowhouse/1.2.3" {
		t.Errorf("User-Agent = %q", got)
	}
}

func TestNewS3Validation(t *testing.T) {
	creds := Credentials{AccessKeyID: "a", SecretAccessKey: "b"}
	tests := []struct {
		name string
		opts S3Options
		ok   bool
	}{
		{"aws default endpoint", S3Options{Region: "eu-west-1", Bucket: "bkt", Credentials: creds}, true},
		{"endpoint with slash", S3Options{Endpoint: "https://minio:9000/", Region: "r", Bucket: "bkt", Credentials: creds}, true},
		{"no region", S3Options{Bucket: "bkt", Credentials: creds}, false},
		{"no bucket", S3Options{Region: "r", Credentials: creds}, false},
		{"no credentials", S3Options{Region: "r", Bucket: "bkt"}, false},
		{"prefix slash", S3Options{Region: "r", Bucket: "bkt", Credentials: creds, Prefix: "/p"}, false},
		{"endpoint path", S3Options{Endpoint: "https://h/x", Region: "r", Bucket: "bkt", Credentials: creds}, false},
		{"endpoint scheme", S3Options{Endpoint: "ftp://h", Region: "r", Bucket: "bkt", Credentials: creds}, false},
		{"endpoint userinfo", S3Options{Endpoint: "https://u@h", Region: "r", Bucket: "bkt", Credentials: creds}, false},
		{"endpoint unparsable", S3Options{Endpoint: "http://[::1", Region: "r", Bucket: "bkt", Credentials: creds}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewS3(tt.opts)
			if (err == nil) != tt.ok {
				t.Fatalf("NewS3 error = %v, want ok %v", err, tt.ok)
			}
			if s != nil {
				_ = s.Close()
			}
		})
	}
	s, err := NewS3(S3Options{Region: "eu-west-1", Bucket: "bkt", Credentials: creds})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.objectURL("k", "").String(); got != "https://bkt.s3.eu-west-1.amazonaws.com/k" {
		t.Errorf("default URL = %s", got)
	}
}

// A Put of content whose object is already stored leaves a corrupted
// object as it is; with WithRewrite it uploads the content over it.
func TestS3PutRewriteRepairsCorruptObject(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := context.Background()
	info, err := s.Put(ctx, strings.NewReader("original"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f.setObject(s.key(info.Digest), []byte("0riginal"))
	read := func() error {
		rc, _, err := s.Get(ctx, info.Digest)
		if err != nil {
			return err
		}
		defer rc.Close()
		_, err = io.ReadAll(rc)
		return err
	}

	if _, err := s.Put(ctx, strings.NewReader("original"), Digest{}); err != nil {
		t.Fatal(err)
	}
	if err := read(); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("after a plain Put: read error = %v, want the object still corrupt", err)
	}
	got, err := s.Put(WithRewrite(ctx), strings.NewReader("original"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest != info.Digest {
		t.Errorf("rewrite stored %s, want %s", got.Digest, info.Digest)
	}
	if err := read(); err != nil {
		t.Errorf("after a rewriting Put: read error = %v", err)
	}
}

// A Put of content whose object is stored at another size replaces the
// object: content addressed by its digest has one size, so the stored
// object is damaged (truncated, say), and the content just hashed is
// sound. An object of the same size is left as it is, with no upload.
func TestS3PutRepairsResizedObject(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := context.Background()
	const content = "sound layer!"
	info, err := s.Put(ctx, strings.NewReader(content), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	key := s.key(info.Digest)
	puts := func() (n int) {
		for _, r := range f.log() {
			if strings.HasPrefix(r, "PUT ") {
				n++
			}
		}
		return n
	}
	before := puts()
	if _, err := s.Put(ctx, strings.NewReader(content), info.Digest); err != nil {
		t.Fatal(err)
	}
	if n := puts() - before; n != 0 {
		t.Errorf("a Put over a sound object uploaded %d times, want 0", n)
	}
	for what, damaged := range map[string]string{"truncated": content[:4], "grown": content + "tail", "empty": ""} {
		f.setObject(key, []byte(damaged))
		got, err := s.Put(ctx, strings.NewReader(content), info.Digest)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got.Digest != info.Digest || got.Size != int64(len(content)) {
			t.Errorf("%s: Put = %+v", what, got)
		}
		if b, _ := f.object(key); string(b) != content {
			t.Errorf("%s: object after the Put = %q, want %q", what, b, content)
		}
		if st, err := s.Stat(ctx, info.Digest); err != nil || st.Size != int64(len(content)) {
			t.Errorf("%s: Stat after the Put = %+v, %v", what, st, err)
		}
	}
}

// TestS3KeepsConnections checks concurrent requests leave their connections
// open for the next ones, rather than all but two being closed.
func TestS3KeepsConnections(t *testing.T) {
	var opened atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(20 * time.Millisecond) // Long enough for the others to be sent.
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			opened.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	s, err := NewS3(S3Options{Endpoint: srv.URL, Region: "r", Bucket: "bkt", PathStyle: true,
		Credentials: Credentials{AccessKeyID: "a", SecretAccessKey: testSecretKey}, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for range 10 {
		for i, r := range Lookup(lookupWorkers, func(int) (bool, error) { return s.Exists(t.Context(), Sum(nil)) }) {
			if r.Val || r.Err != nil {
				t.Fatalf("lookup %d = %+v", i, r)
			}
		}
	}
	if n := opened.Load(); n > 2*lookupWorkers {
		t.Errorf("%d connections for 10 rounds of %d requests", n, lookupWorkers)
	}
}

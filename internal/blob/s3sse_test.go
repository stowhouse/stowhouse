package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

const (
	fakeKeyID  = "1234abcd-12ab-34cd-56ef-1234567890ab"
	fakeKeyARN = "arn:aws:kms:us-test-1:111122223333:key/" + fakeKeyID
)

// fakeSSE is how fakeS3 answers server-side encryption headers. The zero
// value does as S3: it takes them on a request that creates an object, and
// reports what it did with the key's ARN; anywhere else they are a 400.
type fakeSSE struct {
	ignore bool // Answer as if the headers were not there.
	// report, when set, replaces the headers reported.
	report http.Header
	// onPart reports with each part instead of the upload's creation, as
	// MinIO does.
	onPart bool
}

func (s fakeSSE) serve(f *fakeS3, w http.ResponseWriter, r *http.Request) bool {
	h, q := sseHeaders(r.Header), r.URL.Query()
	if len(h) == 0 && s.onPart && q.Has("partNumber") {
		maps.Copy(w.Header(), s.report)
	}
	if len(h) == 0 || s.ignore {
		return true
	}
	creates := r.Method == http.MethodPut && !q.Has("uploadId") || r.Method == http.MethodPost && q.Has("uploads")
	if !creates {
		f.fail(w, http.StatusBadRequest, "InvalidArgument", "x-amz-server-side-encryption header is not supported for this operation.")
		return false
	}
	if s.onPart && q.Has("uploads") {
		return true
	}
	if s.report != nil {
		maps.Copy(w.Header(), s.report)
		return true
	}
	if h.Get(headerSSEKMSKeyID) != "" {
		h.Set(headerSSEKMSKeyID, fakeKeyARN)
	}
	maps.Copy(w.Header(), h)
	return true
}

func sseHeaders(h http.Header) http.Header {
	out := http.Header{}
	for k, v := range h {
		if strings.HasPrefix(k, headerSSE) {
			out[k] = v
		}
	}
	return out
}

// exerciseS3 sends every kind of request the store has.
func exerciseS3(t *testing.T, s *S3) {
	t.Helper()
	ctx := t.Context()
	small, large := []byte("small"), make([]byte, s3MinPartSize+1)
	for _, b := range [][]byte{small, large} {
		if _, err := s.Put(ctx, bytes.NewReader(b), Digest{}); err != nil {
			t.Fatal(err)
		}
		rc, _, err := s.Get(ctx, Sum(b))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(rc); err != nil || !bytes.Equal(got, b) {
			t.Errorf("read %d bytes, %v", len(got), err)
		}
		_ = rc.Close()
	}
	rc, _, err := s.GetRange(ctx, Sum(small), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()
	if err := s.WriteMarker(ctx, []byte("owner")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadMarker(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, Digest{}, 10); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, Sum(small)); err != nil {
		t.Fatal(err)
	}
}

func smallParts(o *S3Options) { o.MultipartThreshold, o.PartSize = 100, 1 }

// TestS3RequestsWithoutSSE pins the requests of a store with no sse
// settings. A signature covers the method, the URL, every header but
// User-Agent and the body's hash, so an equal one is an equal request. They
// were recorded before the settings existed.
func TestS3RequestsWithoutSSE(t *testing.T) {
	s, f := newTestS3(t, false, smallParts)
	var got []string
	f.intercept = func(_ http.ResponseWriter, r *http.Request, _ string) bool {
		_, sig, _ := strings.Cut(r.Header.Get("Authorization"), "Signature=")
		got = append(got, r.Method+" "+sig)
		return false
	}
	exerciseS3(t, s)
	want := []string{
		"HEAD ff5cbc29f9b0c459b3a1a954e73811539ea66cfae1f7a57b6268d6cf1b6e1498",
		"PUT 1fd31c58c1df1f54e9740669aa281b02f1636fe0de37ed055537a08e38b53271",
		"GET 54129d4494411f0732188d2d6be18e26035cbf8e8a966c2bc023acf4749566a6",
		"HEAD a606be9e4863e5076bad94a6f24d08dd51edf04b646a7c0cad2c9852448547cf",
		"POST f5f26476da24a8e67525cdfa6ab6de01ee31421c370abc88e8469d250bf9a7f5",
		"PUT 08d7b3ecf170160bd9a4107c1eafb95a03990db320454832e842c5efbd9c62ac",
		"PUT 50caf52bf584830c5a5c95684c7d0a1b03a040660251eae57363c07bb9599fbf",
		"POST 02ab45492ce9062eec33bbfbab19ead9743c209527b46c64b1e610b113bfc246",
		"GET 920e2f812482b45a402e525aad7bb9fb00b0c42314451a88cb2a8287a12dff2e",
		"GET 29dcc61ba668073d393409a27a8cd693a5e4425d33c9520cf44e52075e693407",
		"PUT dfc7ea438a9c6ac5747a2f0ecb36b4c09caae3c6c22cc3db0169dc15250cbb9d",
		"GET bdf7b6f2feb5e7dd8794262b58c76542c954c5901c474d66eaffe2cd5919f9af",
		"GET 2bd8a1ba75b74f67fbdfce21b244a5964955c1a329d4761d443b6a0083e6463b",
		"DELETE b55f323aca16ffead95de4257ad93f3e22fc94ef8095939e74fab60bd5f5ae37",
	}
	if !slices.Equal(got, want) {
		t.Errorf("requests = %s", strings.Join(got, "\n"))
	}
}

func TestS3SSEHeaders(t *testing.T) {
	kms := func(alg, key string) http.Header {
		return http.Header{headerSSE: {alg}, headerSSEKMSKeyID: {key}}
	}
	bucketKey := kms("aws:kms", fakeKeyID)
	bucketKey.Set(headerSSEBucketKey, "true")
	for _, tt := range []struct {
		name string
		sse  config.S3SSE
		want http.Header
	}{
		{"sse-s3", config.S3SSE{Type: config.S3SSETypeS3}, http.Header{headerSSE: {"AES256"}}},
		{"sse-kms key ARN", config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: fakeKeyARN}, kms("aws:kms", fakeKeyARN)},
		{"sse-kms alias", config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: "alias/stowhouse"}, kms("aws:kms", "alias/stowhouse")},
		{"sse-kms bucket key", config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: fakeKeyID, BucketKey: true}, bucketKey},
		{"dsse-kms", config.S3SSE{Type: config.S3SSETypeDSSE, KMSKeyID: fakeKeyID}, kms("aws:kms:dsse", fakeKeyID)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, f := newTestS3(t, true, func(o *S3Options) { smallParts(o); o.SSE = tt.sse })
			f.intercept = func(_ http.ResponseWriter, r *http.Request, _ string) bool {
				_, signed, _ := strings.Cut(r.Header.Get("Authorization"), "SignedHeaders=")
				signed, _, _ = strings.Cut(signed, ",")
				for h := range sseHeaders(r.Header) {
					if !slices.Contains(strings.Split(signed, ";"), strings.ToLower(h)) {
						t.Errorf("%s %s: %s is not signed", r.Method, r.URL, h)
					}
				}
				return false
			}
			exerciseS3(t, s)
			var created int
			for i, r := range f.log() {
				var want http.Header
				// PutObject (a blob, the marker) and CreateMultipartUpload.
				if strings.HasPrefix(r, "PUT ") && !strings.Contains(r, "uploadId=") || strings.HasPrefix(r, "POST ") && strings.HasSuffix(r, "?uploads") {
					want = tt.want
					created++
				}
				if got := f.sseSeen[i]; !maps.EqualFunc(got, want, slices.Equal) {
					t.Errorf("%s: headers %v, want %v", r, got, want)
				}
			}
			if created != 3 {
				t.Errorf("%d requests created an object, want 3: %q", created, f.log())
			}
		})
	}
}

// TestS3SSENotApplied: an answer that does not confirm the encryption is an
// error, once and not retried, and a multipart upload is aborted before the
// object exists.
func TestS3SSENotApplied(t *testing.T) {
	kms := config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: fakeKeyID}
	for _, tt := range []struct {
		name string
		sse  config.S3SSE
		fake fakeSSE
		want string // "" when the answer is good.
		// parts is how many parts are sent before the answer is judged.
		parts int
	}{
		{"ignored sse-s3", config.S3SSE{Type: config.S3SSETypeS3}, fakeSSE{ignore: true}, "names no encryption", 1},
		{"ignored sse-kms", kms, fakeSSE{ignore: true}, "names no encryption", 1},
		{"downgraded", kms, fakeSSE{report: http.Header{headerSSE: {"AES256"}}}, `names "AES256"`, 0},
		{"downgraded, said with the part", kms, fakeSSE{onPart: true, report: http.Header{headerSSE: {"AES256"}}}, `names "AES256"`, 1},
		{"one layer of two", config.S3SSE{Type: config.S3SSETypeDSSE, KMSKeyID: fakeKeyID},
			fakeSSE{report: http.Header{headerSSE: {"aws:kms"}, headerSSEKMSKeyID: {fakeKeyARN}}}, `names "aws:kms"`, 0},
		{"another key", kms, fakeSSE{report: http.Header{headerSSE: {"aws:kms"}, headerSSEKMSKeyID: {fakeKeyARN + "f"}}}, "another KMS key", 0},
		{"no key", kms, fakeSSE{report: http.Header{headerSSE: {"aws:kms"}}}, "another KMS key", 0},
		{"alias, no key", config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: "alias/a"}, fakeSSE{report: http.Header{headerSSE: {"aws:kms"}}}, "another KMS key", 0},
		{"alias ARN", config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: "arn:aws:kms:us-test-1:111122223333:alias/a"}, fakeSSE{}, "", 0},
		{"MinIO", config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: "my-key"},
			fakeSSE{onPart: true, report: http.Header{headerSSE: {"aws:kms"}, headerSSEKMSKeyID: {"arn:aws:kms:my-key"}}}, "", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, f := newTestS3(t, true, func(o *S3Options) { smallParts(o); o.SSE = tt.sse })
			f.sse = tt.fake
			_, small := s.Put(t.Context(), strings.NewReader("small"), Digest{})
			_, large := s.Put(t.Context(), bytes.NewReader(make([]byte, s3MinPartSize+1)), Digest{})
			marker := s.WriteMarker(t.Context(), []byte("owner"))
			for what, err := range map[string]error{"PutObject": small, "multipart upload": large, "marker": marker} {
				switch {
				case tt.want == "" && err != nil:
					t.Errorf("%s: %v", what, err)
				case tt.want != "" && (!errors.Is(err, errNotEncrypted) || !strings.Contains(err.Error(), tt.want)):
					t.Errorf("%s: error = %v, want one saying %q", what, err, tt.want)
				case err != nil && strings.Contains(err.Error(), fakeKeyID):
					t.Errorf("%s: the error repeats the key ID: %v", what, err)
				}
			}
			if tt.want == "" {
				return
			}
			if n := f.countRequests("PUT "); n != 2+tt.parts {
				t.Errorf("%d PUT requests, want one for the blob, one for the marker and %d parts: %q", n, tt.parts, f.log())
			}
			if n := f.countRequests("DELETE "); n != 1 {
				t.Errorf("%d DELETE requests, want the abort only: %q", n, f.log())
			}
			if n := f.openUploads(); n != 0 {
				t.Errorf("%d uploads left open", n)
			}
		})
	}
}

// TestS3SSEKeyErrors: throttling by KMS is retried, a key that cannot be used
// is not, and its error says so.
func TestS3SSEKeyErrors(t *testing.T) {
	put := func(r *http.Request) bool { return r.Method == http.MethodPut }
	for _, tt := range []struct {
		status    int
		code      string
		wantTries int
	}{
		{http.StatusBadRequest, "ThrottlingException", 2},
		{http.StatusBadRequest, "KMS.ThrottlingException", 2},
		{http.StatusBadRequest, "KMS.DisabledException", 1},
		{http.StatusBadRequest, "KMS.NotFoundException", 1},
		{http.StatusForbidden, "AccessDenied", 1},
	} {
		t.Run(tt.code, func(t *testing.T) {
			s, f := newTestS3(t, true, func(o *S3Options) { o.SSE = config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: fakeKeyID} })
			f.intercept = failFirst(1, put, func(w http.ResponseWriter) {
				f.fail(w, tt.status, tt.code, "what KMS says")
			})
			_, err := s.Put(context.Background(), strings.NewReader("content"), Digest{})
			if n := f.countRequests("PUT "); n != tt.wantTries {
				t.Errorf("%d attempts, want %d", n, tt.wantTries)
			}
			if tt.wantTries > 1 {
				if err != nil {
					t.Errorf("Put after a retry: %v", err)
				}
				for i, r := range f.log() {
					if strings.HasPrefix(r, "PUT ") && f.sseSeen[i].Get(headerSSEKMSKeyID) != fakeKeyID {
						t.Errorf("attempt %d had headers %v", i, f.sseSeen[i])
					}
				}
				return
			}
			if want := fmt.Sprintf("HTTP %d %s: what KMS says", tt.status, tt.code); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want %q", err, want)
			}
		})
	}
}

// TestS3MissingKeyIsNotMissingBlob: MinIO answers 404 for an object whose
// KMS key is gone. The blob, or the garbage collector's marker, is there.
func TestS3MissingKeyIsNotMissingBlob(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := t.Context()
	code := "kms:KeyNotFound"
	f.intercept = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		f.fail(w, http.StatusNotFound, code, "key with given key ID does not exist")
		return true
	}
	reads := map[string]func() error{
		"Get":        func() error { _, _, err := s.Get(ctx, Sum(nil)); return err },
		"GetRange":   func() error { _, _, err := s.GetRange(ctx, Sum(nil), 0, 1); return err },
		"ReadMarker": func() error { _, err := s.ReadMarker(ctx); return err },
	}
	for name, read := range reads {
		if err := read(); err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), code) {
			t.Errorf("%s: error = %v, want one with %s that is not ErrNotFound", name, err, code)
		}
	}
	code = "NoSuchKey"
	for name, read := range reads {
		if err := read(); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: error = %v, want ErrNotFound", name, err)
		}
	}
}

// TestS3SSEStoredBlobKept: a blob stored before the settings is not
// uploaded again, unless the caller asks for a rewrite.
func TestS3SSEStoredBlobKept(t *testing.T) {
	s, f := newTestS3(t, true, func(o *S3Options) { o.SSE = config.S3SSE{Type: config.S3SSETypeS3} })
	const content = "stored before"
	f.setObject(s.key(Sum([]byte(content))), []byte(content))
	if _, err := s.Put(t.Context(), strings.NewReader(content), Digest{}); err != nil {
		t.Fatal(err)
	}
	if n := f.countRequests("PUT "); n != 0 {
		t.Errorf("%d uploads of a stored blob", n)
	}
	if _, err := s.Put(WithRewrite(t.Context()), strings.NewReader(content), Digest{}); err != nil {
		t.Fatal(err)
	}
	if n := f.countRequests("PUT "); n != 1 {
		t.Errorf("%d uploads with WithRewrite, want 1", n)
	}
}

func TestS3SSEFromConfig(t *testing.T) {
	env := func(string) string { return "x" }
	sse := config.S3SSE{Type: config.S3SSETypeKMS, KMSKeyID: "alias/a", BucketKey: true}
	opts, err := s3OptionsFromConfig(&config.S3Blob{Region: "r", Bucket: "bkt", SSE: sse}, env)
	if err != nil || opts.SSE != sse {
		t.Errorf("options = %+v, %v", opts.SSE, err)
	}
	opts.SSE.Type = "aws:kms"
	if _, err := NewS3(opts); err == nil || !strings.Contains(err.Error(), "unknown type") {
		t.Errorf("NewS3 with an unknown type: %v", err)
	}
}

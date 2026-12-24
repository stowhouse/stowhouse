package upstream

import (
	"context"
	"crypto/sha1" //nolint:gosec // Recorded to find a file by.
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const tarball = "tarball bytes"

func artReq(t *testing.T) ArtifactRequest {
	t.Helper()
	c, err := coord.Parse("npm:express@4.21.2")
	if err != nil {
		t.Fatal(err)
	}
	return ArtifactRequest{
		Key: meta.ArtifactKey{Coordinates: c, Filename: "express-4.21.2.tgz"},
		URL: "/express/-/express-4.21.2.tgz",
	}
}

func serve(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }
}

func sha512Of(s string) []byte {
	h := sha512.Sum512([]byte(s))
	return h[:]
}

func TestArtifact(t *testing.T) {
	tests := []struct {
		name     string
		handler  http.HandlerFunc
		mutate   func(*ArtifactRequest)
		wantErr  error
		indexed  bool
		wantHits int64
	}{
		{name: "plain", handler: serve(tarball), indexed: true, wantHits: 1},
		{name: "expected sha256", handler: serve(tarball), indexed: true, wantHits: 1,
			mutate: func(r *ArtifactRequest) { r.Expect = blob.Sum([]byte(tarball)) }},
		{name: "wrong sha256", handler: serve(tarball), wantErr: ErrIntegrity, wantHits: 1,
			mutate: func(r *ArtifactRequest) { r.Expect = blob.Sum([]byte("other")) }},
		{name: "sha512 integrity", handler: serve(tarball), indexed: true, wantHits: 1,
			mutate: func(r *ArtifactRequest) {
				r.Integrity = &Integrity{Algorithm: "sha512", New: sha512.New, Sum: sha512Of(tarball)}
			}},
		{name: "wrong sha512", handler: serve(tarball), wantErr: ErrIntegrity, wantHits: 1,
			mutate: func(r *ArtifactRequest) {
				r.Integrity = &Integrity{Algorithm: "sha512", New: sha512.New, Sum: sha512Of("other")}
			}},
		{name: "404", handler: failing(http.StatusNotFound), wantErr: ErrNotFound, wantHits: 1},
		{name: "500", handler: failing(http.StatusInternalServerError), wantErr: ErrUnavailable, wantHits: 1},
		{name: "absolute URL", handler: serve(tarball), indexed: true, wantHits: 1,
			mutate: func(r *ArtifactRequest) { r.URL = "SRV/express/-/express-4.21.2.tgz" }},
		{name: "user info refused", wantErr: errAny, wantHits: 0,
			mutate: func(r *ArtifactRequest) { r.URL = "http://user@example.invalid/x.tgz" }},
		{name: "no version", wantErr: errAny, wantHits: 0,
			mutate: func(r *ArtifactRequest) { r.Key.Coordinates.Version = "" }},
		{name: "no filename", wantErr: errAny, wantHits: 0,
			mutate: func(r *ArtifactRequest) { r.Key.Filename = "" }},
		{name: "integrity without sum", wantErr: errAny, wantHits: 0,
			mutate: func(r *ArtifactRequest) { r.Integrity = &Integrity{New: sha512.New} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, nil)
			f.handle(tt.handler)
			req := artReq(t)
			if tt.mutate != nil {
				tt.mutate(&req)
			}
			if len(req.URL) > 3 && req.URL[:3] == "SRV" {
				req.URL = f.srv.URL + req.URL[3:]
			}
			a, err := f.client.Artifact(context.Background(), req)
			switch {
			case errors.Is(tt.wantErr, errAny):
				if err == nil {
					t.Fatal("no error")
				}
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err %v, want %v", err, tt.wantErr)
				}
			case err != nil:
				t.Fatal(err)
			default:
				if got := readAll(t, a.Body); got != tarball {
					t.Errorf("body %q", got)
				}
				if a.Result != CacheMiss || a.Digest != blob.Sum([]byte(tarball)) || a.Size != int64(len(tarball)) || a.Repo != "npm" {
					t.Errorf("artifact %+v", a.Artifact)
				}
			}
			_, gerr := f.meta.GetArtifact(context.Background(), meta.ArtifactKey{Repo: "npm", Coordinates: req.Key.Coordinates, Filename: req.Key.Filename})
			if (gerr == nil) != tt.indexed {
				t.Errorf("indexed = %v, want %v", gerr == nil, tt.indexed)
			}
			if got := f.hits.Load(); got != tt.wantHits {
				t.Errorf("%d upstream requests, want %d", got, tt.wantHits)
			}
		})
	}
}

var errAny = errors.New("any error")

func TestArtifactCachedForever(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	req := artReq(t)
	a, err := f.client.Artifact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, a.Body)
	created := a.CreatedAt

	// Upstream gone and a year passed: the stored artifact is still served.
	f.handle(failing(http.StatusInternalServerError))
	f.clock.Advance(365 * 24 * time.Hour)
	a, err = f.client.Artifact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, a.Body); got != tarball || a.Result != CacheHit || !a.CreatedAt.Equal(created) {
		t.Errorf("body %q result %s created %v", got, a.Result, a.CreatedAt)
	}
	if f.hits.Load() != 1 {
		t.Errorf("%d upstream requests, want 1", f.hits.Load())
	}

	// A cache hit still verifies a caller's sha512 at the end of the stream.
	req.Integrity = &Integrity{Algorithm: "sha512", New: sha512.New, Sum: sha512Of("other")}
	a, err = f.client.Artifact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(a.Body); !errors.Is(err, ErrIntegrity) {
		t.Errorf("read with wrong sha512: %v", err)
	}
	_ = a.Body.Close()

	// An expected sha256 that differs from the stored one forces a refetch.
	req.Integrity = nil
	req.Expect = blob.Sum([]byte("new"))
	f.handle(serve("new"))
	a, err = f.client.Artifact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, a.Body); got != "new" || a.Result != CacheMiss {
		t.Errorf("body %q result %s", got, a.Result)
	}
}

func TestArtifactMissingBlobRefetches(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	a, err := f.client.Artifact(context.Background(), artReq(t))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, a.Body)
	first := a.CreatedAt
	if err := f.blobs.Delete(context.Background(), a.Digest); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Hour)
	a, err = f.client.Artifact(context.Background(), artReq(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, a.Body); got != tarball || a.Result != CacheMiss || f.hits.Load() != 2 {
		t.Errorf("body %q result %s hits %d", got, a.Result, f.hits.Load())
	}
	// The row kept its first CreatedAt, and the refetch reports that one,
	// as the cache hit after it does.
	if first.IsZero() || !a.CreatedAt.Equal(first) {
		t.Errorf("refetch CreatedAt %v, want the stored %v", a.CreatedAt, first)
	}
	hit, err := f.client.Artifact(context.Background(), artReq(t))
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, hit.Body)
	if hit.Result != CacheHit || !hit.CreatedAt.Equal(first) {
		t.Errorf("hit: result %s, CreatedAt %v, want %v", hit.Result, hit.CreatedAt, first)
	}
}

func TestArtifactSizeLimit(t *testing.T) {
	f := newFixture(t, func(c *config.Upstream) { c.MaxArtifactBytes = 4 })
	f.handle(serve(tarball))
	if _, err := f.client.Artifact(context.Background(), artReq(t)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err %v, want ErrTooLarge", err)
	}
}

func TestArtifactCoalescing(t *testing.T) {
	f := newFixture(t, nil)
	release := make(chan struct{})
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = io.WriteString(w, tarball)
	})
	const n = 10
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := range n {
		wg.Go(func() {
			req := artReq(t)
			if i%2 == 0 {
				req.Integrity = &Integrity{Algorithm: "sha512", New: sha512.New, Sum: sha512Of(tarball)}
			}
			a, err := f.client.Artifact(context.Background(), req)
			if err != nil {
				errs <- err
				return
			}
			defer a.Body.Close()
			b, err := io.ReadAll(a.Body)
			if err == nil && string(b) != tarball {
				err = errors.New("wrong body")
			}
			if err != nil {
				errs <- err
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if got := f.hits.Load(); got != 1 {
		t.Errorf("%d upstream requests, want 1", got)
	}
}

// TestArtifactSharedStores runs two Clients, standing for two replicas, on
// one metadata store and one blob store: both fetch the same artifact at
// once and both succeed.
func TestArtifactSharedStores(t *testing.T) {
	f := newFixture(t, nil)
	release := make(chan struct{})
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = io.WriteString(w, tarball)
	})
	other, err := New(Options{
		Repo: "npm", Config: f.client.cfg, Blobs: f.blobs, Meta: f.meta,
		HTTPClient: f.srv.Client(), Now: f.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, c := range []*Client{f.client, other} {
		wg.Go(func() {
			a, err := c.Artifact(context.Background(), artReq(t))
			if err != nil {
				errs <- err
				return
			}
			defer a.Body.Close()
			if _, err := io.ReadAll(a.Body); err != nil {
				errs <- err
			}
		})
	}
	for f.hits.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestArtifactRequestMaxBytes(t *testing.T) {
	for _, tt := range []struct {
		name     string
		operator int64
		request  int64
		ok       bool
	}{
		{"request limit", 0, 4, false},
		{"operator limit is smaller", 4, 100, false},
		{"request limit is smaller", 100, 4, false},
		{"both above", 100, 100, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, func(c *config.Upstream) { c.MaxArtifactBytes = tt.operator })
			f.handle(serve(tarball))
			req := artReq(t)
			req.MaxBytes = tt.request
			_, err := f.client.Artifact(context.Background(), req)
			if tt.ok != (err == nil) || (err != nil && !errors.Is(err, ErrTooLarge)) {
				t.Fatalf("err %v, want ok %v", err, tt.ok)
			}
		})
	}
}

// TestArtifactVerify checks that Verify sees the fetched bytes before they
// are indexed, that a failure leaves nothing indexed, and that a cached
// artifact is not verified again.
func TestArtifactVerify(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	var calls atomic.Int64
	fail := errors.New("does not match")
	verify := func(fail error) func(context.Context, io.ReaderAt, int64) error {
		return func(_ context.Context, r io.ReaderAt, size int64) error {
			calls.Add(1)
			b := make([]byte, size)
			if _, err := r.ReadAt(b, 0); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if string(b) != tarball {
				return errors.New("verify saw other bytes")
			}
			if fail != nil {
				return fmt.Errorf("%w: %w", ErrIntegrity, fail)
			}
			return nil
		}
	}

	req := artReq(t)
	req.Verify = verify(fail)
	if _, err := f.client.Artifact(context.Background(), req); !errors.Is(err, ErrIntegrity) || !errors.Is(err, fail) {
		t.Fatalf("failing Verify: err %v", err)
	}
	if _, err := f.meta.GetArtifact(context.Background(), meta.ArtifactKey{Repo: "npm", Coordinates: req.Key.Coordinates, Filename: req.Key.Filename}); err == nil {
		t.Fatal("artifact indexed although Verify failed")
	}

	req.Verify = verify(nil)
	a, err := f.client.Artifact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, a.Body); got != tarball || a.Result != CacheMiss {
		t.Fatalf("body %q result %s", got, a.Result)
	}
	a, err = f.client.Artifact(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = readAll(t, a.Body)
	if a.Result != CacheHit || calls.Load() != 2 || f.hits.Load() != 2 {
		t.Errorf("result %s, %d Verify calls, %d upstream hits; want a hit with no third call", a.Result, calls.Load(), f.hits.Load())
	}
}

// PackageArtifacts lists the repository's index rows of one package name
// without fetching anything, and reports an index failure.
func TestPackageArtifacts(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	other := artReq(t).Key
	other.Repo, other.Filename = "npm", "express-4.21.2.tgz#other"
	for _, a := range []meta.Artifact{
		{ArtifactKey: other, Digest: blob.Sum([]byte("a")), Size: 1, CreatedAt: t0},
		{ArtifactKey: meta.ArtifactKey{Repo: "elsewhere", Coordinates: other.Coordinates, Filename: "x"}, Digest: blob.Sum([]byte("b")), Size: 1, CreatedAt: t0},
	} {
		if err := f.meta.PutArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	hits := f.hits.Load()
	arts, err := f.client.PackageArtifacts(ctx, "express", 0)
	if err != nil || len(arts) != 1 || arts[0].Filename != other.Filename || !arts[0].CreatedAt.Equal(t0) {
		t.Errorf("PackageArtifacts = %v, %v; want the one row of this repository", arts, err)
	}
	if arts, err := f.client.PackageArtifacts(ctx, "absent", 0); err != nil || len(arts) != 0 {
		t.Errorf("PackageArtifacts of an unknown package = %v, %v", arts, err)
	}
	if f.hits.Load() != hits {
		t.Error("PackageArtifacts asked upstream")
	}
	f.meta.mu.Lock()
	f.meta.readErr = errors.New("boom")
	f.meta.mu.Unlock()
	if _, err := f.client.PackageArtifacts(ctx, "express", 0); err == nil {
		t.Error("PackageArtifacts with a failing index: no error")
	}
}

// TestArtifactSHA1: a fetched artifact is indexed with its SHA-1, and so
// is a document that is a file, also one indexed before without it.
func TestArtifactSHA1(t *testing.T) {
	want := meta.SHA1(sha1.Sum([]byte(tarball))) //nolint:gosec // See the import.
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	req := artReq(t)
	a, err := f.client.Artifact(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Body.Close()
	key, file := req.Key, req.Key
	key.Repo = "npm"
	file.Filename = "express.pom"
	check := func(what string, k meta.ArtifactKey) {
		t.Helper()
		if got, err := f.meta.GetArtifact(t.Context(), k); err != nil || got.SHA1 != want {
			t.Errorf("%s: SHA-1 %q, %v; want %q", what, got.SHA1.Hex(), err, want.Hex())
		}
	}
	check("artifact", key)

	key.Filename = file.Filename
	info, err := f.blobs.Put(t.Context(), strings.NewReader(tarball), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.meta.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: key, Digest: info.Digest, Size: info.Size, Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
	doc, err := f.client.Document(t.Context(), DocumentRequest{Key: "express", URL: "/express.pom", File: &file})
	if err != nil {
		t.Fatal(err)
	}
	_ = doc.Body.Close()
	check("document", key)
}

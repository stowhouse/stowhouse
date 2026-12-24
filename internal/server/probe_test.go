package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// noListBucket behaves like S3 without s3:ListBucket: any lookup of a key
// that does not exist fails with a 403-style error instead of not-found.
// putErr, when set, fails every Put.
type noListBucket struct {
	blob.Store
	putErr error
}

var errAccessDenied = errors.New("s3 HeadObject: 403 AccessDenied")

func (s *noListBucket) Put(ctx context.Context, r io.Reader, expect blob.Digest) (blob.Info, error) {
	if s.putErr != nil {
		return blob.Info{}, s.putErr
	}
	return s.Store.Put(ctx, r, expect)
}

func (s *noListBucket) Stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	info, err := s.Store.Stat(ctx, d)
	if errors.Is(err, blob.ErrNotFound) {
		return blob.Info{}, errAccessDenied
	}
	return info, err
}

func (s *noListBucket) Exists(ctx context.Context, d blob.Digest) (bool, error) {
	ok, err := s.Store.Exists(ctx, d)
	if err == nil && !ok {
		return false, errAccessDenied
	}
	return ok, err
}

func readyz(t *testing.T, srv *Server) (int, string) {
	t.Helper()
	rec := &recorder{header: http.Header{}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
	srv.Handler().ServeHTTP(rec, req)
	return rec.code, rec.body.String()
}

// TestReadinessProbeBlob checks the node stores a probe blob at startup and
// that readiness reads it, so a blob store that refuses lookups of missing
// keys (S3 without ListBucket) is still ready, while a lost probe blob or a
// store refusing writes is reported.
func TestReadinessProbeBlob(t *testing.T) {
	w := newWorld(t)
	newServer := func(t *testing.T, putErr error) (*Server, *noListBucket, error) {
		t.Helper()
		cfg := w.config(t, "public")
		cfg.OSV.Enabled = false
		for i := range cfg.Repositories {
			cfg.Repositories[i].Policy = []string{"min-age"}
		}
		var bs *noListBucket
		o := fakeOptions(cfg, newFakeStore())
		o.OpenBlobs = func(ctx context.Context, c config.Blob) (blob.Store, error) {
			inner, err := blob.New(ctx, c)
			if err != nil {
				return nil, err
			}
			bs = &noListBucket{Store: inner, putErr: putErr}
			return bs, nil
		}
		srv, err := New(t.Context(), o)
		if err == nil {
			t.Cleanup(func() { _ = srv.Close(context.Background()) })
		}
		return srv, bs, err
	}

	t.Run("ready without list access", func(t *testing.T) {
		srv, _, err := newServer(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code, body := readyz(t, srv); code != http.StatusOK {
			t.Errorf("readyz = %d %q, want 200", code, body)
		}
	})
	t.Run("probe blob lost", func(t *testing.T) {
		srv, bs, err := newServer(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := bs.Delete(t.Context(), probeDigest); err != nil {
			t.Fatal(err)
		}
		if code, body := readyz(t, srv); code != http.StatusServiceUnavailable || !strings.Contains(body, "blob store") {
			t.Errorf("readyz = %d %q, want 503 naming the blob store", code, body)
		}
		if body, want := scrapeMetrics(t, srv), `stowhouse_readiness_check_failures_total{check="blob_store"} 1`+"\n"; !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	})
	t.Run("startup put fails", func(t *testing.T) {
		_, _, err := newServer(t, errors.New("403 AccessDenied on PutObject"))
		if err == nil || !strings.Contains(err.Error(), "readiness probe blob") || !strings.Contains(err.Error(), "AccessDenied") {
			t.Errorf("New err = %v, want a clear probe-blob error", err)
		}
	})
}

// rewriteStore records whether each Put was asked to rewrite.
type rewriteStore struct {
	blob.Store
	rewrites []bool
}

func (s *rewriteStore) Put(ctx context.Context, r io.Reader, expect blob.Digest) (blob.Info, error) {
	s.rewrites = append(s.rewrites, blob.Rewrite(ctx))
	return s.Store.Put(ctx, r, expect)
}

// TestReadinessProbeTestsEncryption: with storage.blob.s3.sse the probe is
// uploaded at every start, so a key that cannot be used fails the start even
// when the probe is stored already. Without it nothing changes.
func TestReadinessProbeTestsEncryption(t *testing.T) {
	w := newWorld(t)
	for _, sse := range []config.S3SSE{{}, {Type: config.S3SSETypeS3}} {
		cfg := w.config(t, "public")
		fs := cfg.Storage.Blob
		cfg.Storage.Blob = config.Blob{Type: config.BlobS3, S3: &config.S3Blob{Region: "r", Bucket: "blobs", SSE: sse}}
		var bs *rewriteStore
		o := fakeOptions(cfg, newFakeStore())
		o.OpenBlobs = func(ctx context.Context, _ config.Blob) (blob.Store, error) {
			inner, err := blob.New(ctx, fs)
			bs = &rewriteStore{Store: inner}
			return bs, err
		}
		srv, err := New(t.Context(), o)
		if err != nil {
			t.Fatal(err)
		}
		_ = srv.Close(context.Background())
		if want := sse != (config.S3SSE{}); len(bs.rewrites) != 1 || bs.rewrites[0] != want {
			t.Errorf("sse %+v: rewrites %v, want one Put with %v", sse, bs.rewrites, want)
		}
	}
}

// unsignedStore is a store that signs URLs, or fails to.
type unsignedStore struct {
	blob.Store
	err    error
	signed int
}

func (s *unsignedStore) SignURL(context.Context, blob.Digest, int64) (*url.URL, error) {
	s.signed++
	return &url.URL{}, s.err
}

// TestSignedURLsCheckedAtStart: a store that cannot sign the URLs it is
// configured for fails the start, and is not asked without them.
func TestSignedURLsCheckedAtStart(t *testing.T) {
	w := newWorld(t)
	for _, tt := range []struct {
		name       string
		configured bool
		err        error
		want       string
	}{
		{"signs", true, nil, ""},
		{"cannot sign", true, errors.New("no key"), "storage.blob.signed_urls: cannot sign a URL: no key"},
		{"not configured", false, errors.New("no key"), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := w.config(t, "public")
			cfg.OSV.Enabled = false
			for i := range cfg.Repositories {
				cfg.Repositories[i].Policy = []string{"min-age"}
			}
			open := cfg.Storage.Blob
			bs := &unsignedStore{err: tt.err}
			o := fakeOptions(cfg, newFakeStore())
			o.OpenBlobs = func(ctx context.Context, _ config.Blob) (blob.Store, error) {
				inner, err := blob.New(ctx, open)
				bs.Store = inner
				return bs, err
			}
			if tt.configured {
				cfg.Storage.Blob.SignedURLs = &config.BlobSignedURLs{}
			}
			srv, err := New(t.Context(), o)
			if err == nil {
				t.Cleanup(func() { _ = srv.Close(context.Background()) })
			}
			if (err != nil) != (tt.want != "") || err != nil && !strings.Contains(err.Error(), tt.want) {
				t.Errorf("New = %v, want %q", err, tt.want)
			}
			if (bs.signed > 0) != tt.configured {
				t.Errorf("asked to sign %d times", bs.signed)
			}
		})
	}
}

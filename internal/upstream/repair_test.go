package upstream

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ForgetCopy drops the copy the caller read and no other: a document
// stored since, even with the same content, stays.
func TestForgetCopy(t *testing.T) {
	f := newFixture(t, nil)
	m := &methods{}
	f.handle(registry(m, "one", nil))
	ctx := context.Background()
	req := headReq()
	read, err := f.client.Document(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = read.Body.Close()

	// Another request confirms the copy with the upstream: the same
	// bytes and validators, fetched later.
	f.clock.Advance(6 * time.Minute)
	again, err := f.client.Document(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Body.Close()
	if again.Digest != read.Digest || again.Result != CacheRevalidated {
		t.Fatalf("second read: %s %s", again.Digest, again.Result)
	}

	ok, err := f.client.ForgetCopy(ctx, req.Key, read)
	if err != nil || ok {
		t.Fatalf("ForgetCopy of a copy replaced since = %v, %v; want false", ok, err)
	}
	if _, err := f.meta.GetDocument(ctx, "npm", req.Key); err != nil {
		t.Fatalf("the document stored since: %v", err)
	}
	ok, err = f.client.ForgetCopy(ctx, req.Key, again)
	if err != nil || !ok {
		t.Fatalf("ForgetCopy of the stored copy = %v, %v; want true", ok, err)
	}
	if _, err := f.meta.GetDocument(ctx, "npm", req.Key); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("the forgotten document: err = %v, want not found", err)
	}
	if ok, err := f.client.ForgetCopy(ctx, req.Key, again); err != nil || ok {
		t.Errorf("ForgetCopy of a missing document = %v, %v; want false", ok, err)
	}
}

// rewriteBlobs records, for each Put, whether it was asked to rewrite.
type rewriteBlobs struct {
	blob.Store
	mu   sync.Mutex
	puts []bool
}

func (b *rewriteBlobs) Put(ctx context.Context, r io.Reader, expect blob.Digest) (blob.Info, error) {
	b.mu.Lock()
	b.puts = append(b.puts, blob.Rewrite(ctx))
	b.mu.Unlock()
	return b.Store.Put(ctx, r, expect)
}

func (b *rewriteBlobs) take() []bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.puts
	b.puts = nil
	return p
}

// While Rewriting is held for a key, a fetch of that document stores its
// body with blob.WithRewrite, also one that a request which did not ask
// for it started before Rewriting was called; other keys, and fetches
// after it is released, are stored as ever.
func TestRewritingReachesARunningFetch(t *testing.T) {
	f := newFixture(t, nil)
	blobs := &rewriteBlobs{Store: f.blobs}
	cfg := testConfig()
	cfg.URL = f.srv.URL
	c, err := New(Options{Repo: "npm", Config: cfg, Blobs: blobs, Meta: f.meta, HTTPClient: f.srv.Client(), Now: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	arrived, release := make(chan struct{}), make(chan struct{})
	var hold sync.Once
	f.handle(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/held" {
			hold.Do(func() { close(arrived) })
			<-release
		}
		_, _ = io.WriteString(w, "body")
	})
	ctx := context.Background()
	get := func(path string) error {
		d, err := c.Document(ctx, DocumentRequest{Key: path, URL: path})
		if err == nil {
			_ = d.Body.Close()
		}
		return err
	}

	// A fetch an ordinary request started is waiting for the upstream.
	fetched := make(chan error, 1)
	go func() { fetched <- get("/held") }()
	<-arrived
	stop := c.Rewriting("/held")
	stopAgain := c.Rewriting("/held")
	if err := get("/other"); err != nil {
		t.Fatal(err)
	}
	if p := blobs.take(); len(p) != 1 || p[0] {
		t.Errorf("another key's fetch: rewrite %v, want one Put without", p)
	}
	close(release)
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
	if p := blobs.take(); len(p) != 1 || !p[0] {
		t.Errorf("the running fetch: rewrite %v, want one Put with", p)
	}

	// Held by one of two callers still.
	stop()
	stop()
	if err := c.Forget(ctx, "/held"); err != nil {
		t.Fatal(err)
	}
	if err := get("/held"); err != nil {
		t.Fatal(err)
	}
	if p := blobs.take(); len(p) != 1 || !p[0] {
		t.Errorf("a fetch with one holder left: rewrite %v, want one Put with", p)
	}

	stopAgain()
	if err := c.Forget(ctx, "/held"); err != nil {
		t.Fatal(err)
	}
	if err := get("/held"); err != nil {
		t.Fatal(err)
	}
	if p := blobs.take(); len(p) != 1 || p[0] {
		t.Errorf("a fetch after release: rewrite %v, want one Put without", p)
	}
}

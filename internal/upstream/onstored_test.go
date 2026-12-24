package upstream

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestDocumentOnStored checks Options.OnStored is called once per body
// fetched from upstream and stored, with the stored record, and never for
// a cache hit, a revalidation or a 404.
func TestDocumentOnStored(t *testing.T) {
	f := newFixture(t, nil)
	var mu sync.Mutex
	var calls []meta.Document
	c, err := New(Options{
		Repo: "npm", Config: f.client.cfg, Blobs: f.blobs, Meta: f.meta, HTTPClient: f.srv.Client(), Now: f.clock.Now,
		OnStored: func(_ context.Context, key string, d meta.Document) {
			mu.Lock()
			defer mu.Unlock()
			if key != d.Key {
				t.Errorf("OnStored key %q for document %q", key, d.Key)
			}
			calls = append(calls, d)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(wantErr error) {
		t.Helper()
		d, err := c.Document(context.Background(), docReq())
		if !errors.Is(err, wantErr) {
			t.Fatalf("Document: %v, want %v", err, wantErr)
		}
		if d != nil {
			readAll(t, d.Body)
		}
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(calls)
	}

	f.handle(versioned("one", etag))
	fetch(nil)
	if count() != 1 || calls[0].Repo != "npm" || calls[0].Digest.IsZero() || calls[0].Size != 3 {
		t.Fatalf("after the first fetch: %+v", calls)
	}
	fetch(nil) // fresh: a cache hit
	f.clock.Advance(6 * time.Minute)
	fetch(nil) // revalidated with 304
	if count() != 1 {
		t.Fatalf("a hit or revalidation called OnStored: %+v", calls)
	}
	f.clock.Advance(6 * time.Minute)
	f.handle(versioned("two!", `"v2"`))
	fetch(nil)
	if count() != 2 || calls[1].Size != 4 || calls[1].Digest == calls[0].Digest {
		t.Fatalf("a new body was not reported: %+v", calls)
	}
	f.clock.Advance(time.Hour)
	f.handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	before := count()
	if _, err := c.Document(context.Background(), DocumentRequest{Key: "/gone", URL: "/gone"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("404: %v", err)
	}
	if count() != before {
		t.Errorf("OnStored called for a 404: %+v", calls)
	}
}

// TestDocumentOnRevalidated checks Options.OnRevalidated is called with the
// cached record, once per 304, and for no other answer.
func TestDocumentOnRevalidated(t *testing.T) {
	f := newFixture(t, nil)
	var mu sync.Mutex
	var calls []meta.Document
	var stored int
	c, err := New(Options{
		Repo: "npm", Config: f.client.cfg, Blobs: f.blobs, Meta: f.meta, HTTPClient: f.srv.Client(), Now: f.clock.Now,
		OnStored: func(context.Context, string, meta.Document) { mu.Lock(); stored++; mu.Unlock() },
		OnRevalidated: func(_ context.Context, key string, d meta.Document) {
			mu.Lock()
			defer mu.Unlock()
			if key != d.Key {
				t.Errorf("OnRevalidated key %q for document %q", key, d.Key)
			}
			calls = append(calls, d)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func() {
		t.Helper()
		d, err := c.Document(context.Background(), docReq())
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, d.Body)
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(calls)
	}

	f.handle(versioned("one", etag))
	fetch() // stored
	fetch() // fresh: a cache hit
	if count() != 0 || stored != 1 {
		t.Fatalf("after a fetch and a hit: %d revalidations, %d stored", count(), stored)
	}
	f.clock.Advance(6 * time.Minute)
	fetch() // 304
	if count() != 1 || stored != 1 || calls[0].Key != "/express" || calls[0].Digest.IsZero() || calls[0].Size != 3 {
		t.Fatalf("after a 304: %+v, %d stored", calls, stored)
	}
	f.clock.Advance(6 * time.Minute)
	f.handle(versioned("two!", `"v2"`))
	fetch() // a new body
	if count() != 1 || stored != 2 {
		t.Fatalf("a new body called OnRevalidated: %+v, %d stored", calls, stored)
	}
}

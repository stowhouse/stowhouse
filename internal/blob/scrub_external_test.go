package blob_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestScrubS3 runs the blob scrub (ADR 0080) over S3: an object replaced or
// cut short is a mismatch, a deleted one missing, and one the service
// refuses or cuts off unreadable. A sound blob costs one GET and nothing
// else, which is what the documentation tells operators to pay for.
func TestScrubS3(t *testing.T) {
	// A store of two sound blobs, the first of which is returned, and what
	// verifies them.
	type verifyFunc func(ds ...blob.Digest) (gc.VerifyReport, string)
	setup := func(t *testing.T) (*blob.S3, blob.FakeS3, blob.Digest, verifyFunc) {
		t.Helper()
		s, fake := blob.NewFakeS3Store(t)
		store := testutil.NewStore()
		testutil.Pin(s, store)
		put := func(content string) blob.Digest {
			t.Helper()
			info, err := s.Put(t.Context(), strings.NewReader(content), blob.Digest{})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.PutDocument(t.Context(), meta.Document{Repo: "npm", Key: content, FetchedAt: time.Now(), Digest: info.Digest, Size: info.Size, Pin: info.Pin}); err != nil {
				t.Fatal(err)
			}
			return info.Digest
		}
		g, err := gc.New(gc.Options{Config: config.DefaultGC(), Store: store, Blobs: s})
		if err != nil {
			t.Fatal(err)
		}
		verify := func(ds ...blob.Digest) (gc.VerifyReport, string) {
			t.Helper()
			var problem string
			rep, err := g.Verify(t.Context(), gc.VerifyRequest{Digests: ds, Report: func(p gc.Problem) error { problem = p.Problem; return nil }})
			if err != nil {
				t.Fatal(err)
			}
			return rep, problem
		}
		d := put("content")
		put("other content")
		return s, fake, d, verify
	}

	_, fake, _, verify := setup(t)
	fake.Requests()
	if rep, _ := verify(); rep.Blobs != 2 || rep.Bytes != int64(len("content")+len("other content")) || rep.Problems() != 0 {
		t.Errorf("sound store: %+v", rep)
	}
	reqs := fake.Requests()
	if len(reqs) != 2 || !strings.HasPrefix(reqs[0], "GET ") || !strings.HasPrefix(reqs[1], "GET ") {
		t.Errorf("requests for two blobs = %q, want two GETs", reqs)
	}

	refuse := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	cut := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "7")
		_, _ = w.Write([]byte("con"))
	}
	once := func(h http.HandlerFunc) http.HandlerFunc {
		done := false
		return func(w http.ResponseWriter, r *http.Request) {
			if done {
				_, _ = w.Write([]byte("content"))
				return
			}
			done = true
			h(w, r)
		}
	}
	for _, tc := range []struct {
		name string
		do   func(s *blob.S3, fake blob.FakeS3, d blob.Digest)
		want string
	}{
		{"same length", func(s *blob.S3, fake blob.FakeS3, d blob.Digest) { fake.SetBlob(s, d, []byte("CONTENT")) }, meta.BlobMismatch},
		{"cut short", func(s *blob.S3, fake blob.FakeS3, d blob.Digest) { fake.SetBlob(s, d, []byte("con")) }, meta.BlobMismatch},
		{"deleted", func(s *blob.S3, fake blob.FakeS3, d blob.Digest) { fake.DeleteBlob(s, d) }, meta.BlobMissing},
		{"refused", func(s *blob.S3, fake blob.FakeS3, d blob.Digest) { fake.Intercept(s, d, refuse) }, meta.BlobUnreadable},
		{"cut off", func(s *blob.S3, fake blob.FakeS3, d blob.Digest) { fake.Intercept(s, d, cut) }, meta.BlobUnreadable},
		{"cut off once", func(s *blob.S3, fake blob.FakeS3, d blob.Digest) { fake.Intercept(s, d, once(cut)) }, ""},
	} {
		// A store for each, and all at once: a blob that fails is read
		// again a second later, which is nearly all of a case's time.
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, fake, d, verify := setup(t)
			tc.do(s, fake, d)
			if rep, got := verify(d); got != tc.want || rep.Problems() != int64(min(len(tc.want), 1)) {
				t.Errorf("problem %q (%+v), want %q", got, rep, tc.want)
			}
		})
	}
}

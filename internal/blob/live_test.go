package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// liveConfigEnv names a stowhouse configuration file. The tests below run
// on the blob store it configures, under a prefix of their own: an emulator
// or a real bucket. What they store they delete, but for the marker.
//
// Azurite 3.38 fails the test "range" at one place: it answers a range that
// starts at a blob's end with a malformed 206, where Azure has 416.
const liveConfigEnv = "STOWHOUSE_TEST_BLOB_CONFIG"

func liveStore(t *testing.T) Store {
	t.Helper()
	path := os.Getenv(liveConfigEnv)
	if path == "" {
		t.Skip(liveConfigEnv + " unset")
	}
	f, err := os.Open(path) //nolint:gosec // The developer's own file.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	cfg, err := config.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	b, prefix := cfg.Storage.Blob, "stowhouse-test-"+rand.Text()+"/"
	switch b.Type {
	case config.BlobS3:
		b.S3.Prefix += prefix
	case config.BlobAzure:
		b.Azure.Prefix += prefix
	case config.BlobGCS:
		b.GCS.Prefix += prefix
	default:
		t.Fatalf("%s: no test for store type %s", liveConfigEnv, b.Type)
	}
	s, err := New(t.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Without a deadline: Delete refuses one that is near.
		ctx := context.Background()
		for {
			infos, err := s.(Lister).List(ctx, Digest{}, MaxListLimit)
			if err != nil {
				t.Errorf("clean up: %v", err)
				return
			}
			if len(infos) == 0 {
				break
			}
			for _, i := range infos {
				if err := s.Delete(ctx, i.Digest); err != nil {
					t.Errorf("clean up: %v", err)
					return
				}
			}
		}
		_ = s.Close()
	})
	return s
}

func TestLiveStore(t *testing.T) {
	testStore(t, liveStore)
	t.Run("list", func(t *testing.T) {
		testListOrderAndPaging(t, func(t *testing.T) (Store, Lister) { s := liveStore(t); return s, s.(Lister) })
	})
	t.Run("list after", func(t *testing.T) {
		testListAfterAndLimit(t, func(t *testing.T) (Store, Lister) { s := liveStore(t); return s, s.(Lister) })
	})
	t.Run("marker", func(t *testing.T) { s := liveStore(t); testMarker(t, s, s.(MarkerStore)) })
	t.Run("large", func(t *testing.T) {
		s := liveStore(t)
		// Three parts of the default size, the last a short one.
		content := make([]byte, 2*defaultCloudPartSize+12345)
		if _, err := rand.Read(content); err != nil {
			t.Fatal(err)
		}
		for range 2 { // The second replaces the object.
			info, err := s.Put(WithRewrite(t.Context()), bytes.NewReader(content), Sum(content))
			if err != nil {
				t.Fatal(err)
			}
			rc, _, err := s.Get(t.Context(), info.Digest)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || !slices.Equal(got, content) {
				t.Fatalf("Get = %d bytes, %v", len(got), err)
			}
		}
	})
}

// TestLiveS3Encryption uploads in one request and in parts to an S3 store,
// and compares the encryption each object reports with storage.blob.s3.sse.
// Without that setting it logs what the bucket's default does.
func TestLiveS3Encryption(t *testing.T) {
	s, ok := liveStore(t).(*S3)
	if !ok {
		t.Skip("not an S3 store")
	}
	s.threshold, s.partSize = 100, s3MinPartSize
	for _, size := range []int{10, 2*s3MinPartSize + 5} {
		content := make([]byte, size)
		if _, err := rand.Read(content); err != nil {
			t.Fatal(err)
		}
		info, err := s.Put(t.Context(), bytes.NewReader(content), Digest{})
		if err != nil {
			t.Fatal(err)
		}
		rc, _, err := s.Get(t.Context(), info.Digest)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !slices.Equal(got, content) {
			t.Errorf("Get of %d bytes = %d, %v", size, len(got), err)
		}
		head, err := s.call(t.Context(), "HeadObject", http.MethodHead, s.key(info.Digest), "", nil, 0, emptySHA256, nil, http.StatusOK)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%d bytes: %v, ETag %s", size, sseHeaders(head.header), head.header.Get("ETag"))
		if err := s.sse.check("HeadObject", head.header); err != nil {
			t.Error(err)
		}
	}
}

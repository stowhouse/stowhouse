package blob

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

// twoAzure returns two stores with the given part sizes on one fake.
func twoAzure(t *testing.T, size1, size2 int64) (a, b *Azure, f *fakecloud.Azure) {
	t.Helper()
	a, f = newTestAzure(t, func(o *AzureOptions) { o.PartSize = size1 })
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	o := AzureOptions{CloudOptions: testCloudOptions(t), Endpoint: srv.URL, Account: f.Account, Container: f.Container, AccountKey: f.KeyText()}
	o.PartSize = size2
	b, err := NewAzure(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return a, b, f
}

// TestAzureConcurrentBlocks has another upload of the same blob commit
// while the blocks of the first are only partly uploaded, which makes Azure
// drop them.
func TestAzureConcurrentBlocks(t *testing.T) {
	content := make([]byte, 4<<20+3)
	for i := range content {
		content[i] = byte(i >> 12)
	}
	d := Sum(content)
	for _, tt := range []struct {
		name       string
		size1      int64
		wantBlocks int // of the first upload
	}{
		{"same part size", 1 << 20, 5},
		// The first upload's blocks are gone and it sends all of them
		// again.
		{"another part size", 1<<20 + 7, 8},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, b, f := twoAzure(t, tt.size1, 1<<20)
			var once sync.Once
			first := 0
			f.SetIntercept(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
				if r.URL.Query().Get("comp") != "block" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
					return false
				}
				first++
				if first == 4 {
					once.Do(func() {
						if _, err := b.Put(context.Background(), bytes.NewReader(content), d); err != nil {
							t.Errorf("second Put: %v", err)
						}
					})
				}
				return false
			})
			if _, err := a.Put(t.Context(), bytes.NewReader(content), d); err != nil {
				t.Fatalf("first Put: %v", err)
			}
			if got, ok := f.Object(a.key(d)); !ok || !bytes.Equal(got, content) {
				t.Error("object missing or wrong")
			}
			if first != tt.wantBlocks {
				t.Errorf("the first upload sent %d blocks, want %d", first, tt.wantBlocks)
			}
		})
	}
	// Writers of both part sizes race. A commit makes Azure drop every
	// uncommitted block of the blob, so a writer whose blocks went with a
	// commit of the other part size gets InvalidBlockList for its own and
	// uploads again, at most maxUploadRestarts times (see uploadBlocks).
	// With four writers of the other size it can lose that often in a row,
	// and then its Put fails with InvalidBlockList, which
	// TestAzureLostBlocks forces. What holds on every schedule: no Put
	// fails in another way, one succeeds, since a commit is only refused
	// after another was accepted and the first one sent finds all its
	// blocks, and the blob is whole.
	t.Run("many at once", func(t *testing.T) {
		a, b, f := twoAzure(t, 1<<20, 1<<20+7)
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			s := []*Azure{a, b}[i%2]
			wg.Go(func() {
				_, errs[i] = s.Put(WithRewrite(context.Background()), bytes.NewReader(content), d)
			})
		}
		wg.Wait()
		stored := 0
		for i, err := range errs {
			var ce *CloudError
			switch {
			case err == nil:
				stored++
			case !errors.As(err, &ce) || ce.Code != "InvalidBlockList":
				t.Errorf("Put %d: %v", i, err)
			}
		}
		if stored == 0 {
			t.Errorf("no Put succeeded: %v", errs)
		}
		if got, ok := f.Object(a.key(d)); !ok || !bytes.Equal(got, content) {
			t.Error("object missing or wrong")
		}
	})
}

// TestAzureLostBlocks checks that an upload whose blocks keep vanishing
// ends with an error, and that no blob is visible before the block list.
func TestAzureLostBlocks(t *testing.T) {
	s, f := newTestAzure(t, nil)
	content := make([]byte, 2<<20+1)
	key := s.key(Sum(content))
	f.SetIntercept(func(_ http.ResponseWriter, r *http.Request, _ string) bool {
		if r.URL.Query().Get("comp") == "blocklist" {
			if _, ok := f.Object(key); ok {
				t.Error("the blob is visible before its block list")
			}
			f.DropUncommitted()
		}
		return false
	})
	var ce *CloudError
	if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); !errors.As(err, &ce) || ce.Code != "InvalidBlockList" {
		t.Errorf("Put = %v, want InvalidBlockList", err)
	}
	if n := f.Count("PUT", "comp=blocklist"); n != 1+maxUploadRestarts {
		t.Errorf("%d block lists sent, want %d", n, 1+maxUploadRestarts)
	}
	if _, ok := f.Object(key); ok {
		t.Error("the failed upload left a blob")
	}

	// A failure in the middle leaves only uncommitted blocks.
	f.SetIntercept(func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if r.URL.Query().Get("comp") == "blocklist" {
			fakecloud.AzureError(w, http.StatusForbidden, "AuthorizationPermissionMismatch")
			return true
		}
		return false
	})
	if _, err := s.Put(t.Context(), bytes.NewReader(content), Digest{}); !isCloudStatus(err, http.StatusForbidden) {
		t.Errorf("Put = %v, want the 403", err)
	}
	if ok, err := s.Exists(t.Context(), Sum(content)); ok || err != nil || f.Uncommitted(key) != 3 {
		t.Errorf("Exists = %v, %v with %d uncommitted blocks", ok, err, f.Uncommitted(key))
	}
}

func TestAzureBlockLimits(t *testing.T) {
	const part = 64 << 20
	for size, want := range map[int64]int64{part + 1: part, part * azureMaxBlocks: part, part*azureMaxBlocks + 1: part + 1, 190 << 40: (190<<40 + azureMaxBlocks - 1) / azureMaxBlocks} {
		got := azureBlockSize(part, size)
		if got != want || (size+got-1)/got > azureMaxBlocks {
			t.Errorf("block size of %d bytes = %d, want %d", size, got, want)
		}
	}
	if a, b := azureBlockID(1<<20, 0), azureBlockID(4000<<20, azureMaxBlocks-1); len(a) != len(b) || a == b {
		t.Errorf("block IDs %q and %q", a, b)
	}
}

func TestAzureWrongKey(t *testing.T) {
	const wrong = "d3Jvbmcta2V5LWRvLW5vdC1wcmludA==" //nolint:gosec // Not a credential.
	s, f := newTestAzure(t, func(o *AzureOptions) { o.Tokens, o.AccountKey = nil, wrong })
	_, err := s.Put(t.Context(), strings.NewReader("x"), Digest{})
	var ce *CloudError
	if !errors.As(err, &ce) || ce.StatusCode != http.StatusForbidden || ce.Code != "AuthenticationFailed" {
		t.Errorf("Put = %v, want AuthenticationFailed", err)
	}
	if strings.Contains(err.Error(), wrong) {
		t.Errorf("error leaks the key: %v", err)
	}
	if len(f.Requests()) != 0 {
		t.Error("the fake accepted a wrong signature")
	}
}

// TestAzureListCursor checks that paging through a listing reads each page
// once, and that a call without a remembered marker gives the same answer.
func TestAzureListCursor(t *testing.T) {
	clk := &fakeClock{t: time.Now()}
	s, f := newTestAzure(t, func(o *AzureOptions) { o.now = clk.now })
	want := putBlobs(t, s, 30)
	lists := func() int { return f.Count("GET", "comp=list") }
	if got := listAll(t, s, 5); !slices.Equal(got, want) {
		t.Fatalf("listed %v, want %v", got, want)
	}
	if n := lists(); n != 6 {
		t.Errorf("%d List Blobs requests for 6 pages, want 6", n)
	}

	next := func(after Digest) []Info {
		t.Helper()
		infos, err := s.List(t.Context(), after, 5)
		if err != nil {
			t.Fatal(err)
		}
		return infos
	}
	digests := func(infos []Info) (out []Digest) {
		for _, i := range infos {
			out = append(out, i.Digest)
		}
		return out
	}
	// The marker is used once; asking again reads from the start.
	next(Digest{})
	before := lists()
	if got := digests(next(want[4])); !slices.Equal(got, want[5:10]) || lists() != before+1 {
		t.Errorf("second page = %v with %d requests", got, lists()-before)
	}
	before = lists()
	if got := digests(next(want[4])); !slices.Equal(got, want[5:10]) || lists() != before+2 {
		t.Errorf("second page again = %v with %d requests, want 2", got, lists()-before)
	}
	// A marker that is too old is not used, and few are kept.
	next(Digest{})
	clk.advance(azureCursorAge + time.Second)
	f.Tokens.Issue() // The clock moved: any token is fine, but the store's is kept valid below.
	s.tokens.cache.Drop(func(bearer, time.Duration) bool { return true })
	before = lists()
	if got := digests(next(want[4])); !slices.Equal(got, want[5:10]) || lists() != before+2 {
		t.Errorf("page after an expired marker = %v with %d requests, want 2", got, lists()-before)
	}
	for i := range 12 {
		if _, err := s.List(t.Context(), Digest{}, i+1); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.cursors) != azureCursors {
		t.Errorf("%d markers kept, want %d", len(s.cursors), azureCursors)
	}
	// A blob deleted or added between two pages does not upset the rest.
	next(Digest{})
	if err := s.Delete(t.Context(), want[5]); err != nil {
		t.Fatal(err)
	}
	if got := digests(next(want[4])); !slices.Equal(got, want[6:11]) {
		t.Errorf("page after a delete = %v, want %v", got, want[6:11])
	}
}

func TestParseAzureError(t *testing.T) {
	a := &azureAPI{}
	e := &CloudError{StatusCode: http.StatusNotFound}
	a.failure(e, http.Header{}, []byte("\xef\xbb\xbf<Error><Code>BlobNotFound</Code><Message>Gone.\nRequestId:1</Message></Error>"))
	if e.Code != "BlobNotFound" || e.Message != "Gone." || e.noStore || !isMissing(e) {
		t.Errorf("error = %+v", e)
	}
	// A HEAD has only the header.
	e = &CloudError{StatusCode: http.StatusNotFound}
	a.failure(e, http.Header{"X-Ms-Error-Code": {"ContainerNotFound"}}, nil)
	if !e.noStore || isMissing(e) {
		t.Errorf("error = %+v", e)
	}
}

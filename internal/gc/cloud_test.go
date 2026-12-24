package gc

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

// issued has a fake issue the tokens of a store.
type issued struct{ *fakecloud.Tokens }

func (i issued) Fetch(context.Context) (string, time.Time, error) {
	return i.Issue(), time.Now().Add(time.Hour), nil
}

// bucket is what the fakes of both services offer.
type bucket interface {
	http.Handler
	Keys() []string
	SetObject(key string, b []byte)
	SetClock(t time.Time)
	SetPageCap(n int)
	SetIntercept(f fakecloud.Intercept) fakecloud.Intercept
}

// TestCloudStoresCollect runs garbage collection on the Azure and Google
// Cloud Storage stores with a listing of many pages: it deletes every
// unreferenced blob and nothing else, and a listing that breaks off in the
// middle deletes nothing.
func TestCloudStoresCollect(t *testing.T) {
	type store interface {
		blob.Store
		blob.PinnerSetter
	}
	const prefix = "prod/"
	for name, open := range map[string]func(t *testing.T) (store, bucket){
		"azure": func(t *testing.T) (store, bucket) {
			f := fakecloud.NewAzure(t)
			srv := httptest.NewServer(f)
			t.Cleanup(srv.Close)
			s, err := blob.NewAzure(blob.AzureOptions{CloudOptions: blob.CloudOptions{Prefix: prefix, TempDir: t.TempDir(), MaxRetries: -1},
				Endpoint: srv.URL, Account: f.Account, Container: f.Container, AccountKey: f.KeyText()})
			if err != nil {
				t.Fatal(err)
			}
			return s, f
		},
		"gcs": func(t *testing.T) (store, bucket) {
			f := fakecloud.NewGCS(t)
			srv := httptest.NewServer(f)
			t.Cleanup(srv.Close)
			s, err := blob.NewGCS(blob.GCSOptions{CloudOptions: blob.CloudOptions{Prefix: prefix, TempDir: t.TempDir(), MaxRetries: -1},
				Endpoint: srv.URL, Bucket: f.Bucket, Tokens: issued{f.Tokens}})
			if err != nil {
				t.Fatal(err)
			}
			return s, f
		},
	} {
		t.Run(name, func(t *testing.T) {
			st, f := open(t)
			t.Cleanup(func() { _ = st.Close() })
			f.SetClock(time.Now())
			f.SetPageCap(7)

			// newEnv's metadata store, with this blob store.
			e := newEnv(t, loose)
			testutil.Pin(st, e.store)
			rec, err := audit.New(audit.Options{Output: e.audit})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close(context.Background()) })
			e.gc, err = New(Options{Config: e.cfg, Store: e.locks, Blobs: st, Roots: []blob.Digest{blob.Sum([]byte("probe"))},
				Audit: rec, Metrics: NewMetrics(metrics.NewRegistry()), Now: e.clk.Now})
			if err != nil {
				t.Fatal(err)
			}

			var keep []string
			const n = 60
			for i := range n {
				content := fmt.Sprintf("blob %d", i)
				info, err := st.Put(t.Context(), strings.NewReader(content), blob.Digest{})
				if err != nil {
					t.Fatal(err)
				}
				if i%3 == 0 {
					h := info.Digest.Hex()
					keep = append(keep, prefix+"sha256/"+h[:2]+"/"+h)
					e.reference(fmt.Sprintf("kept%d", i), info.Digest, info.Pin)
				}
			}
			for _, foreign := range []string{"other/sha256/aa/" + strings.Repeat("a", 64), prefix + "sha256/readme"} {
				f.SetObject(foreign, []byte("not ours"))
				keep = append(keep, foreign)
			}
			e.expirePins()

			// The listing breaks off: the run fails and marks nothing for
			// what it did not see, and nothing is deleted.
			lists := 0
			f.SetIntercept(func(w http.ResponseWriter, r *http.Request, key string) bool {
				if key != "" || r.Method != http.MethodGet {
					return false
				}
				if lists++; lists < 4 {
					return false
				}
				http.Error(w, "broken", http.StatusForbidden)
				return true
			})
			if rep, err := e.run(meta.GCModeDelete, 0); err == nil {
				t.Errorf("a run with a broken listing succeeded: %+v", rep)
			}
			f.SetIntercept(nil)
			before := slices.DeleteFunc(f.Keys(), isMarker)
			if len(before) != n+2 {
				t.Fatalf("%d objects after a broken listing, want %d", len(before), n+2)
			}

			if rep := e.ready(); rep.Listed != n {
				t.Fatalf("dry run = %+v, want %d listed", rep, n)
			}
			rep := e.mustRun(meta.GCModeDelete, 0)
			if rep.Deleted != n-n/3 || rep.Error != "" {
				t.Fatalf("delete run = %+v, want %d deleted", rep, n-n/3)
			}
			slices.Sort(keep)
			if got := slices.DeleteFunc(f.Keys(), isMarker); !slices.Equal(got, keep) {
				t.Errorf("objects left = %q, want %q", got, keep)
			}
		})
	}
}

func isMarker(key string) bool { return strings.HasSuffix(key, "stowhouse-gc-owner") }

package gc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// raceStore is what the race test needs of a metadata store.
type raceStore interface {
	Store
	meta.Documents
}

// TestScrubRacesGC runs verifies and background passes against delete runs
// and writers that drop and store the same few blobs again and again, on
// the in-memory store and on Postgres. Nothing is ever damaged, so any
// problem is a false alarm.
func TestScrubRacesGC(t *testing.T) {
	// Set here and not by each store's run: the two run at the same time,
	// and the first to end must not put the pause back under the other.
	setVar(t, &scrubRetryDelay, 0)
	t.Run("memory", func(t *testing.T) {
		t.Parallel()
		scrubRacesGC(t, testutil.NewStore())
	})
	t.Run("postgres", func(t *testing.T) {
		t.Parallel()
		scrubRacesGC(t, openTestPostgres(t))
	})
}

// openTestPostgres opens a store in a schema of this test's own; it skips
// without STOWHOUSE_TEST_POSTGRES_DSN.
func openTestPostgres(t *testing.T) *meta.Postgres {
	t.Helper()
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "gc_" + hex.EncodeToString(b)
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Errorf("drop schema: %v", err)
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	s, err := meta.OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: schema, MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// slowStore takes a while to open a blob, as a rate-limited read of the
// blobs before it does: time for collection to delete what was listed.
type slowStore struct{ *blob.FS }

func (s slowStore) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	if err := sleep(ctx, 30*time.Millisecond); err != nil {
		return nil, blob.Info{}, err
	}
	return s.FS.Get(ctx, d)
}

func scrubRacesGC(t *testing.T, store raceStore) {
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Pins and marks last far longer than the time between two reads of
	// a blob, as in production, but short enough to see many deletions.
	const pinTTL, sweepDelay = 150 * time.Millisecond, 400 * time.Millisecond
	pinFor := func(ttl time.Duration) {
		fs.SetPinner(blob.PinnerFunc(func(ctx context.Context, d blob.Digest) (blob.PinID, bool, error) {
			return store.PinBlob(ctx, d, ttl)
		}))
	}
	cfg := config.DefaultGC()
	cfg.MinAge, cfg.SweepDelay = config.Duration(time.Nanosecond), config.Duration(sweepDelay)
	cfg.MaxDeleteFraction, cfg.MaxWindowFraction = 1, 1e9
	cfg.Scrub.Interval, cfg.Scrub.BytesPerSecond = config.Duration(time.Nanosecond), 1<<40
	g, err := New(Options{Config: cfg, Store: store, Blobs: slowStore{fs}})
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var wg sync.WaitGroup
	var deleted, verified, gone atomic.Int64
	fail := func(what string, err error) {
		if err != nil && ctx.Err() == nil {
			t.Errorf("%s: %v", what, err)
			stop()
		}
	}
	// Blobs in constant use, so that a walk takes over a second. Nothing
	// collects yet, so their pins may last long enough for any machine.
	pinFor(time.Minute)
	for i := range 40 {
		info, err := fs.Put(ctx, strings.NewReader(fmt.Sprint("kept ", i)), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.PutDocument(ctx, meta.Document{Repo: "npm", Key: fmt.Sprint("/kept/", i), FetchedAt: time.Now(), Digest: info.Digest, Size: info.Size, Pin: info.Pin}); err != nil {
			t.Fatal(err)
		}
	}
	pinFor(pinTTL)
	// Writers: each owns a few contents and references them half the time.
	for w := range 6 {
		wg.Go(func() {
			for i := 0; ctx.Err() == nil; i++ {
				key := fmt.Sprintf("/w%d/%d", w, i%4)
				content := strings.Repeat(key, 2000)
				info, err := fs.Put(ctx, strings.NewReader(content), blob.Digest{})
				if err != nil {
					fail("put", err)
					return
				}
				err = store.PutDocument(ctx, meta.Document{Repo: "npm", Key: key, FetchedAt: time.Now(), Digest: info.Digest, Size: info.Size, Pin: info.Pin})
				if errors.Is(err, meta.ErrBlobUnpinned) {
					continue // The pin ran out on a slow machine; a client would try again.
				}
				fail("reference", err)
				_ = sleep(ctx, 200*time.Millisecond)
				fail("drop", store.DeleteDocument(ctx, "npm", key))
				// Long enough unreferenced for a delete run to take it.
				_ = sleep(ctx, time.Duration(i%3)*(pinTTL+sweepDelay))
			}
		})
	}
	wg.Go(func() {
		for ctx.Err() == nil {
			// Another test's session may refuse a run; the next one goes.
			if rep, err := g.Do(ctx, Request{Mode: meta.GCModeDelete}); err == nil {
				deleted.Add(rep.Deleted)
			}
			_ = sleep(ctx, 5*time.Millisecond)
		}
	})
	wg.Go(func() {
		for ctx.Err() == nil {
			rep, err := g.Verify(ctx, VerifyRequest{Report: func(p Problem) error { return fmt.Errorf("false alarm: %+v", p) }})
			fail("verify", err)
			verified.Add(rep.Blobs)
			gone.Add(rep.Unreferenced)
		}
	})
	wg.Go(func() {
		for ctx.Err() == nil {
			fail("scrub", g.scrubPass(ctx))
		}
	})
	for deadline := time.Now().Add(60 * time.Second); ctx.Err() == nil && (deleted.Load() < 15 || gone.Load() < 3); {
		if time.Now().After(deadline) {
			t.Errorf("only %d blobs deleted, %d of them between being listed and read", deleted.Load(), gone.Load())
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	wg.Wait()
	bg := context.WithoutCancel(t.Context())
	st, err := store.BlobScrubState(bg)
	if err != nil || st.Last.Problems()+st.Counts.Problems() != 0 || st.LastCompletedAt.IsZero() {
		t.Errorf("scrub state = %+v, %v; want finished cycles without a problem", st, err)
	}
	if open, err := store.BlobScrubFindings(bg, time.Time{}, 10); err != nil || len(open) != 0 {
		t.Errorf("findings = %+v, %v; want none", open, err)
	}
	t.Logf("%d deleted, %d verified, %d gone when read", deleted.Load(), verified.Load(), gone.Load())
}

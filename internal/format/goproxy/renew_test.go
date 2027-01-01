package goproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const (
	// recordedOld and recordedNew hold what sum.golang.org answered on
	// 2026-11-22, when a tree note had the Ed25519 signature alone, and on
	// 2026-12-31, when it had the ML-DSA-44 one too.
	recordedOld = "sumdb/sum.golang.org"
	recordedNew = "sumdb/sum.golang.org-two-signatures"

	tomlLookup = "/lookup/" + tomlEsc + "@v0.3.1"
)

// signingSumDB is sum.golang.org before and after it added the second
// signature. Its lookups have one signature until answer replaces them.
type signingSumDB struct {
	*httptest.Server
	mu       sync.Mutex
	lookup   http.HandlerFunc
	requests []string
}

func newSigningSumDB(t *testing.T) *signingSumDB {
	t.Helper()
	db := &signingSumDB{}
	db.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		db.mu.Lock()
		db.requests = append(db.requests, r.URL.Path)
		lookup := db.lookup
		db.mu.Unlock()
		if lookup != nil && strings.HasPrefix(r.URL.Path, "/lookup/") {
			lookup(w, r)
			return
		}
		serveRecorded(w, r, recordedOld, recordedNew)
	}))
	t.Cleanup(db.Close)
	return db
}

// serveRecorded answers r from the first of dirs that has its path.
func serveRecorded(w http.ResponseWriter, r *http.Request, dirs ...string) {
	for _, dir := range dirs {
		p := filepath.Join("testdata", filepath.FromSlash(path.Join(dir, r.URL.Path)))
		if b, err := os.ReadFile(p); err == nil { //nolint:gosec // Test fixture path built from the request.
			_, _ = w.Write(b) //nolint:gosec // Recorded fixture.
			return
		}
	}
	http.NotFound(w, r)
}

func twoSignatures(w http.ResponseWriter, r *http.Request) { serveRecorded(w, r, recordedNew) }

// answer makes the database answer lookups with h.
func (db *signingSumDB) answer(h http.HandlerFunc) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.lookup = h
}

// lookups returns how many lookups were asked for since the last call.
func (db *signingSumDB) lookups() int {
	db.mu.Lock()
	defer db.mu.Unlock()
	n := len(slices.DeleteFunc(db.requests, func(p string) bool { return !strings.HasPrefix(p, "/lookup/") }))
	db.requests = nil
	return n
}

func (db *signingSumDB) config() *config.GoSumDB {
	return &config.GoSumDB{Name: config.DefaultGoSumDBName, URL: db.URL, PublicKey: config.DefaultGoSumDBKey}
}

// wantLookup reads the toml lookup through stowhouse and checks it is the
// one recorded in dir.
func wantLookup(t *testing.T, e *env, dir string) response {
	t.Helper()
	resp, body := e.get(t, "/sumdb/"+config.DefaultGoSumDBName+tomlLookup)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, readFixture(t, dir+tomlLookup)) {
		t.Fatalf("lookup: status %d, want 200 and the record in %s:\n%s", resp.StatusCode, dir, body)
	}
	return resp
}

// TestSumDBRecordGainsSignature: a record cached with one signature is
// fetched again once the database signs with two.
func TestSumDBRecordGainsSignature(t *testing.T) {
	db := newSigningSumDB(t)
	e := newEnv(t, envOptions{sumdb: db.config()})
	wantLookup(t, e, recordedOld)
	db.answer(twoSignatures)
	wantLookup(t, e, recordedNew)
}

// TestGoClientSecondSignature: the go command, which requires both
// signatures since 1.27.5 and 1.26.12, downloads a module whose record was
// cached with one.
func TestGoClientSecondSignature(t *testing.T) {
	db := newSigningSumDB(t)
	e := newEnv(t, envOptions{sumdb: db.config()})
	wantLookup(t, e, recordedOld)
	db.answer(twoSignatures)
	c := newGoClient(t, e.repoURL, config.DefaultGoSumDBName)
	if out, err := c.run(t, t.TempDir(), "mod", "download", toml+"@v0.3.1"); err != nil {
		t.Fatalf("go mod download: %v\n%s", err, out)
	}
}

// TestSumDBRecordKept: whatever the database answers instead of the same
// record with both signatures, the cached record is served and the database
// is not asked again for it until renewEvery has passed.
func TestSumDBRecordKept(t *testing.T) {
	edited := func(from, to string) http.HandlerFunc {
		rec := readFixture(t, recordedNew+tomlLookup)
		if !bytes.Contains(rec, []byte(from)) {
			t.Fatalf("the recorded lookup lacks %q", from)
		}
		rec = bytes.Replace(rec, []byte(from), []byte(to), 1)
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rec) }
	}
	for name, answer := range map[string]http.HandlerFunc{
		"one signature":  nil,
		"down":           func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusServiceUnavailable) },
		"not found":      http.NotFound,
		"forbidden":      func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) },
		"not a record":   func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>Sign in</html>") },
		"another hash":   edited("h1:WXkY", "h1:AAAA"),
		"another number": edited("229\n", "230\n"),
		"unsigned tree":  edited("\n75495678\n", "\n75495679\n"),
	} {
		t.Run(name, func(t *testing.T) {
			db := newSigningSumDB(t)
			e := newEnv(t, envOptions{sumdb: db.config()})
			now := time.Now()
			e.handler.sumdb.now = func() time.Time { return now }
			wantLookup(t, e, recordedOld)
			db.lookups()

			db.answer(answer)
			for range 3 {
				resp := wantLookup(t, e, recordedOld)
				if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
					t.Errorf("Cache-Control of a record to be renewed = %q, want no-cache", cc)
				}
			}
			if n := db.lookups(); n != 1 {
				t.Errorf("the database was asked %d times, want once", n)
			}

			now = now.Add(renewEvery)
			if _, err := e.store.DeleteExpiredNegatives(t.Context(), time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			db.answer(twoSignatures)
			wantLookup(t, e, recordedNew)
		})
	}
}

// TestSumDBRecordComplete: a record with both signatures, renewed or
// fetched so, is final.
func TestSumDBRecordComplete(t *testing.T) {
	for name, renewed := range map[string]bool{"renewed": true, "fetched": false} {
		t.Run(name, func(t *testing.T) {
			db := newSigningSumDB(t)
			e := newEnv(t, envOptions{sumdb: db.config()})
			if renewed {
				wantLookup(t, e, recordedOld)
			}
			db.answer(twoSignatures)
			wantLookup(t, e, recordedNew)
			db.lookups()
			for range 3 {
				resp := wantLookup(t, e, recordedNew)
				if cc := resp.Header.Get("Cache-Control"); cc != immutableCaching {
					t.Errorf("Cache-Control = %q, want %q", cc, immutableCaching)
				}
			}
			if n := db.lookups(); n != 0 {
				t.Errorf("the database was asked %d times for a complete record", n)
			}
		})
	}
}

// TestSumDBRecordOfCustomDatabase: only sum.golang.org has the second key.
func TestSumDBRecordOfCustomDatabase(t *testing.T) {
	db := newSigningSumDB(t)
	_, vkey, err := note.GenerateKey(rand.Reader, "sum.test")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.GoSumDB{Name: "sum.test", URL: db.URL, PublicKey: vkey}
	e := newEnv(t, envOptions{sumdb: cfg})
	for range 3 {
		resp, body := e.get(t, "/sumdb/"+cfg.Name+tomlLookup)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, readFixture(t, recordedOld+tomlLookup)) {
			t.Fatalf("lookup: status %d: %s", resp.StatusCode, body)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != immutableCaching {
			t.Errorf("Cache-Control = %q, want %q", cc, immutableCaching)
		}
		db.answer(twoSignatures)
	}
	if n := db.lookups(); n != 1 {
		t.Errorf("the database was asked %d times, want once", n)
	}
}

// TestSumDBRecordConcurrently: every client that asks while the record is
// being renewed gets the renewed one.
func TestSumDBRecordConcurrently(t *testing.T) {
	db := newSigningSumDB(t)
	e := newEnv(t, envOptions{sumdb: db.config()})
	wantLookup(t, e, recordedOld)
	db.answer(twoSignatures)
	want := readFixture(t, recordedNew+tomlLookup)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			resp, err := http.Get(e.repoURL + "/sumdb/" + config.DefaultGoSumDBName + tomlLookup) //nolint:gosec,noctx // Test server URL.
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if body, err := io.ReadAll(resp.Body); err != nil || !bytes.Equal(body, want) {
				t.Errorf("a concurrent client got %v:\n%s", err, body)
			}
		})
	}
	wg.Wait()
}

// TestSumDBRecordReplicas: an offline replica serves the cached record
// without asking, a client that leaves does not put the renewal off, and a
// record renewed by one replica is complete for the others.
func TestSumDBRecordReplicas(t *testing.T) {
	db := newSigningSumDB(t)
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewMemStore()
	testutil.Pin(blobs, store)
	replica := func(offline bool) *sumDB {
		up, err := upstream.New(upstream.Options{
			Repo: "go/sumdb", Blobs: blobs, Meta: store,
			Config: config.Upstream{
				URL: db.URL, Timeout: config.Duration(time.Minute), Offline: offline,
				Breaker: config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return newSumDB(config.DefaultGoSumDBName, config.DefaultGoSumDBKey, up, time.Minute, slog.New(slog.DiscardHandler))
	}
	want := func(s *sumDB, dir string, lookups int) {
		t.Helper()
		doc, _, err := s.clientDocument(t.Context(), tomlLookup)
		if err != nil {
			t.Fatal(err)
		}
		if body, err := s.read(tomlLookup, doc); err != nil || !bytes.Equal(body, readFixture(t, dir+tomlLookup)) {
			t.Fatalf("got %v, want the record in %s:\n%s", err, dir, body)
		}
		if n := db.lookups(); n != lookups {
			t.Errorf("the database was asked %d times, want %d", n, lookups)
		}
	}
	first, second, offline := replica(false), replica(false), replica(true)
	want(first, recordedOld, 1)
	want(offline, recordedOld, 0)

	ctx, cancel := context.WithCancel(t.Context())
	release := make(chan struct{})
	db.answer(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-release
		http.NotFound(w, r)
	})
	if _, _, err := first.clientDocument(ctx, tomlLookup); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)
	if len(first.unrenewed) != 0 {
		t.Errorf("a client that left put the renewal off: %v", first.unrenewed)
	}
	db.lookups()

	db.answer(twoSignatures)
	want(second, recordedNew, 1)
	want(first, recordedNew, 0)
	want(offline, recordedNew, 0)
}

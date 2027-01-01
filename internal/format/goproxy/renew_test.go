package goproxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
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

package goproxy

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// recordedSumDB serves the sum.golang.org responses recorded under
// testdata/sumdb/sum.golang.org on 2026-11-22: the lookups of the recorded
// toml and xerrors versions and the tiles that prove them, in the order
// the recording made them.
func recordedSumDB(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join("testdata", "sumdb", "sum.golang.org", filepath.FromSlash(r.URL.Path))
		b, err := os.ReadFile(p) //nolint:gosec // Test fixture path built from the request.
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b) //nolint:gosec // Recorded fixture.
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestRecordedSumDB verifies the recorded module content against the real
// sum.golang.org log, with the go command's built-in key: real signatures,
// real inclusion proofs.
func TestRecordedSumDB(t *testing.T) {
	db := recordedSumDB(t)
	e := newEnv(t, envOptions{sumdb: &config.GoSumDB{
		Name: config.DefaultGoSumDBName, URL: db.URL, PublicKey: config.DefaultGoSumDBKey,
	}})
	e.up.Tamper(toml, "v0.2.0", ".zip", readFixture(t, "upstream/"+tomlEsc+"/@v/v0.1.0.zip"))
	for _, tt := range []struct {
		path   string
		status int
	}{
		{"/" + tomlEsc + "/@v/v0.1.0.zip", http.StatusOK},
		{"/" + tomlEsc + "/@v/v0.1.0.mod", http.StatusOK},
		{"/" + tomlEsc + "/@v/v0.2.0.zip", http.StatusBadGateway},
		{"/" + tomlEsc + "/@v/v0.2.0.mod", http.StatusOK},
		{"/" + tomlEsc + "/@v/v0.3.1.zip", http.StatusOK},
		{"/golang.org/x/xerrors/@v/" + pseudo + ".zip", http.StatusOK},
		{"/golang.org/x/xerrors/@v/" + pseudo + ".mod", http.StatusOK},
	} {
		if resp, body := e.get(t, tt.path); resp.StatusCode != tt.status {
			t.Errorf("%s: status %d, want %d: %s", tt.path, resp.StatusCode, tt.status, body)
		}
	}
}

// testSumDB returns a sumDB over an upstream client for the server at url.
func testSumDB(t *testing.T, name, vkey, url string) *sumDB {
	t.Helper()
	blobs, err := blob.NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewMemStore()
	testutil.Pin(blobs, store)
	up, err := upstream.New(upstream.Options{
		Repo: "go/sumdb", Blobs: blobs, Meta: store,
		Config: config.Upstream{
			URL: url, Timeout: config.Duration(5 * time.Second),
			NegativeTTL: 0, MetadataTTL: 0,
			Breaker: config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return newSumDB(name, vkey, up, 5*time.Second, slog.New(slog.DiscardHandler))
}

// gosumLines returns a record source with made-up hashes, distinct per
// salt, so two databases built from different salts disagree.
func gosumLines(salt string) func(mod, ver string) ([]byte, error) {
	return func(mod, ver string) ([]byte, error) {
		if strings.HasPrefix(mod, "missing.example") {
			return nil, os.ErrNotExist
		}
		h := fmt.Sprintf("h1:%s%s%s=", salt, strings.ReplaceAll(mod, "/", ""), ver)
		return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", mod, ver, h, mod, ver, h), nil
	}
}

func TestSumDBErrors(t *testing.T) {
	const name = "sum.test"
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	a := sumdb.NewServer(sumdb.NewTestServer(skey, gosumLines("a")))
	b := sumdb.NewServer(sumdb.NewTestServer(skey, gosumLines("b")))
	var useB, down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case down.Load():
			http.Error(w, "down", http.StatusServiceUnavailable)
		case useB.Load():
			b.ServeHTTP(w, r)
		default:
			a.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	s := testSumDB(t, name, vkey, srv.URL)

	h, err := s.hash("example.com/one", "v1.0.0")
	if err != nil || !strings.HasPrefix(h, "h1:a") {
		t.Fatalf("hash = %q, %v", h, err)
	}
	if h, err := s.hash("example.com/one", "v1.0.0/go.mod"); err != nil || !strings.HasPrefix(h, "h1:a") {
		t.Fatalf("go.mod hash = %q, %v", h, err)
	}

	if _, err := s.hash("missing.example/x", "v1.0.0"); !errors.Is(err, errNotInSumDB) {
		t.Errorf("missing module: %v, want errNotInSumDB", err)
	}

	down.Store(true)
	if _, err := s.hash("example.com/two", "v1.0.0"); !errors.Is(err, upstream.ErrUnavailable) {
		t.Errorf("database down: %v, want ErrUnavailable", err)
	}
	down.Store(false)
	// The failed client was retired, so its cached error is gone.
	if _, err := s.hash("example.com/two", "v1.0.0"); err != nil {
		t.Errorf("after recovery: %v", err)
	}

	// A second log under the same key that disagrees with the first: a
	// fork, which must be detected, not believed.
	useB.Store(true)
	for _, m := range []string{"example.com/one", "example.com/two", "example.com/three"} {
		resp, err := http.Get(srv.URL + "/lookup/" + m + "@v1.0.0") //nolint:gosec,noctx // Test server URL.
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	_, err = s.hash("example.com/three", "v1.0.0")
	if !errors.Is(err, upstream.ErrIntegrity) || !errors.Is(err, errSumDBUnverified) {
		t.Errorf("forked log: %v, want an integrity error", err)
	}
}

func TestSumDBWrongKey(t *testing.T) {
	const name = "sum.test"
	skey, _, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(sumdb.NewServer(sumdb.NewTestServer(skey, gosumLines("a"))))
	t.Cleanup(srv.Close)
	s := testSumDB(t, name, otherKey, srv.URL)
	if _, err := s.hash("example.com/one", "v1.0.0"); !errors.Is(err, upstream.ErrIntegrity) {
		t.Errorf("record signed by another key: %v, want an integrity error", err)
	}
}

func TestSumDBRecycle(t *testing.T) {
	const name = "sum.test"
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(sumdb.NewServer(sumdb.NewTestServer(skey, gosumLines("a"))))
	t.Cleanup(srv.Close)
	s := testSumDB(t, name, vkey, srv.URL)
	now := time.Now()
	s.now = func() time.Time { return now }
	if _, err := s.hash("example.com/one", "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	first := s.gen
	now = now.Add(maxClientAge)
	if _, err := s.hash("example.com/two", "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	if s.gen == first {
		t.Error("client not replaced after maxClientAge")
	}
	if len(s.latest) == 0 {
		t.Error("latest tree head not kept")
	}
}

func TestValidPassthrough(t *testing.T) {
	tests := []struct {
		path, mod string
		ok        bool
	}{
		{"/supported", "", true},
		{"/latest", "", true},
		{"/lookup/" + tomlEsc + "@v0.3.1", toml, true},
		{"/lookup/" + tomlEsc + "@v0.3", "", false},
		{"/lookup/" + tomlEsc + "@!v0.3.1", "", false},
		{"/lookup/github.com/BurntSushi/toml@v0.3.1", "", false},
		{"/tile/8/0/x001/234", "", true},
		{"/tile/8/1/000.p/5", "", true},
		{"/tile/8/data/000", "", true},
		{"/tile/8/0/abc", "", false},
		{"/tile/../latest", "", false},
		{"/other", "", false},
	}
	for _, tt := range tests {
		mod, ok := validPassthrough(tt.path)
		if ok != tt.ok || mod != tt.mod {
			t.Errorf("validPassthrough(%q) = %q, %v; want %q, %v", tt.path, mod, ok, tt.mod, tt.ok)
		}
	}
}

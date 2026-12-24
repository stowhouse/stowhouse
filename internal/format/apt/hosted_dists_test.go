package apt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// helloDeb is hello 1.0 for amd64, whose bytes differ with note under
// one file name.
func helloDeb(t testing.TB, note string) []byte {
	t.Helper()
	return testDeb(t, "Package: hello\nVersion: 1.0\nArchitecture: amd64\nMaintainer: Test <t@example.invalid>\nDescription: "+note+"\n")
}

// packagesOf returns the Package and Filename fields of a Packages index,
// "<package> <filename>" per entry.
func packagesOf(b []byte) []string {
	var out []string
	pkg := ""
	for line := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "Package: "); ok {
			pkg = v
		}
		if v, ok := strings.CutPrefix(line, "Filename: "); ok {
			out = append(out, pkg+" "+v)
		}
	}
	return out
}

// A hosted repository with several distributions and components (ADR
// 0054): an upload names its distribution and component in its path, each
// distribution has its own signed Release listing every component's
// indexes, and one file name holds different packages in two
// distributions.
func TestHostedDistributionsAndComponents(t *testing.T) {
	e := newHostedEnv(t)
	bookworm, trixie := helloDeb(t, "built for bookworm"), helloDeb(t, "built for trixie")
	upload := func(p string, deb []byte, code int) map[string]string {
		t.Helper()
		rec := e.do(http.MethodPut, "multi", p, tokWrite, deb)
		wantCode(t, "PUT "+p, rec, code)
		var out map[string]string
		if code < 300 {
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("PUT %s answered %q: %v", p, rec.Body.String(), err)
			}
			if got := rec.Header().Get("Location"); got != "/repository/multi/"+out["path"] {
				t.Errorf("PUT %s: Location %q, path %q", p, got, out["path"])
			}
		} else {
			out = map[string]string{"error": rec.Body.String()}
		}
		return out
	}
	// The first distribution keeps the pool layout a repository with one
	// distribution has; the others have a pool of their own.
	const (
		poolBookworm = "pool/main/h/hello/hello_1.0_amd64.deb"
		poolTrixie   = "pool/trixie/main/h/hello/hello_1.0_amd64.deb"
		poolContrib  = "pool/trixie/contrib/libz/libzz/libzz_2.0_all.deb"
	)
	if got := upload("dists/bookworm/main/hello_1.0_amd64.deb", bookworm, http.StatusCreated); got["path"] != poolBookworm || got["distribution"] != "bookworm" || got["component"] != "main" {
		t.Errorf("upload to bookworm main answered %v", got)
	}
	if got := upload("dists/trixie/main/incoming/2026/hello_1.0_amd64.deb", trixie, http.StatusCreated); got["path"] != poolTrixie || got["distribution"] != "trixie" {
		t.Errorf("upload to trixie main answered %v", got)
	}
	libzz := fakeupstream.MinimalDeb(t, "libzz", "2.0", "all")
	if got := upload("dists/trixie/contrib/libzz_2.0_all.deb", libzz, http.StatusCreated); got["path"] != poolContrib || got["component"] != "contrib" {
		t.Errorf("upload to trixie contrib answered %v", got)
	}
	// A package's own pool path names its place too.
	if got := upload("pool/bookworm/contrib/t/tool/tool_1.0_arm64.deb", fakeupstream.MinimalDeb(t, "tool", "1.0", "arm64"), http.StatusCreated); got["path"] != "pool/contrib/t/tool/tool_1.0_arm64.deb" || got["distribution"] != "bookworm" {
		t.Errorf("upload to bookworm's pool path answered %v", got)
	}
	upload("dists/trixie/main/hello_1.0_amd64.deb", trixie, http.StatusConflict)
	for p, want := range map[string]string{
		"hello_1.0_amd64.deb":                     "upload to dists/<distribution>/<component>/<file>.deb (distributions: bookworm, trixie; components: main, contrib)",
		"upload/hello_1.0_amd64.deb":              "several distributions or components",
		"pool/other/h/hello/hello_1.0_amd64.deb":  "several distributions or components",
		"dists/sid/main/hello_1.0_amd64.deb":      "sid is not one of this repository's distributions (apt.distributions: bookworm, trixie)",
		"dists/trixie/non-free/hello_1.0_all.deb": "non-free is not one of this repository's components (main, contrib)",
		"dists/trixie/hello_1.0_amd64.deb":        "several distributions or components",
	} {
		if got := upload(p, trixie, http.StatusBadRequest); !strings.Contains(got["error"], want) {
			t.Errorf("PUT %s answered %q, want it to say %q", p, got["error"], want)
		}
	}
	// The place is checked after the token, as the rest of the upload is.
	wantCode(t, "anonymous PUT to an unknown distribution", e.do(http.MethodPut, "multi", "dists/sid/main/hello_1.0_amd64.deb", "", trixie), http.StatusUnauthorized)
	wantCode(t, "read-only token PUT", e.do(http.MethodPut, "multi", "dists/sid/main/hello_1.0_amd64.deb", tokRead, trixie), http.StatusForbidden)

	for dist, want := range map[string]map[string][]string{
		"bookworm": {
			"main/binary-amd64/Packages":    {"hello " + poolBookworm},
			"main/binary-arm64/Packages":    nil,
			"contrib/binary-amd64/Packages": nil,
			"contrib/binary-arm64/Packages": {"tool pool/contrib/t/tool/tool_1.0_arm64.deb"},
		},
		"trixie": {
			"main/binary-amd64/Packages":    {"hello " + poolTrixie},
			"main/binary-arm64/Packages":    nil,
			"contrib/binary-amd64/Packages": {"libzz " + poolContrib},
			"contrib/binary-arm64/Packages": {"libzz " + poolContrib},
		},
	} {
		rel := e.release("multi", dist)
		if len(rel.files) != 16 || !rel.byHash {
			t.Errorf("%s: the Release lists %d files (by-hash %v), want 16: per component two architectures of Packages and Packages.gz, and Sources and Translation-en with theirs", dist, len(rel.files), rel.byHash)
		}
		text := string(e.get("multi", "dists/"+dist+"/Release"))
		for _, field := range []string{"Suite: " + dist + "\n", "Codename: " + dist + "\n", "Components: main contrib\n", "Architectures: amd64 arm64\n"} {
			if !strings.Contains(text, field) {
				t.Errorf("%s: the Release lacks %q:\n%s", dist, field, text)
			}
		}
		for p, entries := range want {
			b := e.get("multi", "dists/"+dist+"/"+p)
			if got := packagesOf(b); !slices.Equal(got, entries) {
				t.Errorf("%s %s lists %q, want %q", dist, p, got, entries)
			}
			if got := packagesOf([]byte(gunzip(t, e.get("multi", "dists/"+dist+"/"+p+".gz")))); !slices.Equal(got, entries) {
				t.Errorf("%s %s.gz lists %q, want %q", dist, p, got, entries)
			}
			sum := sha256.Sum256(b)
			wantCode(t, "GET by-hash "+dist+" "+p, e.do(http.MethodGet, "multi", fmt.Sprintf("dists/%s/%s/by-hash/SHA256/%x", dist, path.Dir(p), sum), tokRead, nil), http.StatusOK)
		}
	}
	// A distribution's index is not served by hash below another.
	sum := sha256.Sum256(e.get("multi", "dists/trixie/contrib/binary-amd64/Packages"))
	wantCode(t, "GET trixie's index by hash below bookworm", e.do(http.MethodGet, "multi", fmt.Sprintf("dists/bookworm/contrib/binary-amd64/by-hash/SHA256/%x", sum), tokRead, nil), http.StatusNotFound)
	if got := e.get("multi", poolBookworm); !bytes.Equal(got, bookworm) {
		t.Error("bookworm's hello is not the package uploaded to bookworm")
	}
	if got := e.get("multi", poolTrixie); !bytes.Equal(got, trixie) {
		t.Error("trixie's hello is not the package uploaded to trixie")
	}
	for _, p := range []string{"pool/sid/main/h/hello/hello_1.0_amd64.deb", "pool/trixie/non-free/h/hello/hello_1.0_amd64.deb", "pool/non-free/h/hello/hello_1.0_amd64.deb",
		"pool/trixie/main/h/hello/extra/hello_1.0_amd64.deb", "dists/sid/InRelease", "dists/trixie/non-free/binary-amd64/Packages"} {
		wantCode(t, "GET "+p, e.do(http.MethodGet, "multi", p, tokRead, nil), http.StatusNotFound)
	}

	// A publish to one distribution leaves the other's indexes as built.
	h := e.raw["multi"]
	upload("dists/trixie/main/more_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "more", "1.0", "amd64"), http.StatusCreated)
	if got := packagesOf(e.get("multi", "dists/trixie/main/binary-amd64/Packages")); !slices.Equal(got, []string{"hello " + poolTrixie, "more pool/trixie/main/m/more/more_1.0_amd64.deb"}) {
		t.Errorf("trixie main after a publish lists %q", got)
	}
	// The revision marker is the repository's, so a publish dates every
	// distribution's Release forward (never back); bookworm's packages
	// stay as they were.
	if _, err := h.indexes(t.Context(), "bookworm"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(packagesOf(e.get("multi", "dists/bookworm/main/binary-amd64/Packages")), []string{"hello " + poolBookworm}) {
		t.Errorf("bookworm main changed by a publish to trixie")
	}

	// Both files are one version of hello; deleting trixie's leaves
	// bookworm's, and the version.
	files, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "multi", Name: "hello", Version: "1.0"})
	if err != nil || len(files) != 2 {
		t.Fatalf("hello 1.0 holds %d files (%v), want one per distribution", len(files), err)
	}
	wantCode(t, "DELETE trixie's hello", e.do(http.MethodDelete, "multi", poolTrixie, tokDelete, nil), http.StatusNoContent)
	wantCode(t, "GET the deleted package", e.do(http.MethodGet, "multi", poolTrixie, tokRead, nil), http.StatusNotFound)
	if got := packagesOf(e.get("multi", "dists/trixie/main/binary-amd64/Packages")); !slices.Equal(got, []string{"more pool/trixie/main/m/more/more_1.0_amd64.deb"}) {
		t.Errorf("trixie main after the delete lists %q", got)
	}
	if got := packagesOf(e.get("multi", "dists/bookworm/main/binary-amd64/Packages")); !slices.Equal(got, []string{"hello " + poolBookworm}) {
		t.Errorf("bookworm main after trixie's delete lists %q", got)
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "multi", "hello", "1.0"); err != nil {
		t.Errorf("hello 1.0 after deleting one of its two files: %v", err)
	}
	e.release("multi", "bookworm")
	e.release("multi", "trixie")
}

// A repository that had one distribution keeps its packages, their paths
// and its Release when a second distribution is added after the first; a
// distribution moved to the front keeps the packages uploaded to it.
func TestHostedAddingADistributionKeepsTheFirst(t *testing.T) {
	e := newHostedEnv(t)
	now := time.Now()
	e.raw["debs"].now = func() time.Time { return now }
	wantCode(t, "PUT", e.put("debs", "hello_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "hello", "1.0", "amd64")), http.StatusCreated)
	const pool = "pool/main/h/hello/hello_1.0_amd64.deb"
	release := e.get("debs", "dists/stable/Release")
	packages := e.get("debs", "dists/stable/main/binary-amd64/Packages")

	remount := func(dists ...string) {
		t.Helper()
		repo := debsRepo(t, e.cfg)
		apt := *repo.Apt
		apt.Distributions = dists
		repo.Apt = &apt
		e.mount(repo, nil, e.blobs)
		e.raw["debs"].now = func() time.Time { return now }
	}
	remount("stable", "testing")
	if got := e.get("debs", "dists/stable/Release"); !bytes.Equal(got, release) {
		t.Errorf("adding a distribution changed the first one's Release:\n%s\n---\n%s", release, got)
	}
	if got := e.get("debs", "dists/stable/main/binary-amd64/Packages"); !bytes.Equal(got, packages) {
		t.Errorf("adding a distribution changed the first one's Packages:\n%s", got)
	}
	wantCode(t, "GET the package at its path", e.do(http.MethodGet, "debs", pool, tokRead, nil), http.StatusOK)
	if got := e.get("debs", "dists/testing/main/binary-amd64/Packages"); len(got) != 0 {
		t.Errorf("the new distribution lists the first one's packages:\n%s", got)
	}
	// One component, two distributions: the upload must say which.
	wantCode(t, "PUT without a distribution", e.put("debs", "next_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "next", "1.0", "amd64")), http.StatusBadRequest)
	wantCode(t, "PUT to testing", e.do(http.MethodPut, "debs", "dists/testing/main/next_1.0_amd64.deb", tokWrite, fakeupstream.MinimalDeb(t, "next", "1.0", "amd64")), http.StatusCreated)

	// testing moved to the front: its package stays in it, at its path;
	// the packages stored without a distribution go to the first one.
	remount("testing", "stable")
	if got := packagesOf(e.get("debs", "dists/testing/main/binary-amd64/Packages")); !slices.Equal(got, []string{"hello " + pool, "next pool/testing/main/n/next/next_1.0_amd64.deb"}) {
		t.Errorf("testing, now first, lists %q", got)
	}
	if got := e.get("debs", "dists/stable/main/binary-amd64/Packages"); len(got) != 0 {
		t.Errorf("stable, now second, lists:\n%s", got)
	}
}

// The hosted handler's place and poolPath agree: what an upload stores is
// what the indexes of its distribution and component list.
func TestHostedPlace(t *testing.T) {
	e := newHostedEnv(t)
	h := e.raw["multi"]
	for _, dist := range []string{"bookworm", "trixie"} {
		for _, component := range []string{"main", "contrib"} {
			p := h.poolPath(dist, component, "libfoo", "1.0", "amd64")
			if d, c, ok := h.placePath(p); !ok || d != dist || c != component {
				t.Errorf("placePath(%s) = %s, %s, %v; want %s, %s", p, d, c, ok, dist, component)
			}
		}
	}
	for p, want := range map[string]string{
		"pool/main/libf/libfoo/libfoo_1.0_amd64.deb":            "bookworm main",
		"pool/bookworm/main/libf/libfoo/libfoo_1.0_amd64.deb":   "bookworm main",
		"pool/trixie/contrib/libf/libfoo/libfoo_1.0_amd64.deb":  "trixie contrib",
		"pool/trixie/libf/libfoo/libfoo_1.0_amd64.deb":          "",
		"pool/sid/main/libf/libfoo/libfoo_1.0_amd64.deb":        "",
		"pool/trixie/non-free/libf/libfoo/libfoo_1.0_amd64.deb": "",
		"pool/main/libfoo_1.0_amd64.deb":                        "",
		"dists/trixie/main/libf/libfoo/libfoo_1.0_amd64.deb":    "",
		"pool/trixie/main/x/libf/libfoo/libfoo_1.0_amd64.deb":   "",
	} {
		d, c, ok := h.placePath(p)
		if got := strings.TrimSpace(d + " " + c); (ok && got != want) || (!ok && want != "") {
			t.Errorf("placePath(%s) = %q, %v; want %q", p, got, ok, want)
		}
	}
}

// replicas mounts n more handlers of repo on the environment's stores,
// as replicas sharing a database and a blob store, and returns them with
// their authentication middleware. Each has the clock now.
func (e *hostedEnv) replicas(repo string, n int, now func() time.Time) []http.Handler {
	e.t.Helper()
	r, ok := e.cfg.Repository(repo)
	if !ok {
		e.t.Fatalf("no repository %s", repo)
	}
	handlers := make([]http.Handler, n)
	for i := range n {
		e.mount(r, nil, e.blobs)
		handlers[i] = e.handlers[repo]
		e.raw[repo].now = now
	}
	return handlers
}

// An index a publish superseded is served by hash by every replica, also
// one that never built it and one that started after the publish, until
// its window is over (ADR 0054). Without the shared store such a replica
// answers 404.
func TestHostedByHashSharedBetweenReplicas(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprintf("shared=%v", shared), func(t *testing.T) {
			e := newHostedEnv(t)
			if shared {
				e.indexes = e.store
			}
			var clock atomic.Int64
			clock.Store(time.Now().UnixNano())
			now := func() time.Time { return time.Unix(0, clock.Load()) }
			advance := func(d time.Duration) { clock.Add(int64(d)) }
			hs := e.replicas("multi", 2, now)
			a, b := hs[0], hs[1]
			get := func(h http.Handler, p string) *httptest.ResponseRecorder {
				t.Helper()
				return e.doOn(h, http.MethodGet, "multi", p, tokRead, nil)
			}
			put := func(h http.Handler, name string) {
				t.Helper()
				pkg, _, _ := strings.Cut(name, "_")
				wantCode(t, "PUT "+name, e.doOn(h, http.MethodPut, "multi", "dists/trixie/main/"+name, tokWrite, fakeupstream.MinimalDeb(t, pkg, "1.0", "amd64")), http.StatusCreated)
			}
			byHash := func(h http.Handler, b []byte) *httptest.ResponseRecorder {
				t.Helper()
				return get(h, fmt.Sprintf("dists/trixie/main/binary-amd64/by-hash/SHA256/%x", sha256.Sum256(b)))
			}
			want := http.StatusOK
			if !shared {
				want = http.StatusNotFound
			}

			put(a, "aa_1.0_amd64.deb")
			// A client reads the first state from replica a.
			wantCode(t, "GET InRelease from a", get(a, "dists/trixie/InRelease"), http.StatusOK)
			first := get(a, "dists/trixie/main/binary-amd64/Packages").Body.Bytes()
			firstGz := get(a, "dists/trixie/main/binary-amd64/Packages.gz").Body.Bytes()
			// A publish lands, through the other replica, which builds
			// only the second state.
			put(b, "bb_1.0_amd64.deb")
			second := get(b, "dists/trixie/main/binary-amd64/Packages").Body.Bytes()
			if bytes.Equal(first, second) {
				t.Fatal("the publish did not change Packages")
			}
			rec := byHash(b, first)
			wantCode(t, "GET the superseded index by hash from the replica that never built it", rec, want)
			if shared && (!bytes.Equal(rec.Body.Bytes(), first) || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain")) {
				t.Errorf("the shared index is not the one the first Release listed (Content-Type %s)", rec.Header().Get("Content-Type"))
			}
			rec = byHash(b, firstGz)
			wantCode(t, "GET the superseded Packages.gz by hash", rec, want)
			if shared && (!bytes.Equal(rec.Body.Bytes(), firstGz) || rec.Header().Get("Content-Type") != "application/gzip") {
				t.Errorf("the shared Packages.gz differs (Content-Type %s)", rec.Header().Get("Content-Type"))
			}
			// It is not served below another directory or distribution,
			// or to a request that may not read the repository.
			wantCode(t, "GET it below another architecture", get(b, fmt.Sprintf("dists/trixie/main/binary-arm64/by-hash/SHA256/%x", sha256.Sum256(first))), http.StatusNotFound)
			wantCode(t, "GET it below another distribution", get(b, fmt.Sprintf("dists/bookworm/main/binary-amd64/by-hash/SHA256/%x", sha256.Sum256(first))), http.StatusNotFound)
			wantCode(t, "GET it without a token", e.doOn(b, http.MethodGet, "multi", fmt.Sprintf("dists/trixie/main/binary-amd64/by-hash/SHA256/%x", sha256.Sum256(first)), "", nil), http.StatusUnauthorized)

			// A replica that starts after the publish serves it too, and
			// replica a, which superseded it itself, does either way.
			late := e.replicas("multi", 1, now)
			wantCode(t, "GET the superseded index from a replica started after the publish", byHash(late[0], first), want)
			wantCode(t, "GET the superseded index from the replica that built it", byHash(a, first), http.StatusOK)

			// Unchanged indexes stay current however long they are
			// served: a publish hours later still leaves them a window.
			advance(3 * byHashWindow)
			wantCode(t, "GET InRelease from a, hours later", get(a, "dists/trixie/InRelease"), http.StatusOK)
			advance(byHashTouchInterval / 2)
			put(b, "cc_1.0_amd64.deb")
			wantCode(t, "GET InRelease from b after the third publish", get(b, "dists/trixie/InRelease"), http.StatusOK)
			advance(byHashWindow - time.Minute)
			// fresh is a replica that built none of the earlier states:
			// one that did keeps what it superseded itself for a window
			// of its own.
			fresh := func() http.Handler {
				hs := e.replicas("multi", 1, now)
				return hs[0]
			}
			wantCode(t, "GET the second state's index near the end of its window", byHash(fresh(), second), want)
			// The first state's window ended long ago: no replica
			// serves it, and the store no longer holds it.
			wantCode(t, "GET the first state's index past its window", byHash(fresh(), first), http.StatusNotFound)
			wantCode(t, "GET the first state's index past its window from its builder", byHash(a, first), http.StatusNotFound)
			if _, err := e.store.GetHostedIndex(t.Context(), "multi", fmt.Sprintf("dists/trixie/main/binary-amd64/by-hash/SHA256/%x", sha256.Sum256(first))); !errors.Is(err, meta.ErrNotFound) {
				t.Errorf("the store still holds the first state's index: %v", err)
			}
			// Past the second state's window it is gone as well.
			advance(byHashTouchInterval + 2*time.Minute)
			wantCode(t, "GET the second state's index past its window", byHash(fresh(), second), http.StatusNotFound)
		})
	}
}

// failingIndexes is a shared index store that is down.
type failingIndexes struct{ calls atomic.Int64 }

func (f *failingIndexes) TouchHostedIndexes(context.Context, meta.HostedIndexTouch) ([]string, error) {
	f.calls.Add(1)
	return nil, errors.New("the database is down")
}

func (f *failingIndexes) PutHostedIndex(context.Context, meta.HostedIndex) error {
	f.calls.Add(1)
	return errors.New("the database is down")
}

func (f *failingIndexes) GetHostedIndex(context.Context, string, string) (meta.HostedIndex, error) {
	f.calls.Add(1)
	return meta.HostedIndex{}, errors.New("the database is down")
}

// The indexes are served when the shared store fails: sharing them is
// tried again on the next request, and an index only the store could
// have is a 404, which apt's next update gets past.
func TestHostedByHashSharedStoreFailure(t *testing.T) {
	e := newHostedEnv(t)
	down := &failingIndexes{}
	e.indexes = down
	hs := e.replicas("debs", 1, time.Now)
	h := hs[0]
	wantCode(t, "PUT", e.doOn(h, http.MethodPut, "debs", "aa_1.0_amd64.deb", tokWrite, fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	rec := e.doOn(h, http.MethodGet, "debs", "dists/stable/main/binary-amd64/Packages", tokRead, nil)
	wantCode(t, "GET Packages with the shared store down", rec, http.StatusOK)
	first := down.calls.Load()
	if first == 0 {
		t.Fatal("the build did not try to share its indexes")
	}
	wantCode(t, "GET its own index by hash", e.doOn(h, http.MethodGet, "debs", fmt.Sprintf("dists/stable/main/binary-amd64/by-hash/SHA256/%x", sha256.Sum256(rec.Body.Bytes())), tokRead, nil), http.StatusOK)
	if down.calls.Load() == first {
		t.Error("a failed report was not tried again on the next request")
	}
	wantCode(t, "GET an index it does not hold", e.doOn(h, http.MethodGet, "debs", "dists/stable/main/binary-amd64/by-hash/SHA256/"+strings.Repeat("a", 64), tokRead, nil), http.StatusNotFound)
	// A name that is no SHA-256 is not looked up.
	before := down.calls.Load()
	wantCode(t, "GET a by-hash name that is no hash", e.doOn(h, http.MethodGet, "debs", "dists/stable/main/binary-amd64/by-hash/SHA256/Packages", tokRead, nil), http.StatusNotFound)
	if got := down.calls.Load() - before; got != 1 {
		t.Errorf("a by-hash name that is no hash made %d store calls, want only the report of the current indexes", got)
	}
}

// Unchanged indexes are reported to the shared store once per interval,
// not on every request, and an index over the store's bound is not sent.
func TestHostedByHashSharingIsBounded(t *testing.T) {
	e := newHostedEnv(t)
	counting := &countingIndexes{HostedIndexes: e.store}
	e.indexes = counting
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	hs := e.replicas("debs", 1, func() time.Time { return time.Unix(0, clock.Load()) })
	get := func() {
		t.Helper()
		wantCode(t, "GET InRelease", e.doOn(hs[0], http.MethodGet, "debs", "dists/stable/InRelease", tokRead, nil), http.StatusOK)
	}
	get()
	// Eight indexes (two architectures' Packages, Sources and Translation-en
	// of the one component, each with its .gz), all of an empty repository.
	if counting.touches.Load() != 1 || counting.puts.Load() != 8 {
		t.Fatalf("the first build made %d reports and stored %d indexes, want 1 and 8", counting.touches.Load(), counting.puts.Load())
	}
	for range 5 {
		get()
	}
	if counting.touches.Load() != 1 {
		t.Errorf("unchanged indexes were reported %d times inside one interval", counting.touches.Load())
	}
	clock.Add(int64(byHashTouchInterval))
	get()
	if counting.touches.Load() != 2 || counting.puts.Load() != 8 {
		t.Errorf("after an interval: %d reports and %d stored, want 2 and 8", counting.touches.Load(), counting.puts.Load())
	}
}

// countingIndexes counts the writes to a shared index store.
type countingIndexes struct {
	meta.HostedIndexes
	touches, puts atomic.Int64
}

func (c *countingIndexes) TouchHostedIndexes(ctx context.Context, t meta.HostedIndexTouch) ([]string, error) {
	c.touches.Add(1)
	return c.HostedIndexes.TouchHostedIndexes(ctx, t)
}

func (c *countingIndexes) PutHostedIndex(ctx context.Context, x meta.HostedIndex) error {
	c.puts.Add(1)
	return c.HostedIndexes.PutHostedIndex(ctx, x)
}

// Updates racing publishes across three replicas: every client reads an
// InRelease from one replica and then every index it lists, by hash, from
// another, while packages are published through all of them. No index a
// client was promised is missing or differs from its hash (ADR 0054).
func TestHostedByHashRaceAcrossReplicas(t *testing.T) {
	e := newHostedEnv(t)
	e.indexes = e.store
	hs := e.replicas("multi", 3, time.Now)
	const publishes, clients = 24, 6
	var wg sync.WaitGroup
	done := make(chan struct{})
	var published atomic.Int64
	wg.Go(func() {
		defer close(done)
		for i := range publishes {
			dist := []string{"bookworm", "trixie"}[i%2]
			name := fmt.Sprintf("pkg%02d_1.0_amd64.deb", i)
			rec := e.doOn(hs[i%len(hs)], http.MethodPut, "multi", "dists/"+dist+"/main/"+name, tokWrite, fakeupstream.MinimalDeb(t, fmt.Sprintf("pkg%02d", i), "1.0", "amd64"))
			if rec.Code != http.StatusCreated {
				t.Errorf("PUT %s = %d: %s", name, rec.Code, rec.Body.String())
				return
			}
			published.Add(1)
		}
	})
	var updates, fetched atomic.Int64
	for c := range clients {
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(c), 271)) //nolint:gosec // Picks replicas in a test.
			for stop := false; !stop; {
				select {
				case <-done:
					// One more update after the last publish.
					stop = true
				default:
				}
				dist := []string{"bookworm", "trixie"}[rng.IntN(2)]
				rec := e.doOn(hs[rng.IntN(len(hs))], http.MethodGet, "multi", "dists/"+dist+"/Release", tokRead, nil)
				if rec.Code != http.StatusOK {
					t.Errorf("GET %s Release = %d", dist, rec.Code)
					return
				}
				rel, err := parseRelease(rec.Body.Bytes())
				if err != nil {
					t.Error(err)
					return
				}
				for p, ref := range rel.files {
					got := e.doOn(hs[rng.IntN(len(hs))], http.MethodGet, "multi", "dists/"+dist+"/"+path.Dir(p)+"/by-hash/SHA256/"+ref.digest.Hex(), tokRead, nil)
					if got.Code != http.StatusOK {
						t.Errorf("update %d: %s %s by hash = %d after %d publishes", updates.Load(), dist, p, got.Code, published.Load())
						return
					}
					if sum := sha256.Sum256(got.Body.Bytes()); sum != ref.digest || int64(got.Body.Len()) != ref.size {
						t.Errorf("%s %s by hash: bytes do not match the Release entry", dist, p)
						return
					}
					fetched.Add(1)
				}
				updates.Add(1)
			}
		})
	}
	wg.Wait()
	if published.Load() != publishes || updates.Load() < clients {
		t.Fatalf("%d publishes and %d updates ran", published.Load(), updates.Load())
	}
	t.Logf("%d updates fetched %d indexes by hash across 3 replicas during %d publishes", updates.Load(), fetched.Load(), publishes)
}

// Real apt-get, when it is on PATH, updates from a hosted repository with
// two distributions behind two replicas while a publish lands between its
// InRelease and its index requests: the InRelease files come from one
// replica and everything else from the other, which never built the
// indexes they list, and apt reports no hash mismatch (ADR 0054). apt runs
// on a private root and touches nothing of the host's.
func TestHostedAptUpdateRacingPublishAcrossReplicas(t *testing.T) {
	aptGet, err := exec.LookPath("apt-get")
	if err != nil {
		t.Skip("apt-get is not on PATH")
	}
	e := newHostedEnv(t)
	e.indexes = e.store
	hs := e.replicas("multi", 2, time.Now)
	first, second := hs[0], hs[1]
	for _, dist := range []string{"bookworm", "trixie"} {
		wantCode(t, "PUT aa to "+dist, e.doOn(first, http.MethodPut, "multi", "dists/"+dist+"/main/aa_1.0_amd64.deb", tokWrite, fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	}
	var mu sync.Mutex
	var reqs []string
	published := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		replica, name := first, "first"
		if !strings.HasSuffix(r.URL.Path, "/InRelease") {
			replica, name = second, "second"
			// The publishes land after the InRelease files were served
			// and before the first index request is answered, through
			// the replica that serves the indexes.
			if !published {
				published = true
				for _, dist := range []string{"bookworm", "trixie"} {
					rec := e.doOn(second, http.MethodPut, "multi", "dists/"+dist+"/main/bb_1.0_amd64.deb", tokWrite, fakeupstream.MinimalDeb(t, "bb", "1.0", "amd64"))
					reqs = append(reqs, "PUBLISH bb to "+dist+" -> "+http.StatusText(rec.Code))
				}
			}
		}
		r.Header.Set("Authorization", "Bearer "+tokRead)
		rec := httptest.NewRecorder()
		replica.ServeHTTP(rec, r)
		reqs = append(reqs, name+": "+r.Method+" "+r.URL.Path+" -> "+http.StatusText(rec.Code))
		mu.Unlock()
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	defer srv.Close()
	root := t.TempDir()
	for _, d := range []string{"etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d", "etc/apt/sources.list.d",
		"var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	keyring := filepath.Join(root, "k.asc")
	sources := ""
	for _, dist := range []string{"bookworm", "trixie"} {
		sources += "deb [arch=amd64 signed-by=" + keyring + "] " + srv.URL + "/repository/multi " + dist + " main contrib\n"
	}
	for name, b := range map[string][]byte{
		keyring: e.get("multi", PublicKeyFile),
		filepath.Join(root, "etc/apt/sources.list"): []byte(sources),
		filepath.Join(root, "var/lib/dpkg/status"):  nil,
	} {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-o", "Dir=" + root, "-o", "Dir::State::status=" + filepath.Join(root, "var/lib/dpkg/status"), "-o", "Debug::NoLocking=1",
		"-o", "APT::Architecture=amd64", "-o", "APT::Architectures=amd64", "-o", "Acquire::Languages=none", "-o", "Acquire::Retries=0", "-o", "Acquire::http::Proxy=false"}
	if os.Getuid() == 0 {
		// As root apt drops to the _apt user for downloads, which cannot
		// write the test's private directories.
		args = append(args, "-o", "APT::Sandbox::User=root")
	}
	args = append(args, "update")
	cmd := exec.CommandContext(t.Context(), aptGet, args...) //nolint:gosec // The test's own apt-get arguments.
	cmd.Env = append(os.Environ(), "no_proxy=127.0.0.1", "NO_PROXY=127.0.0.1", "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	mu.Lock()
	defer mu.Unlock()
	log := strings.Join(reqs, "\n")
	if err != nil || strings.Contains(string(out), "W: ") || strings.Contains(string(out), "E: ") {
		t.Fatalf("apt-get update: %v\n%s\nrequests:\n%s", err, out, log)
	}
	if !published || strings.Count(log, "PUBLISH") != 2 || strings.Count(log, "-> Created") != 2 {
		t.Fatalf("the publishes racing the update did not both land:\n%s", log)
	}
	if !strings.Contains(log, "second: GET /repository/multi/dists/bookworm/main/binary-amd64/by-hash/SHA256/") ||
		!strings.Contains(log, "second: GET /repository/multi/dists/trixie/main/binary-amd64/by-hash/SHA256/") || strings.Contains(log, "Not Found") {
		t.Errorf("apt-get update did not fetch both distributions' indexes by hash from the second replica:\n%s", log)
	}
}

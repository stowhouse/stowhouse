package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestProxyIndexesCachedPackages checks that a file fetched through a
// maven, oci, apt or rpm proxy makes its package found, with what the file
// says of it, and that the backfill finds the same for packages cached
// before anything indexed them.
func TestProxyIndexesCachedPackages(t *testing.T) {
	mvn := fakeupstream.NewMaven(t)
	mvn.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "1.0"})
	mvn.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "1.10"})
	mvn.SetFile("org/example/lib/1.10/lib-1.10.pom", []byte(`<project><parent><name>not this</name></parent><artifactId>lib</artifactId><name>Lib</name>
		<description>Parses
		widgets</description></project>`), time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC))

	images := fakeupstream.NewOCI(t)
	images.AddImage(t, "team/app", "v1", "linux/amd64")
	var m map[string]any
	if err := json.Unmarshal(images.Manifest(t, "team/app", "v1"), &m); err != nil {
		t.Fatal(err)
	}
	m["annotations"] = map[string]string{"org.opencontainers.image.description": "An app", "org.opencontainers.image.version": "1.2.3"}
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	images.PutManifest("team/app", "v1", m["mediaType"].(string), body)

	deb := fakeupstream.NewApt(t, fakeupstream.AptOptions{})
	deb.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	deb.Publish(t)
	rpm := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	rpm.Add(fakeupstream.RPMPackage{Name: "greet", Version: "2.12", Release: "1.fc40", Arch: "noarch",
		Body: fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "greet", Version: "2.12", Release: "1.fc40", Arch: "noarch", Summary: "Greets"})})
	// Not an rpm: found by name all the same.
	rpm.Add(fakeupstream.RPMPackage{Name: "broken", Version: "1", Release: "1", Arch: "noarch"})
	rpm.Publish(t)
	keys := t.TempDir()
	for name, key := range map[string][]byte{"apt.gpg": deb.Key.PublicKey(t), "rpm.gpg": rpm.Key.PublicKey(t)} {
		if err := os.WriteFile(filepath.Join(keys, name), key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - {name: central, format: maven, type: proxy, upstream: {url: %q}}
  - {name: images, format: oci, type: proxy, upstream: {url: %q}}
  - {name: debian, format: apt, type: proxy, upstream: {url: %q}, apt: {keyring_files: [%q], distributions: [bookworm]}}
  - {name: fedora, format: rpm, type: proxy, upstream: {url: %q}, rpm: {keyring_files: [%q]}}
`, filepath.Join(t.TempDir(), "blobs"), mvn.URL, images.URL, deb.URL, filepath.Join(keys, "apt.gpg"), rpm.URL, filepath.Join(keys, "rpm.gpg"))))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, Options{Config: cfg, Version: "test-build",
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }})
	r.waitReady(t)
	for _, path := range []string{
		"/repository/central/org/example/lib/1.10/lib-1.10.pom",
		"/repository/central/org/example/lib/1.0/lib-1.0.jar", // The older version last.
		"/v2/images/team/app/manifests/v1",
		"/repository/debian/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"),
		"/repository/fedora/" + fakeupstream.RPMPath("greet", "2.12", "1.fc40", "noarch"),
		"/repository/fedora/" + fakeupstream.RPMPath("broken", "1", "1", "noarch"),
	} {
		if code, body := r.get(t, path); code != 200 {
			t.Fatalf("GET %s = %d %.200s", path, code, body)
		}
	}
	repos := []string{"central", "images", "debian", "fedora"}
	index := func() []string {
		t.Helper()
		got, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: repos, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range got {
			out = append(out, fmt.Sprintf("%s %s %s@%s: %s", e.Repo, e.Ecosystem, e.Name, e.Version, e.Description))
		}
		slices.Sort(out)
		return out
	}
	want := []string{
		"central maven org.example:lib@1.10: Parses widgets",
		"debian apt hello@2.10-3: test package",
		"fedora rpm broken@1-1.noarch: ",
		"fedora rpm greet@2.12-1.fc40.noarch: Greets",
		"images oci team/app@1.2.3: An app",
	}
	r.srv.cacheIndex.wait()
	if got := index(); !slices.Equal(got, want) {
		t.Errorf("index after the fetches:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// As if all of it had been cached by a release without the index.
	for _, repo := range repos {
		if err := store.DeleteSearchEntries(t.Context(), repo); err != nil {
			t.Fatal(err)
		}
	}
	unlock, ok, err := store.TryLock(t.Context(), meta.LockSearchBackfill)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if n, err := r.srv.backfillSearch(t.Context()); n != 0 || err != nil {
		t.Errorf("a backfill beside another replica's = %d, %v", n, err)
	}
	unlock()
	if n, err := r.srv.backfillSearch(t.Context()); n != len(want) || err != nil {
		t.Errorf("backfill = %d, %v; want %d", n, err, len(want))
	}
	if got := index(); !slices.Equal(got, want) {
		t.Errorf("index after the backfill:\n%s", strings.Join(got, "\n"))
	}
	if n, err := r.srv.backfillSearch(t.Context()); n != 0 || err != nil {
		t.Errorf("a second backfill = %d, %v; want nothing to do", n, err)
	}
}

// TestCacheIndexerQueue: a package queued twice is described once, one
// queued while it is described again, waiting ones are bounded, and close
// drops them.
func TestCacheIndexerQueue(t *testing.T) {
	x := newCacheIndexer()
	hold, started := make(chan struct{}), make(chan struct{}, maxCacheIndexers)
	for i := range maxCacheIndexers {
		x.add(cachedPackage{"r", fmt.Sprint("busy", i)}, func(context.Context) { started <- struct{}{}; <-hold })
	}
	for range maxCacheIndexers {
		<-started
	}
	var n atomic.Int64
	count := func(context.Context) { n.Add(1) }
	for range 3 {
		if !x.add(cachedPackage{"r", "busy0"}, count) || !x.add(cachedPackage{"r", "other"}, count) {
			t.Error("a package was not queued")
		}
	}
	for i := len(x.pending); i < maxPendingCacheIndexes; i++ {
		x.add(cachedPackage{"r", fmt.Sprint("fill", i)}, func(context.Context) {})
	}
	if x.add(cachedPackage{"r", "one more"}, count) {
		t.Error("the queue has no bound")
	}
	close(hold)
	x.wait()
	if n.Load() != 2 {
		t.Errorf("described %d packages, want 2", n.Load())
	}
	x.mu.Lock()
	order := x.order
	x.mu.Unlock()
	if order != nil {
		t.Errorf("order slice not reset to nil after draining: len=%d cap=%d", len(order), cap(order))
	}
	x.close()
	if x.add(cachedPackage{"r", "late"}, count) {
		t.Error("a closed indexer takes packages")
	}
}

// TestCacheIndexerCloseCancelsInFlight verifies that close() cancels the
// context of in-flight indexing work and drops waiting packages promptly.
func TestCacheIndexerCloseCancelsInFlight(t *testing.T) {
	x := newCacheIndexer()
	started := make(chan struct{}, maxCacheIndexers)
	var ended atomic.Int32
	block := func(ctx context.Context) {
		started <- struct{}{}
		<-ctx.Done()
		ended.Add(1)
	}
	for i := range maxCacheIndexers {
		if !x.add(cachedPackage{"r", fmt.Sprint("busy", i)}, block) {
			t.Fatal("refused")
		}
		<-started
	}
	var ranWaiting atomic.Bool
	if !x.add(cachedPackage{"r", "waiting"}, func(context.Context) { ranWaiting.Store(true) }) {
		t.Fatal("refused waiting")
	}
	done := make(chan struct{})
	go func() { x.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not cancel in-flight cache indexing")
	}
	if got := ended.Load(); got != maxCacheIndexers {
		t.Errorf("ended %d workers, want %d", got, maxCacheIndexers)
	}
	if ranWaiting.Load() {
		t.Error("waiting package ran after close")
	}
}

// wait blocks until every package queued has been described.
func (x *cacheIndexer) wait() { x.wg.Wait() }

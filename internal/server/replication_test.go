package server

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/replication"
)

const tokenReplica = "stw_server_replica" //nolint:gosec // Test token.

// replicationConfig is a node's configuration with repos and auth.
func replicationConfig(t *testing.T, repos, authBlock string) *config.Config {
	t.Helper()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %q}}
repositories:
%s
osv: {enabled: false}
audit: {output: stderr}
%s`, filepath.Join(t.TempDir(), "blobs"), repos, authBlock)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// recordingApplier is a replication.Applier that keeps what it is given.
type recordingApplier struct {
	mu   sync.Mutex
	puts map[string]bool
}

func (a *recordingApplier) Apply(_ context.Context, b replication.Batch) (replication.ApplyReport, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, l := range b.Lines {
		if l.Op == record.OpPut {
			a.puts[b.Repo+" "+l.Kind+" "+strings.Join(l.Rec.Key(), "|")] = true
		}
	}
	return replication.ApplyReport{}, nil
}

func (a *recordingApplier) has(k string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.puts[k]
}

// TestReplicationBetweenServers runs a source node and a target node: the
// source serves the feed and blobs to the replicate token only, and the
// target's puller hands the source's version to its applier under the
// target's repository name, with the blob fetched.
func TestReplicationBetweenServers(t *testing.T) {
	srcStore := newFakeStore()
	src := start(t, fakeOptions(replicationConfig(t, "  - {name: npm-internal, format: npm, type: hosted}",
		`replication: {source: true}
auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: [npm-internal], scopes: [replicate]}
`), srcStore))
	src.waitReady(t)
	ctx := t.Context()
	info, err := src.srv.blobs.Put(ctx, strings.NewReader("tarball"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum([]byte("tarball")) //nolint:gosec // See the import.
	if _, err := srcStore.PutHosted(ctx, meta.HostedPublish{Repo: "npm-internal", Name: "lib", Actor: "ci", Time: time.Now(), Claim: true,
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"lib","version":"1.0.0"}`)},
		Files:   []meta.HostedFile{{Path: "lib/-/lib-1.0.0.tgz", Digest: info.Digest, Size: 7, SHA1: sum[:], Pin: info.Pin}}}); err != nil {
		t.Fatal(err)
	}
	if code, _ := src.get(t, "/api/v1/replication/npm-internal/feed"); code != http.StatusUnauthorized {
		t.Errorf("anonymous feed = %d", code)
	}
	if code, out := src.get(t, "/api/v1/replication/npm-internal/feed", bearer(tokenReplica)...); code != http.StatusOK || !strings.Contains(out, `"hosted_version"`) {
		t.Errorf("feed = %d %s", code, out)
	}

	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	applier := &recordingApplier{puts: map[string]bool{}}
	tgtStore := newFakeStore()
	tgtCfg := replicationConfig(t, `  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "`+src.url+`", source_repo: npm-internal, token_env: STOWHOUSE_TEST_REPLICA_TOKEN, interval: 20ms}`,
		"auth: {anonymous_read: true}\n")
	o := fakeOptions(tgtCfg, tgtStore)
	o.ReplicationApplier = applier
	tgt := start(t, o)
	tgt.waitReady(t)
	deadline := time.Now().Add(10 * time.Second)
	for !applier.has("mirror hosted_version mirror|lib|1.0.0") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !applier.has("mirror hosted_version mirror|lib|1.0.0") || !applier.has("mirror hosted_name mirror|lib") {
		t.Fatalf("not replicated: %v\nlogs: %s", applier.puts, tgt.logs.String())
	}
	if ok, err := tgt.srv.blobs.Exists(ctx, info.Digest); err != nil || !ok {
		t.Errorf("blob not fetched: %t %v", ok, err)
	}
	if code, out := tgt.get(t, "/metrics"); code != http.StatusOK || !strings.Contains(out, `stowhouse_replication_last_success_timestamp_seconds{repo="mirror"}`) {
		t.Errorf("metrics = %d", code)
	}
}

// TestReplicationSourceOptIn checks a node without replication.source
// serves no feed or blob endpoint, even to a replicate token, and so
// never turns its feed on.
func TestReplicationSourceOptIn(t *testing.T) {
	store := newFakeStore()
	src := start(t, fakeOptions(replicationConfig(t, "  - {name: npm-internal, format: npm, type: hosted}",
		`auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: [npm-internal], scopes: [replicate]}
`), store))
	src.waitReady(t)
	for _, path := range []string{"/api/v1/replication/npm-internal/feed", "/api/v1/blobs/sha256:" + strings.Repeat("ab", 32) + "?repo=npm-internal"} {
		if code, _ := src.get(t, path, bearer(tokenReplica)...); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, code)
		}
	}
	if err := store.ReplicationFeed(t.Context(), "npm-internal", 0, 1, func(meta.FeedHead, []meta.Change, meta.FeedSnapshot) error { return nil }); !errors.Is(err, meta.ErrReplicationDisabled) {
		t.Errorf("the feed was turned on: %v", err)
	}
}

// TestReplicationAppliesByDefault checks a target given no applier
// writes what it pulls with its own, bundle import's apply path: the
// source's version is stored and served by the target under its own
// name, judged by the target's rules; a version they refuse is stored as
// a refusal and not served; and the source's delete removes the version.
func TestReplicationAppliesByDefault(t *testing.T) {
	srcStore := newFakeStore()
	src := start(t, fakeOptions(replicationConfig(t, "  - {name: npm-internal, format: npm, type: hosted}",
		`replication: {source: true}
auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: [npm-internal], scopes: [replicate]}
`), srcStore))
	src.waitReady(t)
	ctx := t.Context()
	publish := func(name string, at time.Time) {
		t.Helper()
		info, err := src.srv.blobs.Put(ctx, strings.NewReader("tarball of "+name), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum([]byte("tarball of " + name)) //nolint:gosec // See the import.
		if _, err := srcStore.PutHosted(ctx, meta.HostedPublish{Repo: "npm-internal", Name: name, Actor: "ci", Time: at, Claim: true,
			Version:  &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"` + name + `","version":"1.0.0"}`)},
			Files:    []meta.HostedFile{{Path: name + "/-/" + name + "-1.0.0.tgz", Digest: info.Digest, Size: info.Size, SHA1: sum[:], Pin: info.Pin}},
			DistTags: map[string]string{"latest": "1.0.0"}}); err != nil {
			t.Fatal(err)
		}
	}
	publish("lib", time.Now().Add(-48*time.Hour))
	publish("evil", time.Now())

	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	tgtStore := newFakeStore()
	tgt := start(t, fakeOptions(replicationConfig(t, `  - name: mirror
    format: npm
    type: hosted
    policy: [young]
    replication: {source_url: "`+src.url+`", source_repo: npm-internal, token_env: STOWHOUSE_TEST_REPLICA_TOKEN, interval: 20ms}`,
		`auth: {anonymous_read: true}
policy:
  rules:
    - {name: young, type: min-age, min_age: 24h}
`), tgtStore))
	tgt.waitReady(t)
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: timed out\nlogs: %s", what, tgt.logs.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitFor("replicated", func() bool {
		_, err := tgtStore.GetHostedVersion(ctx, "mirror", "lib", "1.0.0")
		return err == nil
	})
	if code, out := tgt.get(t, "/repository/mirror/lib"); code != http.StatusOK || !strings.Contains(out, `"1.0.0"`) {
		t.Errorf("target serves lib: %d %s", code, out)
	}
	waitFor("refusal stored", func() bool {
		rs, _ := tgtStore.GetReplicationRefusals(ctx, "mirror")
		return len(rs) > 0
	})
	rs, _ := tgtStore.GetReplicationRefusals(ctx, "mirror")
	refused := map[string]string{}
	for _, r := range rs {
		refused[r.Kind+" "+strings.Join(r.Key, "|")] = r.Reason
	}
	if r := refused["hosted_version mirror|evil|1.0.0"]; !strings.Contains(r, "refused by promote rule young") || len(rs) != 3 {
		t.Errorf("refusals %v", refused)
	}
	if _, err := tgtStore.GetHostedVersion(ctx, "mirror", "evil", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the refused version was written: %v", err)
	}

	if _, err := srcStore.DeleteHostedVersion(ctx, "npm-internal", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	waitFor("delete replicated", func() bool {
		_, err := tgtStore.GetHostedVersion(ctx, "mirror", "lib", "1.0.0")
		return errors.Is(err, meta.ErrNotFound)
	})
	if c := replicationClient(nil); c == nil || c.Transport == nil {
		t.Error("no default replication client")
	}
}

// TestRefusals checks the page's refused puts map to the puller's one to
// one, naming the rule that refused each.
func TestRefusals(t *testing.T) {
	got := refusals([]bundle.Issue{
		{Kind: record.KindHostedVersion, Key: []string{"r", "n", "1"}, Stage: "publish", Rule: "young", Reason: "too new"},
		{Kind: record.KindHostedDistTag, Key: []string{"r", "n", "latest"}, Stage: "dependency", Rule: "-", Reason: "names a refused version"},
		{Kind: record.KindHostedName, Key: []string{"r", "n"}, Reason: "written in the target meanwhile"},
	})
	want := []replication.Refusal{
		{Kind: record.KindHostedVersion, Key: []string{"r", "n", "1"}, Reason: "refused by publish rule young: too new"},
		{Kind: record.KindHostedDistTag, Key: []string{"r", "n", "latest"}, Reason: "dependency: names a refused version"},
		{Kind: record.KindHostedName, Key: []string{"r", "n"}, Reason: "written in the target meanwhile"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("refusals = %+v", got)
	}
}

// TestReplicationRemovesTrimmedFiles: when the source removes files of a
// version and keeps the version (retention trimming a SNAPSHOT build, a
// DELETE of one file), the target removes them too with the version's
// next put (ADR 0045, amendment of 2026-12-19).
func TestReplicationRemovesTrimmedFiles(t *testing.T) {
	srcStore := newFakeStore()
	src := start(t, fakeOptions(replicationConfig(t, "  - {name: snapshots, format: maven, type: hosted}",
		`replication: {source: true}
auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: [snapshots], scopes: [replicate]}
`), srcStore))
	src.waitReady(t)
	ctx := t.Context()
	const dir = "com/acme/app/1.0-SNAPSHOT/"
	build := func(n int) []string {
		stem := fmt.Sprintf("%sapp-1.0-2026110%d.120000-%d", dir, n, n)
		return []string{stem + ".jar", stem + ".pom"}
	}
	for n := 1; n <= 2; n++ {
		for _, p := range build(n) {
			info, err := src.srv.blobs.Put(ctx, strings.NewReader("content of "+p), blob.Digest{})
			if err != nil {
				t.Fatal(err)
			}
			sum := sha1.Sum([]byte("content of " + p)) //nolint:gosec // See the import.
			if _, err := srcStore.PutHosted(ctx, meta.HostedPublish{Repo: "snapshots", Name: "com.acme:app", Actor: "ci", Time: time.Now().Add(-time.Hour),
				Claim: true, AddToVersion: true, Version: &meta.HostedVersion{Version: "1.0-SNAPSHOT"},
				Files: []meta.HostedFile{{Path: p, Digest: info.Digest, Size: info.Size, SHA1: sum[:], Pin: info.Pin}}}); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	tgtStore := newFakeStore()
	tgt := start(t, fakeOptions(replicationConfig(t, `  - name: mirror
    format: maven
    type: hosted
    replication: {source_url: "`+src.url+`", source_repo: snapshots, token_env: STOWHOUSE_TEST_REPLICA_TOKEN, interval: 20ms}`,
		"auth: {anonymous_read: true}\n"), tgtStore))
	tgt.waitReady(t)
	held := func() []string {
		fs, err := tgtStore.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: "mirror", Name: "com.acme:app", Version: "1.0-SNAPSHOT"})
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, len(fs))
		for i, f := range fs {
			out[i] = f.Path
		}
		return out
	}
	waitFor := func(what string, want []string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !slices.Equal(held(), want) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the target holds %v, want %v\nlogs: %s", what, held(), want, tgt.logs.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitFor("replicated", slices.Concat(build(1), build(2)))
	for _, p := range build(1) {
		if _, err := srcStore.DeleteHostedFile(ctx, "snapshots", p); err != nil {
			t.Fatal(err)
		}
	}
	waitFor("trimmed", build(2))
	if code, _ := tgt.get(t, "/repository/mirror/"+build(1)[0]); code != http.StatusNotFound {
		t.Errorf("the target still serves the trimmed build: %d", code)
	}
	if code, _ := tgt.get(t, "/repository/mirror/"+build(2)[0]); code != http.StatusOK {
		t.Errorf("the target does not serve the kept build: %d", code)
	}
}

// TestReplicationReseedInPlace runs two nodes with the node's own
// applier (ADR 0045 section 4, as amended). A target whose repository
// held content before its first pull is refused, and says so in its
// state; an in-place re-seed then lists, and with Apply deletes, exactly
// what the source does not hold, writes the source's content and stores
// the cursor, after which the node's puller carries on by itself: new
// versions and deletes arrive. It runs with the in-memory store and,
// where a database is given, with the target on Postgres.
func TestReplicationReseedInPlace(t *testing.T) {
	t.Run("memory", func(t *testing.T) { testReseedInPlace(t, newFakeStore()) })
	t.Run("postgres", func(t *testing.T) {
		dsn := postgresDSN(t)
		store, err := meta.OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: testSchema(t, dsn)})
		if err != nil {
			t.Fatal(err)
		}
		testReseedInPlace(t, store)
	})
}

// testReseedInPlace is TestReplicationReseedInPlace with the target on
// tgtStore, which the target node closes.
func testReseedInPlace(t *testing.T, tgtStore meta.Store) {
	srcStore := newFakeStore()
	src := start(t, fakeOptions(replicationConfig(t, "  - {name: npm-internal, format: npm, type: hosted}",
		`replication: {source: true}
auth:
  tokens:
    - {name: replica, sha256: `+auth.Hash(tokenReplica)+`, repositories: [npm-internal], scopes: [replicate]}
`), srcStore))
	src.waitReady(t)
	ctx := t.Context()
	publish := func(name string) {
		t.Helper()
		info, err := src.srv.blobs.Put(ctx, strings.NewReader("tarball of "+name), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum([]byte("tarball of " + name)) //nolint:gosec // See the import.
		if _, err := srcStore.PutHosted(ctx, meta.HostedPublish{Repo: "npm-internal", Name: name, Actor: "ci", Time: time.Now().Add(-time.Hour), Claim: true,
			Version:  &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"` + name + `","version":"1.0.0"}`)},
			Files:    []meta.HostedFile{{Path: name + "/-/" + name + "-1.0.0.tgz", Digest: info.Digest, Size: info.Size, SHA1: sum[:], Pin: info.Pin}},
			DistTags: map[string]string{"latest": "1.0.0"}}); err != nil {
			t.Fatal(err)
		}
	}
	publish("lib")

	// The target's repository holds a package its source never had.
	if _, err := tgtStore.PutHosted(ctx, meta.HostedPublish{Repo: "mirror", Name: "stray", Actor: "someone", Time: time.Now(), Claim: true,
		Version: &meta.HostedVersion{Version: "0.1.0", Metadata: []byte(`{"name":"stray","version":"0.1.0"}`)}, DistTags: map[string]string{"latest": "0.1.0"}}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STOWHOUSE_TEST_REPLICA_TOKEN", tokenReplica)
	tgtCfg := replicationConfig(t, `  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "`+src.url+`", source_repo: npm-internal, token_env: STOWHOUSE_TEST_REPLICA_TOKEN, interval: 20ms}`,
		"auth: {anonymous_read: true}\n")
	tgt := start(t, Options{Config: tgtCfg, Version: "test-build",
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return tgtStore, nil }})
	tgt.waitReady(t)
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: timed out\nlogs: %s", what, tgt.logs.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	has := func(name string) bool {
		_, err := tgtStore.GetHostedVersion(ctx, "mirror", name, "1.0.0")
		return err == nil
	}
	waitFor("the first pull refused", func() bool {
		st, err := tgtStore.GetReplicationState(ctx, "mirror")
		return err == nil && !st.Started() && replication.ErrorReason(st.LastError) == replication.ReasonNotEmpty
	})
	if has("lib") {
		t.Fatal("a first pull into a repository with content applied the source's page")
	}

	repo, _ := tgt.srv.cfg.Repository("mirror")
	p, err := replication.NewPuller(replication.PullerOptions{Repo: repo, Store: tgtStore, Blobs: tgt.srv.blobs,
		Applier: pageApplier{tgt.srv}, Client: ReplicationClient()})
	if err != nil {
		t.Fatal(err)
	}
	extra := func(rep *replication.ReseedReport) []string {
		var out []string
		for _, k := range rep.Extra {
			out = append(out, k.Kind+" "+strings.Join(k.Key, "|"))
		}
		return out
	}
	want := []string{"hosted_dist_tag mirror|stray|latest", "hosted_version mirror|stray|0.1.0", "hosted_name mirror|stray"}
	rep, err := p.Reseed(ctx, replication.ReseedOptions{LockWait: 10 * time.Second})
	if err != nil || !slices.Equal(extra(rep), want) {
		t.Fatalf("dry run = %q, %v; want %q", extra(rep), err, want)
	}
	if _, err := tgtStore.GetHostedVersion(ctx, "mirror", "stray", "0.1.0"); err != nil || has("lib") {
		t.Fatalf("a dry run wrote: stray %v, lib held %t", err, has("lib"))
	}

	rep, err = p.Reseed(ctx, replication.ReseedOptions{Apply: true, LockWait: 10 * time.Second})
	if err != nil || !slices.Equal(extra(rep), want) || len(rep.Kept) != 0 || rep.SourceKeys != 3 {
		t.Fatalf("re-seed = %+v, %v", rep, err)
	}
	if _, err := tgtStore.GetHostedVersion(ctx, "mirror", "stray", "0.1.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the package the source never had is still held: %v", err)
	}
	if _, err := tgtStore.GetHostedClaim(ctx, "mirror", "stray"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("its name is still claimed: %v", err)
	}
	st, err := tgtStore.GetReplicationState(ctx, "mirror")
	if err != nil || !st.Started() || st.Cursor != rep.Cursor || st.LastError != "" || !has("lib") {
		t.Fatalf("after the re-seed: state %+v, %v, lib held %t", st, err, has("lib"))
	}
	if code, out := tgt.get(t, "/repository/mirror/lib"); code != http.StatusOK || !strings.Contains(out, `"1.0.0"`) {
		t.Errorf("target serves lib: %d %s", code, out)
	}
	if code, _ := tgt.get(t, "/repository/mirror/stray"); code != http.StatusNotFound {
		t.Errorf("target still serves stray: %d", code)
	}

	// The node's own puller follows from the cursor the re-seed stored.
	publish("next")
	waitFor("replication carries on", func() bool { return has("next") })
	if _, err := srcStore.DeleteHostedVersion(ctx, "npm-internal", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	waitFor("a delete replicated", func() bool { return !has("lib") })
}

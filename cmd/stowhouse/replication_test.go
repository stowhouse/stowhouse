package main

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/replication"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// replicaConfig writes a target's configuration: npm-internal replicates
// the repository of that name from sourceURL; plain does not replicate.
func replicaConfig(t *testing.T, sourceURL string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "replica.yaml")
	writeFile(t, path, fmt.Sprintf(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
audit: {output: stderr}
auth: {anonymous_read: true}
repositories:
  - name: npm-internal
    format: npm
    type: hosted
    replication: {source_url: %q}
  - {name: plain, format: npm, type: hosted}
`, filepath.Join(t.TempDir(), "blobs"), sourceURL))
	return path
}

// feedSource serves the change feed and blobs of a source installation
// that holds lib@1.0.0 in npm-internal, and returns its URL and store.
func feedSource(t *testing.T) (string, *testutil.Store) {
	t.Helper()
	store := testutil.NewStore()
	bs := testutil.PinnedFS(t, store)
	if _, err := store.EnableReplicationSource(t.Context()); err != nil {
		t.Fatal(err)
	}
	info, err := bs.Put(t.Context(), strings.NewReader("lib tarball"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	s1 := sha1.Sum([]byte("lib tarball")) //nolint:gosec // See the import.
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: "lib", Claim: true,
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"lib","version":"1.0.0"}`)},
		Files:   []meta.HostedFile{{Path: "lib/-/lib-1.0.0.tgz", Digest: info.Digest, Size: info.Size, SHA1: s1[:], Pin: info.Pin}},
		Actor:   "ci", Time: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	src := &replication.Source{Store: store, Blobs: bs, Logger: slog.New(slog.DiscardHandler),
		Repository: func(name string) (config.Repository, bool) {
			return config.Repository{Name: name, Format: config.FormatNPM, Type: config.TypeHosted}, name == "npm-internal"
		}}
	mux := http.NewServeMux()
	src.Mount(func(p string, h http.Handler) { mux.Handle(p, h) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, store
}

var bundleIDPattern = regexp.MustCompile(`bundle "([^"]+)"`)

// importBundle imports the bundle at path into the target and returns
// its id, as the import report names it.
func importBundle(t *testing.T, cfg, pub, path string) string {
	t.Helper()
	code, stdout, errOut := runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, "-skip-publish-policy", path)
	m := bundleIDPattern.FindStringSubmatch(stdout)
	if code != 0 || m == nil {
		t.Fatalf("import: exit %d: %s %s", code, stdout, errOut)
	}
	return m[1]
}

// TestCLIReplicationSeed checks `stowhouse replication seed`: it installs
// the cursor of a bundle imported here as the repository's state, and
// refuses a bundle this installation never imported, an import that left records out, a
// repository without a replication block and a state the puller wrote.
func TestCLIReplicationSeed(t *testing.T) {
	sourceCfg, pub := bundleEnv(t)
	sourceStore, err := openMeta(t.Context(), config.Metadata{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sourceStore.EnableReplicationSource(t.Context()); err != nil {
		t.Fatal(err)
	}
	recorded := filepath.Join(t.TempDir(), "b.tar")
	if code, _, errOut := runCLI(t, "", "export", "-config", sourceCfg, "-out", recorded, "-signing-key-env", "STOWHOUSE_TEST_BUNDLE_KEY", "-repos", "npm-internal"); code != 0 {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	inc := filepath.Join(t.TempDir(), "inc.tar")
	if code, _, errOut := runCLI(t, "", "export", "-config", sourceCfg, "-out", inc, "-signing-key-env", "STOWHOUSE_TEST_BUNDLE_KEY", "-repos", "npm-internal", "-since", recorded); code != 0 {
		t.Fatalf("incremental export: exit %d: %s", code, errOut)
	}
	src, err := sourceStore.GCState(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	target := importTarget(t)
	cfg := replicaConfig(t, "http://127.0.0.1:1")
	seed := func(args ...string) (int, string, string) {
		t.Helper()
		return runCLI(t, "", append([]string{"replication", "seed", "-config", cfg, "-lock-wait", "0"}, args...)...)
	}
	refused := func(what, want string, args ...string) {
		t.Helper()
		code, stdout, errOut := seed(args...)
		if code != 1 || !strings.Contains(errOut, want) || stdout != "" {
			t.Errorf("%s: exit %d: %q %s; want %q", what, code, stdout, errOut, want)
		}
		if _, err := target.GetReplicationState(t.Context(), "npm-internal"); !errors.Is(err, meta.ErrNotFound) {
			t.Errorf("%s: state written: %v", what, err)
		}
	}
	refused("a bundle never imported", "no import of bundle", "npm-internal", "no-such-bundle")
	id := importBundle(t, cfg, pub, recorded)
	refused("a repository that does not replicate", "no repository \"plain\" with a replication block", "plain", id)

	runs, err := target.ListBundleImports(t.Context(), id, 1)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs %v, %v", runs, err)
	}
	counts := runs[0].Counts
	runs[0].Counts = []byte(`{"hosted_version":{"written":0,"identical":0,"conflicts":0,"refused":1,"resumed":0}}`)
	if err := target.UpdateBundleImport(t.Context(), runs[0]); err != nil {
		t.Fatal(err)
	}
	refused("an import that left a record out", "left out 0 hosted_version records as conflicts and 1 as refused", "npm-internal", id)
	runs[0].Counts, runs[0].State = counts, meta.BundleImportFailed
	if err := target.UpdateBundleImport(t.Context(), runs[0]); err != nil {
		t.Fatal(err)
	}
	refused("an import that did not finish", "is failed, not done", "npm-internal", id)
	runs[0].State = meta.BundleImportDone
	if err := target.UpdateBundleImport(t.Context(), runs[0]); err != nil {
		t.Fatal(err)
	}

	old := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return lockHeld{target}, nil }
	if code, _, errOut := seed("npm-internal", id); code != 3 {
		t.Errorf("locked: exit %d: %s", code, errOut)
	}
	openMeta = old

	code, stdout, errOut := seed("npm-internal", id)
	if code != 0 || !strings.Contains(stdout, "npm-internal follows http://127.0.0.1:1#npm-internal of installation "+src.InstallID) {
		t.Fatalf("seed: exit %d: %s %s", code, stdout, errOut)
	}
	st, err := target.GetReplicationState(t.Context(), "npm-internal")
	if err != nil || st.Cursor <= 0 || st.SourceInstallID != src.InstallID || st.SourceURL != "http://127.0.0.1:1" {
		t.Fatalf("state %+v, %v", st, err)
	}
	if code, _, errOut := seed("npm-internal", id); code != 1 || !strings.Contains(errOut, "already follows") {
		t.Errorf("a second seed: exit %d: %s", code, errOut)
	}

	// An incremental bundle's cursor is not the source's whole state, and
	// a bundle imported under other repository names belongs to the
	// source's: neither seeds.
	incID := importBundle(t, cfg, pub, inc)
	if code, _, errOut := seed("npm-internal", incID); code != 1 || !strings.Contains(errOut, "is incremental") {
		t.Errorf("seed from an increment: exit %d: %s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, "-skip-publish-policy", "-map", "npm-internal=plain", recorded); code != 0 {
		t.Fatalf("import -map: exit %d: %s", code, errOut)
	}
	if code, _, errOut := seed("npm-internal", id); code != 1 || !strings.Contains(errOut, "renamed repositories") {
		t.Errorf("seed from a renamed import: exit %d: %s", code, errOut)
	}

	for name, args := range map[string][]string{
		"no command":  {"replication"},
		"bad command": {"replication", "reset"},
		"no config":   {"replication", "seed", "npm-internal", id},
		"no bundle":   {"replication", "seed", "-config", cfg, "npm-internal"},
		"no repo":     {"replication", "reseed", "-config", cfg},
		"bad flag":    {"replication", "reseed", "-nope"},
		"apply seed":  {"replication", "seed", "-apply", "-config", cfg, "npm-internal", id},
	} {
		if code, _, errOut := runCLI(t, "", args...); code != 2 {
			t.Errorf("%s: exit %d: %s", name, code, errOut)
		}
	}
}

// TestCLIReplicationReseed checks `stowhouse replication reseed` against
// a source over HTTP: a dry run lists what the target holds and the
// source does not and writes nothing; -apply writes the source's content
// with the node's apply path, deletes the rest and stores the cursor.
func TestCLIReplicationReseed(t *testing.T) {
	sourceURL, sourceStore := feedSource(t)
	src, err := sourceStore.GCState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	target := importTarget(t)
	if _, err := target.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: "stray", Claim: true, Actor: "someone", Time: time.Now(),
		Version: &meta.HostedVersion{Version: "0.1.0", Metadata: []byte(`{"name":"stray","version":"0.1.0"}`)}}); err != nil {
		t.Fatal(err)
	}
	cfg := replicaConfig(t, sourceURL)
	held := func(name, version string) bool {
		_, err := target.GetHostedVersion(t.Context(), "npm-internal", name, version)
		return err == nil
	}

	code, stdout, errOut := runCLI(t, "", "replication", "reseed", "-config", cfg, "npm-internal")
	if code != 0 || !strings.Contains(stdout, "dry run: nothing was written") || !strings.Contains(stdout, "would delete 2 keys") ||
		!strings.Contains(stdout, `hosted_version "stray 0.1.0"`) || !strings.Contains(stdout, `hosted_name "stray"`) || !strings.Contains(stdout, "installation "+src.InstallID) {
		t.Fatalf("dry run: exit %d: %s %s", code, stdout, errOut)
	}
	if _, err := target.GetReplicationState(t.Context(), "npm-internal"); !errors.Is(err, meta.ErrNotFound) || !held("stray", "0.1.0") || held("lib", "1.0.0") {
		t.Fatalf("a dry run wrote: state %v, stray held %t, lib held %t", err, held("stray", "0.1.0"), held("lib", "1.0.0"))
	}

	old := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return lockHeld{target}, nil }
	if code, _, errOut := runCLI(t, "", "replication", "reseed", "-config", cfg, "-apply", "-lock-wait", "0", "npm-internal"); code != 3 {
		t.Errorf("locked: exit %d: %s", code, errOut)
	}
	openMeta = old

	code, stdout, errOut = runCLI(t, "", "replication", "reseed", "-config", cfg, "-apply", "npm-internal")
	if code != 0 || !strings.Contains(stdout, "(applied)") || !strings.Contains(stdout, "deleted 2 keys") || !strings.Contains(stdout, "0 records refused") {
		t.Fatalf("re-seed: exit %d: %s %s", code, stdout, errOut)
	}
	st, err := target.GetReplicationState(t.Context(), "npm-internal")
	if err != nil || st.Cursor <= 0 || st.SourceInstallID != src.InstallID || st.LastError != "" || held("stray", "0.1.0") || !held("lib", "1.0.0") {
		t.Fatalf("after the re-seed: state %+v, %v, stray held %t, lib held %t", st, err, held("stray", "0.1.0"), held("lib", "1.0.0"))
	}
	// The deletes and the writes are in the audit log, as a round's are.
	if !strings.Contains(errOut, "hosted_delete") || !strings.Contains(errOut, "replication:"+sourceURL+"#npm-internal") {
		t.Errorf("audit lines: %s", errOut)
	}
	if code, _, errOut := runCLI(t, "", "replication", "reseed", "-config", cfg, "plain"); code != 1 || !strings.Contains(errOut, "replication block") {
		t.Errorf("a repository that does not replicate: exit %d: %s", code, errOut)
	}
}

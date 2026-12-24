package sigstore

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// tufRoots loads Roots refreshing from a fake TUF repository serving first.
func tufRoots(t *testing.T, first []byte) (*Roots, *fakesigstore.TUFRepository, *testutil.SyncBuffer) {
	t.Helper()
	repo, err := fakesigstore.NewTUFRepository(first)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(repo)
	t.Cleanup(srv.Close)
	logs := &testutil.SyncBuffer{}
	r, err := Load(defaultSigstore(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.log = slog.New(slog.NewTextHandler(logs, nil))
	r.tuf, r.tufURL, r.interval = NewTUFClient(TUFOptions{URL: srv.URL, Root: repo.Root}), srv.URL, time.Millisecond
	if err := r.refresh(); err != nil {
		t.Fatal(err)
	}
	return r, repo, logs
}

func rootID(t *testing.T, raw []byte) string {
	t.Helper()
	tr, err := ParseTrustedRoot(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tr.ID
}

// withoutLogs returns raw with the named log lists ("ctlogs", "tlogs")
// emptied.
func withoutLogs(t *testing.T, raw []byte, lists ...string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, l := range lists {
		m[l] = []any{}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRunRefreshes(t *testing.T) {
	first, second := fakeRootJSON(t), fakeRootJSON(t)
	r, repo, logs := tufRoots(t, first)
	if r.Current().ID != rootID(t, first) {
		t.Fatal("first root not loaded")
	}
	if err := repo.Publish(second); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for r.Current().ID != rootID(t, second) {
		if time.Now().After(deadline) {
			t.Fatalf("root never refreshed: %s", logs.String())
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(logs.String(), "trusted root updated from TUF") {
		t.Errorf("update not logged: %s", logs.String())
	}
}

// A mirror replaying older, still validly signed metadata cannot roll the
// root back: the client remembers the versions it trusted.
func TestRefreshRefusesRollback(t *testing.T) {
	first, second := fakeRootJSON(t), fakeRootJSON(t)
	r, repo, _ := tufRoots(t, first)
	if err := repo.Publish(second); err != nil {
		t.Fatal(err)
	}
	if err := r.refresh(); err != nil {
		t.Fatal(err)
	}
	repo.Replay(1)
	err := r.refresh()
	if err == nil || !strings.Contains(err.Error(), "rollback refused") {
		t.Fatalf("replayed version 1: err = %v", err)
	}
	if r.Current().ID != rootID(t, second) {
		t.Error("root rolled back")
	}
	// A fresh client, with no memory, would accept the replay: the
	// protection is the remembered state, not the repository.
	if _, err := FetchTrustedRoot(TUFOptions{URL: r.tufURL, Root: repo.Root}); err != nil {
		t.Errorf("fresh client: %v", err)
	}
}

// A refreshed root that drops every CT log, or every Rekor log, would turn
// SCT or transparency log checks off; it is refused and the current root
// kept, and a later good root is still accepted (the refusal committed no
// TUF state).
func TestRefreshRefusesWeakerRoot(t *testing.T) {
	first := fakeRootJSON(t)
	for _, list := range []string{"ctlogs", "tlogs"} {
		t.Run(list, func(t *testing.T) {
			r, repo, logs := tufRoots(t, first)
			if err := repo.Publish(withoutLogs(t, first, list)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { r.Run(ctx); close(done) }()
			deadline := time.Now().Add(10 * time.Second)
			for !strings.Contains(logs.String(), "drops every") {
				if time.Now().After(deadline) {
					t.Fatalf("refusal not logged: %s", logs.String())
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
			<-done
			if r.Current().ID != rootID(t, first) {
				t.Error("weaker root accepted")
			}
			second := fakeRootJSON(t)
			if err := repo.Publish(second); err != nil {
				t.Fatal(err)
			}
			if err := r.refresh(); err != nil || r.Current().ID != rootID(t, second) {
				t.Errorf("good root after a refusal: err = %v", err)
			}
		})
	}
}

// A refresh whose target is not a trusted root, or that cannot download
// the target, keeps the current root and commits nothing.
func TestRefreshFailures(t *testing.T) {
	first := fakeRootJSON(t)
	r, repo, _ := tufRoots(t, first)
	if err := repo.Publish([]byte(`{"not":"a root"}`)); err != nil {
		t.Fatal(err)
	}
	if err := r.refresh(); err == nil || !strings.Contains(err.Error(), "trusted root") {
		t.Errorf("malformed root: err = %v", err)
	}
	if r.Current().ID != rootID(t, first) {
		t.Error("malformed root replaced the current one")
	}

	repo2, err := fakesigstore.NewTUFRepository(first)
	if err != nil {
		t.Fatal(err)
	}
	noTargets := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasPrefix(req.URL.Path, "/targets/") {
			http.NotFound(w, req)
			return
		}
		repo2.ServeHTTP(w, req)
	}))
	t.Cleanup(noTargets.Close)
	if _, err := FetchTrustedRoot(TUFOptions{URL: noTargets.URL, Root: repo2.Root}); err == nil {
		t.Error("fetch without the target file succeeded")
	}
}

// Load warns when the loaded root names no CT log or no Rekor log.
func TestLoadWarnsWeakRoot(t *testing.T) {
	raw := withoutLogs(t, fakeRootJSON(t), "ctlogs", "tlogs")
	path := t.TempDir() + "/trusted_root.json"
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().SupplyChain.Sigstore
	cfg.TrustedRootFile = path
	var logs testutil.SyncBuffer
	if _, err := Load(cfg, slog.New(slog.NewTextHandler(&logs, nil))); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"names no CT log", "names no Rekor log"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %q warning: %s", want, logs.String())
		}
	}
	var good testutil.SyncBuffer
	if _, err := Load(config.Default().SupplyChain.Sigstore, slog.New(slog.NewTextHandler(&good, nil))); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(good.String(), "names no") {
		t.Errorf("public-good root warned: %s", good.String())
	}
}

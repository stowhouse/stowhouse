package server

import (
	"crypto/sha1" //nolint:gosec // npm metadata carries SHA-1; not used for security here.
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
)

// TestPromotionIntoRuntimeRepositories promotes between two runtime
// hosted npm repositories over HTTP: the promotion finds them through the
// router, judges with the target's engine, and the target then serves the
// version.
func TestPromotionIntoRuntimeRepositories(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth()+runtimeBlock(false))
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	ctx := t.Context()
	h := config.DefaultHosted()
	for _, name := range []string{"stage", "live"} {
		if _, err := r.srv.Admin().Create(ctx, "alice", config.Repository{Name: name, Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}); err != nil {
			t.Fatal(err)
		}
	}
	r.waitFor(t, "/repository/live/lib", http.StatusNotFound)
	const path = "lib/-/lib-1.0.0.tgz"
	sum := sha1.Sum([]byte("tarball")) //nolint:gosec // See the import.
	// Stored without its SHA-512: promotion reads the blob through the
	// server's blob store for the digest the target's rules see.
	info, err := r.srv.blobs.Put(ctx, strings.NewReader("tarball"), blob.Sum([]byte("tarball")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutHosted(ctx, meta.HostedPublish{Repo: "stage", Name: "lib", Actor: "ci", Time: time.Now(),
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"lib","version":"1.0.0"}`)},
		Files:   []meta.HostedFile{{Path: path, Digest: blob.Sum([]byte("tarball")), Size: 7, SHA1: sum[:], Pin: info.Pin}}}); err != nil {
		t.Fatal(err)
	}
	body := `{"from":"stage","to":"live","package":"lib","version":"1.0.0"}`
	code, out := r.send(t, http.MethodPost, promote.Path, body, append(bearer(tokenWriter), "Content-Type", "application/json")...)
	if code != http.StatusCreated || !strings.Contains(out, `"promoted_by":"writer"`) {
		t.Fatalf("promote = %d %s", code, out)
	}
	if code, out := r.get(t, "/repository/live/lib"); code != http.StatusOK || !strings.Contains(out, `"1.0.0"`) {
		t.Errorf("packument in the target = %d %s", code, out)
	}
	// Promotion needs credentials, even with anonymous read on.
	if code, _ := r.send(t, http.MethodPost, promote.Path, body, "Content-Type", "application/json"); code != http.StatusUnauthorized {
		t.Errorf("anonymous promote = %d", code)
	}
	if r.srv.Promotions() == nil {
		t.Error("no promotion service")
	}
	if _, ok := (promoteRepos{r.srv}).Repository("nowhere"); ok {
		t.Error("an unknown repository was found")
	}
}

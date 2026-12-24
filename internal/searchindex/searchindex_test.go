package searchindex

import (
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// TestHostedUnreadable: a crate that cannot be read is found by name and
// version all the same, and the error is told; one of a format that is not
// indexed gets no entry; and the entry of a package that is gone goes.
func TestHostedUnreadable(t *testing.T) {
	store := testutil.NewStore()
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, store)
	info, err := blobs.Put(t.Context(), strings.NewReader("no crate"), blob.Sum([]byte("no crate")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "r", Name: "lib", Actor: "ci", Time: t0,
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
		Files:   []meta.HostedFile{{Path: "crates/lib/lib-1.0.0.crate", Digest: info.Digest, Size: 8, SHA1: make([]byte, 20), Pin: info.Pin}}}); err != nil {
		t.Fatal(err)
	}
	if wrote, err := Hosted(t.Context(), store, blobs, config.FormatOCI, "r", "lib"); wrote || err != nil {
		t.Errorf("oci: %v, %v", wrote, err)
	}
	if wrote, err := Hosted(t.Context(), store, blobs, config.FormatCargo, "r", "lib"); !wrote || err == nil {
		t.Errorf("an unreadable crate: %v, %v", wrote, err)
	}
	es, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"r"}})
	if err != nil || len(es) != 1 || es[0].Version != "1.0.0" || es[0].Description != "" || !es[0].UpdatedAt.Equal(t0) {
		t.Errorf("entry = %+v, %v; want 1.0.0 dated by its publish", es, err)
	}
	if _, err := store.DeleteHostedVersion(t.Context(), "r", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if wrote, err := Hosted(t.Context(), store, blobs, config.FormatCargo, "r", "lib"); wrote || err != nil {
		t.Errorf("a package that is gone: %v, %v", wrote, err)
	}
	if es, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"r"}}); err != nil || len(es) != 0 {
		t.Errorf("index = %+v, %v", es, err)
	}
}

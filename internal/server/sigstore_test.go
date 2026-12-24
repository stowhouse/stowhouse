package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// The node loads its sigstore trusted root at startup: the embedded
// snapshot by default, the configured file otherwise, and a file it cannot
// parse stops it from starting.
func TestSigstoreTrustedRoot(t *testing.T) {
	w := newWorld(t)
	t.Run("embedded", func(t *testing.T) {
		s, err := New(t.Context(), fakeOptions(w.config(t, "public"), newFakeStore()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close(t.Context()) })
		want, _ := sigstore.ParseTrustedRoot(sigstore.PublicGoodJSON())
		if got := s.Sigstore().Current().ID; got != want.ID {
			t.Errorf("trusted root = %s, want the embedded %s", got, want.ID)
		}
	})
	t.Run("file", func(t *testing.T) {
		fs, err := fakesigstore.New()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := fs.TrustedRootJSON()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "trusted_root.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := w.config(t, "public")
		cfg.SupplyChain.Sigstore.TrustedRootFile = path
		s, err := New(t.Context(), fakeOptions(cfg, newFakeStore()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close(t.Context()) })
		want, _ := sigstore.ParseTrustedRoot(raw)
		if got := s.Sigstore().Current().ID; got != want.ID {
			t.Errorf("trusted root = %s, want %s", got, want.ID)
		}
	})
	t.Run("unparseable file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trusted_root.json")
		if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := w.config(t, "public")
		cfg.SupplyChain.Sigstore.TrustedRootFile = path
		store := newFakeStore()
		if _, err := New(t.Context(), fakeOptions(cfg, store)); err == nil || !strings.Contains(err.Error(), "trusted root") {
			t.Errorf("err = %v", err)
		}
		if !store.Closed() {
			t.Error("metadata store left open after the failure")
		}
	})
}

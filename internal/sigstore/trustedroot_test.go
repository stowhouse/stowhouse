package sigstore

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

func fakeRootJSON(t *testing.T) []byte {
	t.Helper()
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	b, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPublicGoodSnapshot(t *testing.T) {
	tr, err := ParseTrustedRoot(PublicGoodJSON())
	if err != nil {
		t.Fatalf("embedded snapshot: %v", err)
	}
	m := tr.material
	if len(m.FulcioCertificateAuthorities()) == 0 || len(m.RekorLogs()) == 0 || len(m.CTLogs()) == 0 {
		t.Errorf("embedded snapshot lacks a CA, Rekor log or CT log")
	}
	if !strings.HasPrefix(tr.ID, "sha256:") || len(tr.ID) != len("sha256:")+64 {
		t.Errorf("ID = %q", tr.ID)
	}
	if tr.Current() != tr {
		t.Error("Current() is not the root itself")
	}
	b := PublicGoodJSON()
	b[0] = 'x'
	if PublicGoodJSON()[0] == 'x' {
		t.Error("PublicGoodJSON returns the embedded slice, not a copy")
	}
}

func TestParseTrustedRootInvalid(t *testing.T) {
	for _, in := range []string{"", "{", `{"mediaType":"nope"}`} {
		if _, err := ParseTrustedRoot([]byte(in)); err == nil {
			t.Errorf("ParseTrustedRoot(%q) succeeded", in)
		}
	}
}

func defaultSigstore() config.Sigstore { return config.Default().SupplyChain.Sigstore }

func TestLoadEmbedded(t *testing.T) {
	r, err := Load(defaultSigstore(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ParseTrustedRoot(publicGoodJSON)
	if r.Current().ID != want.ID {
		t.Errorf("ID = %s, want the embedded snapshot's %s", r.Current().ID, want.ID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.Run(ctx) // Returns at once with TUF off.
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trusted_root.json")
	raw := fakeRootJSON(t)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultSigstore()
	cfg.TrustedRootFile = path
	r, err := Load(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ParseTrustedRoot(raw)
	if r.Current().ID != want.ID {
		t.Errorf("ID = %s, want %s", r.Current().ID, want.ID)
	}

	cfg.TrustedRootFile = filepath.Join(dir, "missing.json")
	if _, err := Load(cfg, nil); err == nil || !strings.Contains(err.Error(), "trusted_root_file") {
		t.Errorf("missing file: err = %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.TrustedRootFile = bad
	if _, err := Load(cfg, nil); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("bad file: err = %v", err)
	}
}

// tufServer serves a fake TUF repository holding trustedRoot and returns
// its URL and root.json.
func tufServer(t *testing.T, trustedRoot []byte) (string, []byte) {
	t.Helper()
	repo, err := fakesigstore.NewTUFRepository(trustedRoot)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(repo)
	t.Cleanup(srv.Close)
	return srv.URL, repo.Root
}

func TestFetchTrustedRoot(t *testing.T) {
	raw := fakeRootJSON(t)
	url, anchor := tufServer(t, raw)
	got, err := FetchTrustedRoot(TUFOptions{URL: url, Root: anchor})
	if err != nil {
		t.Fatalf("FetchTrustedRoot: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Error("fetched root differs from the one served")
	}
	// The public-good TUF root does not sign the fake repository.
	if _, err := FetchTrustedRoot(TUFOptions{URL: url}); err == nil {
		t.Error("fetch verified against the wrong TUF root")
	}
	if _, err := FetchTrustedRoot(TUFOptions{URL: url, Root: []byte("{")}); err == nil {
		t.Error("fetch with a malformed TUF root succeeded")
	}
	// A repository whose target is not a trusted root.
	url2, anchor2 := tufServer(t, []byte(`{"not":"a root"}`))
	if _, err := FetchTrustedRoot(TUFOptions{URL: url2, Root: anchor2}); err == nil {
		t.Error("fetch of a malformed trusted root succeeded")
	}
}

func TestLoadTUF(t *testing.T) {
	raw := fakeRootJSON(t)
	url, anchor := tufServer(t, raw)
	dir := t.TempDir()
	anchorFile := filepath.Join(dir, "root.json")
	if err := os.WriteFile(anchorFile, anchor, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultSigstore()
	cfg.TUFRefresh, cfg.TUFURL, cfg.TUFRootFile = true, url, anchorFile
	r, err := Load(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ParseTrustedRoot(raw)
	if r.Current().ID != want.ID {
		t.Errorf("ID = %s, want the TUF root's %s", r.Current().ID, want.ID)
	}

	cfg.TUFRootFile = filepath.Join(dir, "missing.json")
	if _, err := Load(cfg, nil); err == nil || !strings.Contains(err.Error(), "tuf_root_file") {
		t.Errorf("missing tuf_root_file: err = %v", err)
	}
}

// An unreachable TUF repository leaves the configured root in place, with a
// warning, rather than stopping the node.
func TestLoadTUFUnreachable(t *testing.T) {
	// A mirror that has nothing (404, which is not retried; a closed port
	// would be, for seconds).
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	var logs testutil.SyncBuffer
	cfg := defaultSigstore()
	cfg.TUFRefresh, cfg.TUFURL = true, srv.URL
	r, err := Load(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ParseTrustedRoot(publicGoodJSON)
	if r.Current().ID != want.ID {
		t.Errorf("ID = %s, want the embedded root", r.Current().ID)
	}
	if !strings.Contains(logs.String(), "TUF refresh failed") {
		t.Errorf("no warning logged: %s", logs.String())
	}
}

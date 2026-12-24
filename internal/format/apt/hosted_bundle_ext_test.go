package apt_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// A bundle carries a hosted apt repository's distributions and components
// (ADR 0019, ADR 0054): a package's place is its stored path, so the
// installation that imports the bundle, configured with the same
// distributions, serves every package in the distribution and component
// it was uploaded to, with indexes it generates and signs itself.
func TestHostedDistributionsBundleRoundTrip(t *testing.T) {
	src := apt.NewHostedTestEnv(t)
	uploads := map[string][]byte{
		"dists/bookworm/main/hello_1.0_amd64.deb":   apt.HelloDeb(t, "built for bookworm"),
		"dists/trixie/main/hello_1.0_amd64.deb":     apt.HelloDeb(t, "built for trixie"),
		"dists/trixie/contrib/tool_2.0_arm64.deb":   fakeupstream.MinimalDeb(t, "tool", "2.0", "arm64"),
		"dists/bookworm/contrib/libzz_1.0_all.deb":  fakeupstream.MinimalDeb(t, "libzz", "1.0", "all"),
		"dists/trixie/main/more/common_1.0_all.deb": fakeupstream.MinimalDeb(t, "common", "1.0", "all"),
	}
	for p, deb := range uploads {
		apt.WantCode(t, "PUT "+p, src.Do(http.MethodPut, "multi", p, apt.TokWrite, deb), http.StatusCreated)
	}
	multi, _ := src.Config().Repository("multi")
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := bundle.Export(t.Context(), &buf, bundle.ExportOptions{Store: src.Store(), Blobs: src.Blobs(), Repositories: []config.Repository{multi},
		Repos: []string{"multi"}, Signers: []ed25519.PrivateKey{priv}, Version: "test"}); err != nil {
		t.Fatalf("export: %v", err)
	}

	// Another installation, with a signing key of its own.
	tgt := apt.NewHostedTestEnv(t)
	file := filepath.Join(t.TempDir(), "bundle.tar")
	if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file) //nolint:gosec // A test path.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rec, err := audit.New(audit.Options{Output: tgt.Audit(), Store: tgt.Store()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	rep, err := bundle.Import(t.Context(), f, bundle.ImportOptions{Store: tgt.Store(), Blobs: tgt.Blobs(), Config: tgt.Config(), TrustedKeys: []ed25519.PublicKey{pub},
		Engines: bundle.PolicyEngines(tgt.Store(), nil), Audit: rec, Actor: "admin", TempDir: t.TempDir(), OnConflict: bundle.ConflictSkip})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if c := rep.Counts[record.KindHostedVersion]; c.Written != 4 || c.Refused != 0 {
		t.Fatalf("imported versions %+v, want the four written (hello 1.0 holds a file of each distribution): %+v", c, rep)
	}
	for _, dist := range []string{"bookworm", "trixie"} {
		tgt.Release("multi", dist)
		for _, component := range []string{"main", "contrib"} {
			for _, arch := range []string{"amd64", "arm64"} {
				p := "dists/" + dist + "/" + component + "/binary-" + arch + "/Packages"
				want, got := apt.PackagesOf(src.Get("multi", p)), apt.PackagesOf(tgt.Get("multi", p))
				if !slices.Equal(got, want) {
					t.Errorf("%s after the import lists %q, the source %q", p, got, want)
				}
			}
		}
	}
	if got := apt.PackagesOf(tgt.Get("multi", "dists/trixie/main/binary-amd64/Packages")); !slices.Equal(got,
		[]string{"common pool/trixie/main/c/common/common_1.0_all.deb", "hello pool/trixie/main/h/hello/hello_1.0_amd64.deb"}) {
		t.Errorf("trixie main after the import lists %q", got)
	}
	for p, want := range map[string][]byte{
		"pool/main/h/hello/hello_1.0_amd64.deb":        uploads["dists/bookworm/main/hello_1.0_amd64.deb"],
		"pool/trixie/main/h/hello/hello_1.0_amd64.deb": uploads["dists/trixie/main/hello_1.0_amd64.deb"],
	} {
		if got := tgt.Get("multi", p); !bytes.Equal(got, want) {
			t.Errorf("%s after the import is not the package uploaded to its distribution", p)
		}
	}
}

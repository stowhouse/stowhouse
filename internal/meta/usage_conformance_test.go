package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The usage conformance suite (ADR 0044): what each write adds to its
// repository's usage, and the quota every enforcing write keeps, on
// Postgres (TestPostgresUsage) and the in-memory store (TestInMemoryUsage).

func TestPostgresUsage(t *testing.T) {
	testDSN(t)
	for name, fn := range UsageConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

func wantUsage(t *testing.T, s Store, repo string, bytes, files int64) {
	t.Helper()
	u, err := s.GetUsage(context.Background(), repo)
	if err != nil {
		t.Fatalf("GetUsage(%s): %v", repo, err)
	}
	if u.Repo != repo || u.Bytes != bytes || u.Files != files {
		t.Fatalf("usage of %s = %+v, want %d bytes in %d files", repo, u, bytes, files)
	}
}

func wantQuotaError(t *testing.T, err error, repo string, used, adding, maxBytes int64) {
	t.Helper()
	var qe *QuotaError
	if !errors.As(err, &qe) || !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v, want a *QuotaError", err)
	}
	if qe.Repo != repo || qe.Used != used || qe.Adding != adding || qe.Max != maxBytes {
		t.Fatalf("QuotaError = %+v, want %s used %d adding %d maxBytes %d", *qe, repo, used, adding, maxBytes)
	}
}

// usagePublish publishes name@version with one file of content to repo
// under the limit maxBytes.
func usagePublish(s Store, repo, name, version, content string, maxBytes int64, redeploy bool) error {
	_, err := s.PutHosted(context.Background(), HostedPublish{Repo: repo, Name: name, Version: &HostedVersion{Version: version},
		Files: []HostedFile{hostedFile(name+"/-/"+name+"-"+version+".tgz", content)}, Redeploy: redeploy,
		Actor: "ci", Time: t0, MaxBytes: maxBytes})
	return err
}

func usageLink(s Store, repo, name, content string, maxBytes int64) error {
	return s.LinkOCIBlob(context.Background(), OCIBlobLink{Repo: repo, Name: name, Digest: blob.Sum([]byte(content)),
		Size: int64(len(content)), CreatedAt: t0, CreatedBy: "ci", MaxBytes: maxBytes})
}

func usageArtifact(t *testing.T, repo, version, content string) Artifact {
	return Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: mustCoord(t, "npm:lodash@"+version), Filename: "lodash-" + version + ".tgz"},
		Digest: blob.Sum([]byte(content)), Size: int64(len(content)), CreatedAt: t0}
}

func testUsageZeroForUnknownRepo(t *testing.T, s Store) {
	wantUsage(t, s, "nothing-here", 0, 0)
	all, err := s.ListUsage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range all {
		if u.Repo == "nothing-here" {
			t.Fatalf("ListUsage lists a repository that never stored anything: %+v", u)
		}
	}
}

func testUsageCountsHostedFiles(t *testing.T, s Store) {
	ctx := context.Background()
	if err := usagePublish(s, "npm-int", "a", "1.0.0", "12345", 0, false); err != nil {
		t.Fatal(err)
	}
	if err := usagePublish(s, "npm-int", "a", "2.0.0", "1234567", 0, false); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-int", 12, 2)
	// A redeploy replaces the file's bytes.
	if err := usagePublish(s, "npm-int", "a", "2.0.0", "12", 0, true); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-int", 7, 2)
	// Another repository is counted apart.
	wantUsage(t, s, "npm-other", 0, 0)
	if _, err := s.DeleteHostedVersion(ctx, "npm-int", "a", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-int", 2, 1)
	if _, err := s.DeleteHostedPackage(ctx, "npm-int", "a"); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-int", 0, 0)
}

func testUsageCountsArtifacts(t *testing.T, s Store) {
	ctx := context.Background()
	if err := s.PutArtifact(ctx, usageArtifact(t, "npm-proxy", "1.0.0", "abcd")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutArtifact(ctx, usageArtifact(t, "npm-proxy", "2.0.0", "abcdef")); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-proxy", 10, 2)
	// Caching the same artifact again changes nothing; a new size does.
	if err := s.PutArtifact(ctx, usageArtifact(t, "npm-proxy", "1.0.0", "abcd")); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-proxy", 10, 2)
	if err := s.PutArtifact(ctx, usageArtifact(t, "npm-proxy", "1.0.0", "a")); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-proxy", 7, 2)
	all, err := s.ListUsage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range all {
		found = found || (u.Repo == "npm-proxy" && u.Bytes == 7)
	}
	if !found {
		t.Fatalf("ListUsage = %+v, want npm-proxy with 7 bytes", all)
	}
}

func testUsageCountsOCI(t *testing.T, s Store) {
	ctx := context.Background()
	if err := usageLink(s, "oci", "app", "layer-one", 0); err != nil {
		t.Fatal(err)
	}
	// Linking the same blob again adds nothing; under another name it
	// counts again.
	if err := usageLink(s, "oci", "app", "layer-one", 0); err != nil {
		t.Fatal(err)
	}
	if err := usageLink(s, "oci", "other", "layer-one", 0); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "oci", 18, 2)
	l, err := s.GetOCIBlobLink(ctx, "oci", "app", blob.Sum([]byte("layer-one")))
	if err != nil || l.Size != 9 {
		t.Fatalf("GetOCIBlobLink = %+v, %v; want size 9", l, err)
	}
	m := ociManifest("app", `{"manifest":1}`)
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Refs: []OCIRef{{Kind: OCIRefBlob, Digest: blob.Sum([]byte("layer-one"))}},
		Tag: "v1", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "oci", 18+m.Size, 3)
	if err := s.DeleteOCIBlobLink(ctx, "oci", "other", blob.Sum([]byte("layer-one"))); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "oci", 9+m.Size, 2)
}

func testUsageQuotaRefusesPublish(t *testing.T, s Store) {
	ctx := context.Background()
	if err := usagePublish(s, "npm-q", "a", "1.0.0", "1234567890", 15, false); err != nil {
		t.Fatal(err)
	}
	err := usagePublish(s, "npm-q", "a", "2.0.0", "123456", 15, false)
	wantQuotaError(t, err, "npm-q", 10, 6, 15)
	if _, err := s.GetHostedVersion(ctx, "npm-q", "a", "2.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused publish wrote its version: %v", err)
	}
	wantUsage(t, s, "npm-q", 10, 1)
	// Exactly up to the limit is allowed.
	if err := usagePublish(s, "npm-q", "a", "2.0.0", "12345", 15, false); err != nil {
		t.Fatalf("a publish to exactly the limit: %v", err)
	}
	wantUsage(t, s, "npm-q", 15, 2)
	// Without a limit nothing is refused.
	if err := usagePublish(s, "npm-q", "a", "3.0.0", "1", 0, false); err != nil {
		t.Fatal(err)
	}
}

func testUsageQuotaNeverRefusesFreeing(t *testing.T, s Store) {
	ctx := context.Background()
	if err := usagePublish(s, "npm-full", "a", "1.0.0", "1234567890", 0, false); err != nil {
		t.Fatal(err)
	}
	// The quota was lowered below the usage: a smaller redeploy, the same
	// bytes again, and deletes still work; anything that adds is refused.
	if err := usagePublish(s, "npm-full", "a", "1.0.0", "12345", 4, true); err != nil {
		t.Fatalf("a redeploy that frees bytes: %v", err)
	}
	if err := usagePublish(s, "npm-full", "a", "1.0.0", "abcde", 4, true); err != nil {
		t.Fatalf("a redeploy of the same size: %v", err)
	}
	wantQuotaError(t, usagePublish(s, "npm-full", "a", "2.0.0", "x", 4, false), "npm-full", 5, 1, 4)
	if _, err := s.DeleteHostedVersion(ctx, "npm-full", "a", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "npm-full", 0, 0)
}

func testUsageQuotaOCI(t *testing.T, s Store) {
	ctx := context.Background()
	if err := usageLink(s, "oci-q", "app", "0123456789", 12); err != nil {
		t.Fatal(err)
	}
	wantQuotaError(t, usageLink(s, "oci-q", "app", "abc", 12), "oci-q", 10, 3, 12)
	if _, err := s.GetOCIBlobLink(ctx, "oci-q", "app", blob.Sum([]byte("abc"))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused link was written: %v", err)
	}
	// A link that exists adds nothing, whatever the quota.
	if err := usageLink(s, "oci-q", "app", "0123456789", 1); err != nil {
		t.Fatalf("relinking: %v", err)
	}
	m := ociManifest("app", `{"m":"0123"}`)
	m.Repo = "oci-q"
	put := OCIManifestPut{Manifest: m, Refs: []OCIRef{{Kind: OCIRefBlob, Digest: blob.Sum([]byte("0123456789"))}},
		Tag: "v1", Actor: "ci", Time: t0, MaxBytes: 12}
	_, err := s.PutOCIManifest(ctx, put)
	wantQuotaError(t, err, "oci-q", 10, m.Size, 12)
	if _, err := s.GetOCIManifest(ctx, "oci-q", "app", m.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused manifest was written: %v", err)
	}
	put.MaxBytes = 10 + m.Size
	if _, err := s.PutOCIManifest(ctx, put); err != nil {
		t.Fatal(err)
	}
	// Tagging a manifest the image holds adds nothing.
	put.Tag, put.MaxBytes = "v2", 1
	if _, err := s.PutOCIManifest(ctx, put); err != nil {
		t.Fatalf("tagging a held manifest: %v", err)
	}
	wantUsage(t, s, "oci-q", 10+m.Size, 2)
}

func testUsageQuotaPromotion(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "0123456789")
	if err := usagePublish(s, "prod", "other", "1.0.0", "12345", 0, false); err != nil {
		t.Fatal(err)
	}
	p := promotion(s, "staging", "prod", "lib", "1.0.0", src)
	p.MaxBytes = 14
	_, err := s.PromoteHosted(ctx, p)
	wantQuotaError(t, err, "prod", 5, 10, 14)
	if _, err := s.GetHostedVersion(ctx, "prod", "lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused promotion copied the version: %v", err)
	}
	p.MaxBytes, p.Move = 15, true
	if _, err := s.PromoteHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "prod", 15, 2)
	wantUsage(t, s, "staging", 0, 0)
}

// testUsageConcurrentQuota races publishes for the last bytes: exactly
// the ones that fit succeed, from any number of writers, and usage ends
// equal to a recompute.
func testUsageConcurrentQuota(t *testing.T, s Store) {
	const writers, fit, size = 12, 5, 10
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for i := range writers {
		wg.Go(func() {
			errs[i] = usagePublish(s, "npm-race", "p", fmt.Sprintf("1.0.%d", i), strings.Repeat("abcdefghijklmnopqrstuvwxyz"[i:i+1], size), fit*size, false)
		})
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		var qe *QuotaError
		switch {
		case err == nil:
			ok++
		case errors.As(err, &qe):
			if qe.Used+qe.Adding <= qe.Max {
				t.Errorf("refused a publish that fits: %+v", *qe)
			}
		default:
			t.Errorf("publish: %v", err)
		}
	}
	if ok != fit {
		t.Fatalf("%d publishes succeeded, want exactly %d", ok, fit)
	}
	wantUsage(t, s, "npm-race", fit*size, fit)
	before, after, err := s.ReconcileUsage(ctx, "npm-race", t0)
	if err != nil {
		t.Fatal(err)
	}
	if before.Bytes != after.Bytes || before.Files != after.Files {
		t.Fatalf("reconcile found drift after concurrent publishes: %+v then %+v", before, after)
	}
}

// testUsageConcurrentAccounting runs publishes and deletes of one
// repository from many writers without a quota: no update is lost.
func testUsageConcurrentAccounting(t *testing.T, s Store) {
	const writers = 8
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			for j := range 5 {
				v := fmt.Sprintf("%d.%d.0", i, j)
				if err := usagePublish(s, "npm-acc", "p", v, strings.Repeat("x", i+j+1), 0, false); err != nil {
					t.Errorf("publish %s: %v", v, err)
					return
				}
				if j%2 == 1 {
					if _, err := s.DeleteHostedVersion(ctx, "npm-acc", "p", v); err != nil {
						t.Errorf("delete %s: %v", v, err)
					}
				}
			}
		})
	}
	wg.Wait()
	var want, files int64
	for i := range writers {
		for _, j := range []int{0, 2, 4} {
			want += int64(i + j + 1)
			files++
		}
	}
	wantUsage(t, s, "npm-acc", want, files)
}

func testUsageReconcile(t *testing.T, s Store) {
	ctx := context.Background()
	if err := usagePublish(s, "npm-r", "a", "1.0.0", "abc", 0, false); err != nil {
		t.Fatal(err)
	}
	before, after, err := s.ReconcileUsage(ctx, "npm-r", t0)
	if err != nil {
		t.Fatal(err)
	}
	if before.Bytes != 3 || after.Bytes != 3 || after.Files != 1 || !after.ReconciledAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Fatalf("ReconcileUsage = %+v, %+v", before, after)
	}
	u, err := s.GetUsage(ctx, "npm-r")
	if err != nil || !u.ReconciledAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Fatalf("GetUsage after reconcile = %+v, %v", u, err)
	}
	// A repository with nothing reconciles to zero.
	if _, after, err := s.ReconcileUsage(ctx, "empty", t0); err != nil || after.Bytes != 0 || after.Files != 0 {
		t.Fatalf("ReconcileUsage(empty) = %+v, %v", after, err)
	}
	if _, _, err := s.ReconcileUsage(ctx, "", t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ReconcileUsage(\"\") = %v, want ErrInvalid", err)
	}
	if _, _, err := s.ReconcileUsage(ctx, "bad\x00name", t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ReconcileUsage(NUL) = %v, want ErrInvalid", err)
	}
}

func testUsageBlobLinkSize(t *testing.T, s Store) {
	ctx := context.Background()
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "oci", Name: "app", Digest: blob.Sum([]byte("x")), Size: -1,
		CreatedAt: t0, CreatedBy: "ci"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a negative size: %v, want ErrInvalid", err)
	}
	if err := s.SetBlobLinkSize(ctx, UnsizedBlobLink{Repo: "oci", Name: "app", Digest: blob.Sum([]byte("x"))}, -1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetBlobLinkSize negative: %v, want ErrInvalid", err)
	}
	// A link that has a size, or none at all, is left as it is.
	if err := usageLink(s, "oci", "app", "abc", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBlobLinkSize(ctx, UnsizedBlobLink{Repo: "oci", Name: "app", Digest: blob.Sum([]byte("abc"))}, 99); err != nil {
		t.Fatal(err)
	}
	if err := s.SetBlobLinkSize(ctx, UnsizedBlobLink{Repo: "oci", Name: "gone", Digest: blob.Sum([]byte("abc"))}, 99); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "oci", 3, 1)
	links, err := s.UnsizedBlobLinks(ctx, UnsizedBlobLink{}, 0)
	if err != nil || len(links) != 0 {
		t.Fatalf("UnsizedBlobLinks = %+v, %v; want none", links, err)
	}
	// A link written without a size (Size 0, as a bundle import writes
	// it) is unmeasured: it counts 0 bytes until the reconcile sizes it.
	unknown := blob.Sum([]byte("unknown"))
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "oci", Name: "app", Digest: unknown, CreatedAt: t0, CreatedBy: "import"}); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "oci", 3, 2)
	links, err = s.UnsizedBlobLinks(ctx, UnsizedBlobLink{}, 0)
	if err != nil || len(links) != 1 || links[0] != (UnsizedBlobLink{Repo: "oci", Name: "app", Digest: unknown}) {
		t.Fatalf("UnsizedBlobLinks = %+v, %v; want the sizeless link", links, err)
	}
	if err := s.SetBlobLinkSize(ctx, links[0], 7); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "oci", 10, 2)
}

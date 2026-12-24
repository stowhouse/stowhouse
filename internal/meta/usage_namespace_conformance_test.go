package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The namespace half of the usage conformance suite (ADR 0044, amendment
// "per-namespace quotas"): what each write adds to its namespace, and the
// namespace limit every enforcing write keeps. The tests are part of
// UsageConformance, so they run on Postgres and on the in-memory store.

func wantNamespaceQuotaError(t *testing.T, err error, repo, ns string, used, adding, maxBytes int64) {
	t.Helper()
	var qe *QuotaError
	if !errors.As(err, &qe) || !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v, want a *QuotaError", err)
	}
	if want := (QuotaError{Repo: repo, Namespace: ns, Used: used, Adding: adding, Max: maxBytes}); *qe != want {
		t.Fatalf("QuotaError = %+v, want %+v", *qe, want)
	}
}

func wantNamespaceUsage(t *testing.T, s Store, repo string, want ...NamespaceUsage) {
	t.Helper()
	got, err := s.ListNamespaceUsage(context.Background(), repo)
	if err != nil {
		t.Fatalf("ListNamespaceUsage(%s): %v", repo, err)
	}
	if len(got) != len(want) {
		t.Fatalf("namespace usage of %s = %+v, want %+v", repo, got, want)
	}
	for i, w := range want {
		w.Repo = repo
		if got[i] != w {
			t.Fatalf("namespace usage of %s = %+v, want %+v", repo, got, want)
		}
		// The single counter is the listed one.
		if one, err := s.GetNamespaceUsage(context.Background(), repo, w.Namespace); err != nil || one != w {
			t.Fatalf("GetNamespaceUsage(%s, %s) = %+v, %v, want %+v", repo, w.Namespace, one, err, w)
		}
	}
	// A namespace that holds nothing, and the empty namespace, which is
	// not counted, read as zero.
	for _, ns := range []string{"holds-nothing", ""} {
		zero := NamespaceUsage{Repo: repo, Namespace: ns}
		if one, err := s.GetNamespaceUsage(context.Background(), repo, ns); err != nil || one != zero {
			t.Fatalf("GetNamespaceUsage(%s, %q) = %+v, %v, want zero", repo, ns, one, err)
		}
	}
}

// nsPublish publishes name@version with one file of content to repo under
// the repository limit maxBytes and the namespace limits.
func nsPublish(s Store, repo, name, version, content string, maxBytes int64, limits map[string]int64, redeploy bool) error {
	_, err := s.PutHosted(context.Background(), HostedPublish{Repo: repo, Name: name, Version: &HostedVersion{Version: version},
		Files: []HostedFile{hostedFile(name+"/-/"+version+".tgz", content)}, Redeploy: redeploy,
		Actor: "ci", Time: t0, MaxBytes: maxBytes, NamespaceMaxBytes: limits})
	return err
}

func testUsageCountsNamespaces(t *testing.T, s Store) {
	ctx := context.Background()
	for _, p := range [][3]string{
		{"@acme/a", "1.0.0", "12345"}, {"@acme/b", "1.0.0", "123"}, {"@other/a", "1.0.0", "1234567"},
		{"plain", "1.0.0", "12"}, {"com.example:lib", "1.0.0", "1234"},
	} {
		if err := nsPublish(s, "ns-count", p[0], p[1], p[2], 0, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	// The unscoped package is in no namespace; the repository counts all.
	wantUsage(t, s, "ns-count", 21, 5)
	wantNamespaceUsage(t, s, "ns-count",
		NamespaceUsage{Namespace: "@acme", Bytes: 8, Files: 2},
		NamespaceUsage{Namespace: "@other", Bytes: 7, Files: 1},
		NamespaceUsage{Namespace: "com.example", Bytes: 4, Files: 1})
	// A redeploy replaces its bytes, a delete frees them.
	if err := nsPublish(s, "ns-count", "@acme/a", "1.0.0", "1", 0, nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedVersion(ctx, "ns-count", "@other/a", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	wantNamespaceUsage(t, s, "ns-count",
		NamespaceUsage{Namespace: "@acme", Bytes: 4, Files: 2},
		NamespaceUsage{Namespace: "com.example", Bytes: 4, Files: 1})
	// Another repository's namespaces are its own.
	wantNamespaceUsage(t, s, "ns-elsewhere")

	// OCI: the first path segment, the whole name of a one-segment image.
	if err := usageLink(s, "ns-oci", "team/app", "0123456789", 0); err != nil {
		t.Fatal(err)
	}
	if err := usageLink(s, "ns-oci", "team/tools/cli", "01234", 0); err != nil {
		t.Fatal(err)
	}
	if err := usageLink(s, "ns-oci", "solo", "012", 0); err != nil {
		t.Fatal(err)
	}
	m := ociManifest("team/app", `{"m":"ns"}`)
	m.Repo = "ns-oci"
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Refs: []OCIRef{{Kind: OCIRefBlob, Digest: blob.Sum([]byte("0123456789"))}},
		Tag: "v1", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	wantNamespaceUsage(t, s, "ns-oci",
		NamespaceUsage{Namespace: "solo", Bytes: 3, Files: 1},
		NamespaceUsage{Namespace: "team", Bytes: 15 + m.Size, Files: 3})
	// Reconcile recomputes the same counters.
	if _, _, err := s.ReconcileUsage(ctx, "ns-oci", t0); err != nil {
		t.Fatal(err)
	}
	wantNamespaceUsage(t, s, "ns-oci",
		NamespaceUsage{Namespace: "solo", Bytes: 3, Files: 1},
		NamespaceUsage{Namespace: "team", Bytes: 15 + m.Size, Files: 3})
}

// testUsageNamespaceQuota is the slice's exit: a scope at its limit
// refuses a publish while other scopes publish.
func testUsageNamespaceQuota(t *testing.T, s Store) {
	ctx := context.Background()
	limits := map[string]int64{"@acme": 15, "@unused": 1, "": 1, "@off": 0}
	if err := nsPublish(s, "ns-q", "@acme/a", "1.0.0", "1234567890", 0, limits, false); err != nil {
		t.Fatal(err)
	}
	err := nsPublish(s, "ns-q", "@acme/b", "1.0.0", "123456", 0, limits, false)
	wantNamespaceQuotaError(t, err, "ns-q", "@acme", 10, 6, 15)
	if _, err := s.GetHostedVersion(ctx, "ns-q", "@acme/b", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused publish wrote its version: %v", err)
	}
	wantUsage(t, s, "ns-q", 10, 1)
	wantNamespaceUsage(t, s, "ns-q", NamespaceUsage{Namespace: "@acme", Bytes: 10, Files: 1})
	// Other scopes, a scope without a limit, and names in no namespace
	// publish (the limit under "" binds nothing, a limit of 0 is none).
	for _, name := range []string{"@other/a", "@off/a", "plain"} {
		if err := nsPublish(s, "ns-q", name, "1.0.0", "123456", 0, limits, false); err != nil {
			t.Fatalf("publishing %s beside a full scope: %v", name, err)
		}
	}
	// Exactly up to the limit is allowed; then the scope is full.
	if err := nsPublish(s, "ns-q", "@acme/b", "1.0.0", "12345", 0, limits, false); err != nil {
		t.Fatalf("a publish to exactly the namespace limit: %v", err)
	}
	wantNamespaceQuotaError(t, nsPublish(s, "ns-q", "@acme/c", "1.0.0", "x", 0, limits, false), "ns-q", "@acme", 15, 1, 15)
	// The limit is per repository: the same scope elsewhere is not full.
	if err := nsPublish(s, "ns-q2", "@acme/a", "1.0.0", "123456789012345", 0, limits, false); err != nil {
		t.Fatal(err)
	}
	// A write that frees bytes or adds none is never refused, also with
	// the limit lowered below the usage; deletes always work.
	low := map[string]int64{"@acme": 4}
	if err := nsPublish(s, "ns-q", "@acme/a", "1.0.0", "12345", 0, low, true); err != nil {
		t.Fatalf("a redeploy that frees bytes: %v", err)
	}
	if err := nsPublish(s, "ns-q", "@acme/a", "1.0.0", "abcde", 0, low, true); err != nil {
		t.Fatalf("a redeploy of the same size: %v", err)
	}
	wantNamespaceQuotaError(t, nsPublish(s, "ns-q", "@acme/c", "1.0.0", "x", 0, low, false), "ns-q", "@acme", 10, 1, 4)
	if _, err := s.DeleteHostedVersion(ctx, "ns-q", "@acme/a", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	wantNamespaceUsage(t, s, "ns-q",
		NamespaceUsage{Namespace: "@acme", Bytes: 5, Files: 1},
		NamespaceUsage{Namespace: "@off", Bytes: 6, Files: 1},
		NamespaceUsage{Namespace: "@other", Bytes: 6, Files: 1})
}

// testUsageNamespaceAndRepositoryQuota: both limits bind, and the
// refusal names the one that refused.
func testUsageNamespaceAndRepositoryQuota(t *testing.T, s Store) {
	limits := map[string]int64{"@acme": 8}
	if err := nsPublish(s, "ns-both", "@other/a", "1.0.0", "1234567890", 20, limits, false); err != nil {
		t.Fatal(err)
	}
	// Fits the repository (10+9 <= 20), not the namespace (9 > 8).
	wantNamespaceQuotaError(t, nsPublish(s, "ns-both", "@acme/a", "1.0.0", "123456789", 20, limits, false), "ns-both", "@acme", 0, 9, 8)
	if err := nsPublish(s, "ns-both", "@acme/a", "1.0.0", "12345678", 20, limits, false); err != nil {
		t.Fatal(err)
	}
	// Fits no namespace limit (none for @other), not the repository.
	wantQuotaError(t, nsPublish(s, "ns-both", "@other/b", "1.0.0", "123", 20, limits, false), "ns-both", 18, 3, 20)
	wantUsage(t, s, "ns-both", 18, 2)
}

func testUsageNamespaceQuotaOCI(t *testing.T, s Store) {
	ctx := context.Background()
	limits := map[string]int64{"team": 12, "solo": 4}
	link := func(name, content string) error {
		return s.LinkOCIBlob(ctx, OCIBlobLink{Repo: "ns-oci-q", Name: name, Digest: blob.Sum([]byte(content)),
			Size: int64(len(content)), CreatedAt: t0, CreatedBy: "ci", NamespaceMaxBytes: limits})
	}
	if err := link("team/app", "0123456789"); err != nil {
		t.Fatal(err)
	}
	// Another image of the same first segment shares the limit.
	wantNamespaceQuotaError(t, link("team/tools/cli", "abc"), "ns-oci-q", "team", 10, 3, 12)
	if _, err := s.GetOCIBlobLink(ctx, "ns-oci-q", "team/tools/cli", blob.Sum([]byte("abc"))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused link was written: %v", err)
	}
	// An image without a slash is its own namespace; others still push.
	wantNamespaceQuotaError(t, link("solo", "abcde"), "ns-oci-q", "solo", 0, 5, 4)
	if err := link("free/app", "0123456789abcdef"); err != nil {
		t.Fatalf("a push beside a full namespace: %v", err)
	}
	// A link that exists adds nothing.
	if err := link("team/app", "0123456789"); err != nil {
		t.Fatalf("relinking: %v", err)
	}
	m := ociManifest("team/app", `{"m":"0123"}`)
	m.Repo = "ns-oci-q"
	put := OCIManifestPut{Manifest: m, Refs: []OCIRef{{Kind: OCIRefBlob, Digest: blob.Sum([]byte("0123456789"))}},
		Tag: "v1", Actor: "ci", Time: t0, NamespaceMaxBytes: limits}
	_, err := s.PutOCIManifest(ctx, put)
	wantNamespaceQuotaError(t, err, "ns-oci-q", "team", 10, m.Size, 12)
	if _, err := s.GetOCIManifest(ctx, "ns-oci-q", "team/app", m.Digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused manifest was written: %v", err)
	}
	put.NamespaceMaxBytes = map[string]int64{"team": 10 + m.Size}
	if _, err := s.PutOCIManifest(ctx, put); err != nil {
		t.Fatal(err)
	}
	// Tagging a manifest the image holds adds nothing.
	put.Tag, put.NamespaceMaxBytes = "v2", map[string]int64{"team": 1}
	if _, err := s.PutOCIManifest(ctx, put); err != nil {
		t.Fatalf("tagging a held manifest: %v", err)
	}
	// The stored link does not carry the limits.
	l, err := s.GetOCIBlobLink(ctx, "ns-oci-q", "team/app", blob.Sum([]byte("0123456789")))
	if err != nil || l.NamespaceMaxBytes != nil {
		t.Fatalf("GetOCIBlobLink = %+v, %v; want no limits on a read", l, err)
	}
}

func testUsageNamespaceQuotaPromotion(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "ns-staging", "@acme/lib", "1.0.0", "ci", t0, "@acme/lib/-/lib-1.0.0.tgz", "0123456789")
	if err := nsPublish(s, "ns-prod", "@acme/other", "1.0.0", "12345", 0, nil, false); err != nil {
		t.Fatal(err)
	}
	p := promotion(s, "ns-staging", "ns-prod", "@acme/lib", "1.0.0", src)
	p.NamespaceMaxBytes = map[string]int64{"@acme": 14}
	_, err := s.PromoteHosted(ctx, p)
	wantNamespaceQuotaError(t, err, "ns-prod", "@acme", 5, 10, 14)
	if _, err := s.GetHostedVersion(ctx, "ns-prod", "@acme/lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused promotion copied the version: %v", err)
	}
	p.NamespaceMaxBytes, p.Move = map[string]int64{"@acme": 15}, true
	if _, err := s.PromoteHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	wantNamespaceUsage(t, s, "ns-prod", NamespaceUsage{Namespace: "@acme", Bytes: 15, Files: 2})
	wantNamespaceUsage(t, s, "ns-staging")
}

// testUsageConcurrentNamespaceQuota races publishes for the last bytes of
// one scope while another scope publishes freely: exactly the ones that
// fit succeed, and the counters end equal to a recompute.
func testUsageConcurrentNamespaceQuota(t *testing.T, s Store) {
	const writers, fit, size = 12, 5, 10
	ctx := context.Background()
	limits := map[string]int64{"@acme": fit * size}
	var wg sync.WaitGroup
	errs := make([]error, writers)
	free := make([]error, writers)
	for i := range writers {
		content := strings.Repeat("abcdefghijklmnopqrstuvwxyz"[i:i+1], size)
		wg.Go(func() {
			errs[i] = nsPublish(s, "ns-race", "@acme/p", fmt.Sprintf("1.0.%d", i), content, 0, limits, false)
		})
		wg.Go(func() {
			free[i] = nsPublish(s, "ns-race", "@other/p", fmt.Sprintf("1.0.%d", i), content, 0, limits, false)
		})
	}
	wg.Wait()
	ok := 0
	for i, err := range errs {
		var qe *QuotaError
		switch {
		case err == nil:
			ok++
		case errors.As(err, &qe):
			if qe.Namespace != "@acme" || qe.Used+qe.Adding <= qe.Max {
				t.Errorf("refused a publish that fits: %+v", *qe)
			}
		default:
			t.Errorf("publish: %v", err)
		}
		if free[i] != nil {
			t.Errorf("publish to the scope without a limit: %v", free[i])
		}
	}
	if ok != fit {
		t.Fatalf("%d publishes succeeded, want exactly %d", ok, fit)
	}
	want := []NamespaceUsage{
		{Namespace: "@acme", Bytes: fit * size, Files: fit},
		{Namespace: "@other", Bytes: writers * size, Files: writers},
	}
	wantNamespaceUsage(t, s, "ns-race", want...)
	if _, _, err := s.ReconcileUsage(ctx, "ns-race", t0); err != nil {
		t.Fatal(err)
	}
	wantNamespaceUsage(t, s, "ns-race", want...)
}

// testUsageNamespaceQuotaCrossNamespaceReplace: a redeploy or a promotion
// that replaces, at the same path, a file of another namespace adds its
// whole size to its own namespace; the bytes it frees are the other's.
func testUsageNamespaceQuotaCrossNamespaceReplace(t *testing.T, s Store) {
	ctx := context.Background()
	put := func(repo, name, content string, limits map[string]int64) error {
		_, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: name, Version: &HostedVersion{Version: "1.0.0"},
			Files: []HostedFile{hostedFile("shared/-/1.0.0.tgz", content)}, Redeploy: true,
			Actor: "ci", Time: t0, NamespaceMaxBytes: limits})
		return err
	}
	limits := map[string]int64{"@new": 5}
	if err := put("ns-x", "@old/pkg", "0123456789", limits); err != nil {
		t.Fatal(err)
	}
	wantNamespaceQuotaError(t, put("ns-x", "@new/pkg", "abcdefghij", limits), "ns-x", "@new", 0, 10, 5)
	wantNamespaceUsage(t, s, "ns-x", NamespaceUsage{Namespace: "@old", Bytes: 10, Files: 1})
	if err := put("ns-x", "@new/pkg", "abcde", limits); err != nil {
		t.Fatalf("a replacement that fits its namespace: %v", err)
	}
	wantNamespaceUsage(t, s, "ns-x", NamespaceUsage{Namespace: "@new", Bytes: 5, Files: 1})
	wantUsage(t, s, "ns-x", 5, 1)

	// The same through a promotion into a target that allows redeploys.
	src := publishForPromotion(t, s, "ns-x-staging", "@new/lib", "1.0.0", "ci", t0, "shared/-/lib.tgz", "abcdefghij")
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "ns-x-prod", Name: "@old/lib", Version: &HostedVersion{Version: "1.0.0"},
		Files: []HostedFile{hostedFile("shared/-/lib.tgz", "0123456789")}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	p := promotion(s, "ns-x-staging", "ns-x-prod", "@new/lib", "1.0.0", src)
	p.Redeploy, p.NamespaceMaxBytes = true, limits
	_, err := s.PromoteHosted(ctx, p)
	wantNamespaceQuotaError(t, err, "ns-x-prod", "@new", 0, 10, 5)
	wantNamespaceUsage(t, s, "ns-x-prod", NamespaceUsage{Namespace: "@old", Bytes: 10, Files: 1})
}

package meta

import (
	"context"
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The part of the usage conformance suite for ADR 0044's amendment "The
// check at the end of the transaction": a write is judged on what it adds
// net of what it frees, growth is refused while blob links are unmeasured,
// and one namespace's counter can be read alone.

// testUsageQuotaNetChange replaces the two files of a version, of 1 and 9
// bytes, by files of 9 and 1 under a limit of 10: the total passes 18 on
// the way and ends at 10.
func testUsageQuotaNetChange(t *testing.T, s Store) {
	ctx := context.Background()
	put := func(jar, pom string, maxBytes int64, limits map[string]int64) error {
		_, err := s.PutHosted(ctx, HostedPublish{Repo: "mvn-net", Name: "com.example:lib", Version: &HostedVersion{Version: "1.0"},
			Files:    []HostedFile{hostedFile("com/example/lib/1.0/lib-1.0.jar", jar), hostedFile("com/example/lib/1.0/lib-1.0.pom", pom)},
			Redeploy: true, Actor: "ci", Time: t0, MaxBytes: maxBytes, NamespaceMaxBytes: limits})
		return err
	}
	ns := map[string]int64{"com.example": 10}
	if err := put("1", "123456789", 10, ns); err != nil {
		t.Fatal(err)
	}
	if err := put("abcdefghi", "a", 10, ns); err != nil {
		t.Fatalf("a replacement that ends at the limit: %v", err)
	}
	wantUsage(t, s, "mvn-net", 10, 2)
	wantNamespaceUsage(t, s, "mvn-net", NamespaceUsage{Namespace: "com.example", Bytes: 10, Files: 2})
	// One that ends over it is refused on its net change, by the
	// repository's limit first and by the namespace's alone.
	wantQuotaError(t, put("abcdefghi", "ab", 10, ns), "mvn-net", 10, 1, 10)
	wantNamespaceQuotaError(t, put("abcdefghi", "ab", 0, ns), "mvn-net", "com.example", 10, 1, 10)
	wantUsage(t, s, "mvn-net", 10, 2)
	// Under limits lowered below the usage, a replacement that adds
	// nothing or frees bytes still works.
	low := map[string]int64{"com.example": 5}
	if err := put("abcde", "abcde", 5, low); err != nil {
		t.Fatalf("a replacement of the same total: %v", err)
	}
	if err := put("abcdefg", "a", 5, low); err != nil {
		t.Fatalf("a replacement that frees bytes: %v", err)
	}
	wantUsage(t, s, "mvn-net", 8, 2)
}

func wantUnmeasuredError(t *testing.T, err error, repo, ns string, maxBytes int64) {
	t.Helper()
	var qe *QuotaError
	if !errors.As(err, &qe) || !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("err = %v, want a *QuotaError", err)
	}
	if want := (QuotaError{Repo: repo, Namespace: ns, Max: maxBytes, Unmeasured: true}); *qe != want {
		t.Fatalf("QuotaError = %+v, want %+v", *qe, want)
	}
}

// testUsageQuotaUnmeasuredLinks: while a repository or a namespace holds
// a blob link whose size was never measured, a write under its limit that
// adds bytes is refused, however far the counted total is from the limit.
func testUsageQuotaUnmeasuredLinks(t *testing.T, s Store) {
	ctx := context.Background()
	const repo = "oci-unmeasured"
	link := func(name, content string, maxBytes int64, limits map[string]int64) error {
		return s.LinkOCIBlob(ctx, OCIBlobLink{Repo: repo, Name: name, Digest: blob.Sum([]byte(content)),
			Size: int64(len(content)), CreatedAt: t0, CreatedBy: "ci", MaxBytes: maxBytes, NamespaceMaxBytes: limits})
	}
	unknown := UnsizedBlobLink{Repo: repo, Name: "team/app", Digest: blob.Sum([]byte("unknown"))}
	// Writing the unmeasured link adds no counted bytes, so it is never
	// refused, even under a limit.
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: repo, Name: unknown.Name, Digest: unknown.Digest, CreatedAt: t0,
		CreatedBy: "import", MaxBytes: 1000}); err != nil {
		t.Fatal(err)
	}
	limits := map[string]int64{"team": 1000, "free": 1000}
	wantUnmeasuredError(t, link("free/app", "abc", 1000, nil), repo, "", 1000)
	wantUnmeasuredError(t, link("team/tools", "abc", 0, limits), repo, "team", 1000)
	if _, err := s.GetOCIBlobLink(ctx, repo, "team/tools", blob.Sum([]byte("abc"))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused link was written: %v", err)
	}
	m := ociManifest("team/app", `{"m":"unmeasured"}`)
	m.Repo = repo
	put := OCIManifestPut{Manifest: m, Refs: []OCIRef{{Kind: OCIRefBlob, Digest: unknown.Digest}}, Tag: "v1", Actor: "ci", Time: t0, MaxBytes: 1000}
	_, err := s.PutOCIManifest(ctx, put)
	wantUnmeasuredError(t, err, repo, "", 1000)
	// Another namespace's limit is not held up, and neither is a write
	// that enforces no limit.
	if err := link("free/app", "abc", 0, limits); err != nil {
		t.Fatalf("a push to a namespace without unmeasured links: %v", err)
	}
	if err := link("team/tools", "abcd", 0, nil); err != nil {
		t.Fatalf("a push without a limit: %v", err)
	}
	// Measured, the limits are checked against the real total again.
	if err := s.SetBlobLinkSize(ctx, unknown, 7); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, repo, 14, 3)
	wantQuotaError(t, link("team/tools", "xyz", 16, nil), repo, 14, 3, 16)
	wantNamespaceQuotaError(t, link("team/tools", "xyz", 0, map[string]int64{"team": 13}), repo, "team", 11, 3, 13)
	if err := link("team/tools", "xyz", 17, map[string]int64{"team": 14}); err != nil {
		t.Fatalf("a push after the link was measured: %v", err)
	}
	// The empty blob's size is known from its digest: its link is stored
	// measured and holds nothing up.
	if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: repo, Name: "team/app", Digest: blob.Sum(nil), CreatedAt: t0, CreatedBy: "ci", MaxBytes: 1000}); err != nil {
		t.Fatal(err)
	}
	if links, err := s.UnsizedBlobLinks(ctx, UnsizedBlobLink{}, 0); err != nil || len(links) != 0 {
		t.Fatalf("UnsizedBlobLinks = %+v, %v; want none", links, err)
	}
	if err := link("team/app", "z", 1000, limits); err != nil {
		t.Fatalf("a push beside the empty blob: %v", err)
	}
}

func testUsageGetNamespace(t *testing.T, s Store) {
	ctx := context.Background()
	for _, p := range [][2]string{{"@acme/a", "12345"}, {"@acme/b", "123"}, {"@other/a", "1"}, {"plain", "12"}} {
		if err := nsPublish(s, "npm-one", p[0], "1.0.0", p[1], 0, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	for ns, want := range map[string]NamespaceUsage{
		"@acme":  {Repo: "npm-one", Namespace: "@acme", Bytes: 8, Files: 2},
		"@other": {Repo: "npm-one", Namespace: "@other", Bytes: 1, Files: 1},
		"@none":  {Repo: "npm-one", Namespace: "@none"},
		"":       {Repo: "npm-one"},
	} {
		got, err := s.GetNamespaceUsage(ctx, "npm-one", ns)
		if err != nil || got != want {
			t.Errorf("GetNamespaceUsage(%q) = %+v, %v; want %+v", ns, got, err, want)
		}
	}
	if got, err := s.GetNamespaceUsage(ctx, "nowhere", "@acme"); err != nil || got != (NamespaceUsage{Repo: "nowhere", Namespace: "@acme"}) {
		t.Errorf("GetNamespaceUsage of an unknown repository = %+v, %v", got, err)
	}
}

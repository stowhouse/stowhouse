package meta

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// testInspections holds the queue of content inspection (ADR 0140) to
// what it promises: everything the inspected repositories hold that has no
// record settling it, once, and nothing else.
func testInspections(t *testing.T, s Store) {
	ctx := context.Background()
	repos := []SBOMRepo{
		{Name: "npm-hosted", Ecosystem: "npm", Content: SBOMContentHosted},
		{Name: "npm-mirror", Ecosystem: "npm", Content: SBOMContentHosted},
		{Name: "npm-proxy", Ecosystem: "npm", Content: SBOMContentCached},
		{Name: "oci", Ecosystem: "oci", Content: SBOMContentOCI},
		{Name: "oci-proxy", Ecosystem: "oci", Content: SBOMContentCachedOCI},
		{Name: "npm-all", Ecosystem: "npm", Content: "group"},
	}
	query := func(f func(*InspectionQueueQuery)) InspectionQueueQuery {
		q := InspectionQueueQuery{Repos: repos, Extractor: 2, Now: t0.Add(time.Hour), RetryBase: time.Minute, MaxAttempts: 3}
		if f != nil {
			f(&q)
		}
		return q
	}
	queue := func(q InspectionQueueQuery) []InspectionTarget {
		t.Helper()
		got, err := s.InspectionQueue(ctx, q)
		if err != nil || got == nil {
			t.Fatalf("queue = %v, %v", got, err)
		}
		slices.SortFunc(got, func(a, b InspectionTarget) int {
			return cmp.Or(cmp.Compare(a.Coordinates.String(), b.Coordinates.String()), cmp.Compare(a.Digest.String(), b.Digest.String()))
		})
		return got
	}
	if got := queue(query(nil)); len(got) != 0 {
		t.Fatalf("empty store = %+v", got)
	}

	// npm-hosted and npm-mirror both hold the left-pad tarball; npm-hosted
	// also a file of no version. A proxy's cached package is not inspected.
	for _, repo := range []string{"npm-hosted", "npm-mirror"} {
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: "left-pad",
			Version: &HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)}, Files: []HostedFile{hostedFile("left-pad/-/left-pad-1.0.0.tgz", "tarball")},
			Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "npm-proxy", Coordinates: mustCoord(t, "npm:express@4.0.0"), Filename: "pkg.tgz"},
		Digest: blob.Sum([]byte("express")), Size: 1, UpstreamURL: "https://registry.example/pkg.tgz", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	// oci holds an image, a referrer of it and a legacy signature: only the
	// image is inspected. oci-proxy cached a manifest and a blob.
	img := ociManifest("library/app", "image")
	att := ociManifest("library/app", "attached")
	att.Subject = img.Digest
	sig := ociManifest("library/app", "signature")
	hex := strings.TrimPrefix(img.Digest.String(), "sha256:")
	for _, p := range []OCIManifestPut{{Manifest: img}, {Manifest: att}, {Manifest: sig, Tag: "sha256-" + hex + ".sig"}} {
		p.Actor, p.Time = "ci", t0
		if _, err := s.PutOCIManifest(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	cached := blob.Sum([]byte("cached"))
	for d, file := range map[blob.Digest]string{cached: OCICachedManifestFilename, blob.Sum([]byte("layer")): "blob"} {
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "oci-proxy", Coordinates: mustCoord(t, "oci:library/app@"+d.String()), Filename: file},
			Digest: d, Size: 1, UpstreamURL: "https://registry.example/v2/library/app", CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}

	tarball := InspectionTarget{Repo: "npm-hosted", Content: SBOMContentHosted, Coordinates: mustCoord(t, "npm:left-pad@1.0.0"),
		Path: "left-pad/-/left-pad-1.0.0.tgz", Digest: blob.Sum([]byte("tarball"))}
	image := InspectionTarget{Repo: "oci", Content: SBOMContentOCI, Coordinates: mustCoord(t, "oci:library/app@"+img.Digest.String()), Digest: img.Digest}
	proxied := InspectionTarget{Repo: "oci-proxy", Content: SBOMContentCachedOCI, Coordinates: mustCoord(t, "oci:library/app@"+cached.String()), Digest: cached}
	all := []InspectionTarget{tarball, proxied, image}
	slices.SortFunc(all, func(a, b InspectionTarget) int {
		return cmp.Or(cmp.Compare(a.Coordinates.String(), b.Coordinates.String()), cmp.Compare(a.Digest.String(), b.Digest.String()))
	})
	if got := queue(query(nil)); !reflect.DeepEqual(got, all) {
		t.Fatalf("queue =\n%+v, want\n%+v", got, all)
	}
	if got := queue(query(func(q *InspectionQueueQuery) { q.Repos = repos[1:2] })); len(got) != 1 || got[0].Repo != "npm-mirror" {
		t.Errorf("one repository = %+v", got)
	}
	if got := queue(query(func(q *InspectionQueueQuery) { q.Repos = nil })); len(got) != 0 {
		t.Errorf("no repositories = %+v", got)
	}
	if got := queue(query(func(q *InspectionQueueQuery) { q.Limit = 2 })); len(got) != 2 {
		t.Errorf("limit 2 = %+v", got)
	}

	put := func(target InspectionTarget, state string, at time.Time) {
		t.Helper()
		const extractor = 2
		if err := s.PutInspection(ctx, Inspection{Coordinates: target.Coordinates, ArtifactDigest: target.Digest, State: state,
			Extractor: extractor, Detail: "detail of " + state, Components: 3, Secrets: 1, InspectedAt: at, Attempts: 99}); err != nil {
			t.Fatal(err)
		}
	}
	due := func(q InspectionQueueQuery, target InspectionTarget) bool {
		return slices.ContainsFunc(queue(q), func(x InspectionTarget) bool { return x.Coordinates == target.Coordinates })
	}
	// Done and skipped settle an artifact, until the extractor is newer; an
	// older replica leaves alone what a newer one inspected.
	put(tarball, InspectionDone, t0)
	put(image, InspectionSkipped, t0)
	if got := queue(query(nil)); len(got) != 1 || got[0] != proxied {
		t.Errorf("after two records = %+v, want the cached manifest", got)
	}
	if got := queue(query(func(q *InspectionQueueQuery) { q.Extractor = 3 })); len(got) != 3 {
		t.Errorf("a newer extractor = %+v, want all three", got)
	}
	if got := queue(query(func(q *InspectionQueueQuery) { q.Extractor = 1 })); len(got) != 1 {
		t.Errorf("an older extractor = %+v, want the one without a record", got)
	}

	// A failure is due again after RetryBase, twice that after the second,
	// and never after MaxAttempts.
	at := t0.Add(time.Hour)
	put(proxied, InspectionFailed, at)
	for _, tc := range []struct {
		after time.Duration
		want  bool
	}{{59 * time.Second, false}, {time.Minute, true}} {
		if got := due(query(func(q *InspectionQueueQuery) { q.Now = at.Add(tc.after) }), proxied); got != tc.want {
			t.Errorf("one failure, %s later: due %v, want %v", tc.after, got, tc.want)
		}
	}
	put(proxied, InspectionFailed, at)
	for _, tc := range []struct {
		after time.Duration
		want  bool
	}{{time.Minute, false}, {2 * time.Minute, true}} {
		if got := due(query(func(q *InspectionQueueQuery) { q.Now = at.Add(tc.after) }), proxied); got != tc.want {
			t.Errorf("two failures, %s later: due %v, want %v", tc.after, got, tc.want)
		}
	}
	put(proxied, InspectionFailed, at)
	if due(query(func(q *InspectionQueueQuery) { q.Now = at.Add(240 * time.Hour) }), proxied) {
		t.Error("due after MaxAttempts failures")
	}
	list, err := s.ListInspections(ctx, InspectionFilter{State: InspectionFailed})
	want := Inspection{Coordinates: proxied.Coordinates, ArtifactDigest: proxied.Digest, State: InspectionFailed, Extractor: 2,
		Detail: "detail of failed", Components: 3, Secrets: 1, Attempts: 3, InspectedAt: us(at)}
	if err != nil || len(list) != 1 || !reflect.DeepEqual(list[0], want) {
		t.Errorf("failed = %+v, %v; want %+v", list, err, want)
	}
	// Success ends the count.
	put(proxied, InspectionDone, at.Add(time.Minute))
	put(proxied, InspectionFailed, at.Add(2*time.Minute))
	if list, _ = s.ListInspections(ctx, InspectionFilter{}); len(list) != 3 || list[0].Attempts != 1 || list[0].Coordinates != proxied.Coordinates {
		t.Errorf("all, latest first = %+v", list)
	}
	if list, _ = s.ListInspections(ctx, InspectionFilter{Limit: 1}); len(list) != 1 {
		t.Errorf("limit 1 = %+v", list)
	}
	if list, err = s.ListInspections(ctx, InspectionFilter{State: "nope"}); err != nil || list == nil || len(list) != 0 {
		t.Errorf("unknown state = %+v, %v", list, err)
	}
	counts, err := s.CountInspections(ctx)
	if err != nil || !reflect.DeepEqual(counts, map[string]int64{InspectionDone: 1, InspectionSkipped: 1, InspectionFailed: 1}) {
		t.Errorf("counts = %v, %v", counts, err)
	}

	// A generated SBOM is replaced by the next one; SBOMs of other sources
	// and of other artifacts stay.
	sbom := func(artifact, document, source string) SBOM {
		t.Helper()
		sb := testSBOM(t, "npm:left-pad@1.0.0", artifact, document)
		sb.Source = source
		got, _, err := s.PutSBOM(ctx, sb, sbomComponents)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	old := sbom("tarball", "generated-1", SBOMSourceGenerated)
	kept := sbom("tarball", "generated-2", SBOMSourceGenerated)
	uploaded := sbom("tarball", "uploaded", SBOMSourceUpload)
	other := sbom("other", "generated-1", SBOMSourceGenerated)
	if _, err := s.PutScanResult(ctx, ScanResult{SBOMID: old.ID, Scanner: "osv", Driver: "osv", Findings: []ScanFinding{}, ScannedAt: t0}); err != nil {
		t.Fatal(err)
	}
	before, _ := s.ScanGeneration(ctx)
	n, err := s.DeleteGeneratedSBOMs(ctx, tarball.Coordinates, tarball.Digest, kept.DocumentDigest)
	if err != nil || n != 1 {
		t.Fatalf("delete = %d, %v; want 1", n, err)
	}
	if after, _ := s.ScanGeneration(ctx); after <= before {
		t.Errorf("the scan generation stayed at %d though a result went", after)
	}
	left, err := s.ListSBOMs(ctx, SBOMFilter{Coordinates: tarball.Coordinates})
	if err != nil || len(left) != 3 || left[0].ID != kept.ID || left[1].ID != uploaded.ID || left[2].ID != other.ID {
		t.Errorf("left = %+v, %v", left, err)
	}
	if _, err := s.ListSBOMComponents(ctx, old.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("components of the deleted SBOM: %v, want ErrNotFound", err)
	}
	if rs, _ := s.ListScanResults(ctx, []int64{old.ID}); len(rs) != 0 {
		t.Errorf("results of the deleted SBOM: %+v", rs)
	}
	if n, err := s.DeleteGeneratedSBOMs(ctx, tarball.Coordinates, tarball.Digest, kept.DocumentDigest); err != nil || n != 0 {
		t.Errorf("delete again = %d, %v", n, err)
	}
}

func testInspectionValidation(t *testing.T, s Store) {
	ctx := context.Background()
	good := Inspection{Coordinates: mustCoord(t, "npm:left-pad@1.0.0"), ArtifactDigest: blob.Sum([]byte("x")), State: InspectionDone,
		Extractor: 1, InspectedAt: t0}
	if err := s.PutInspection(ctx, good); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Inspection){
		"no version":   func(i *Inspection) { i.Coordinates.Version = "" },
		"no digest":    func(i *Inspection) { i.ArtifactDigest = blob.Digest{} },
		"state":        func(i *Inspection) { i.State = "pending" },
		"extractor":    func(i *Inspection) { i.Extractor = 0 },
		"long detail":  func(i *Inspection) { i.Detail = strings.Repeat("x", MaxInspectionDetailBytes+1) },
		"NUL":          func(i *Inspection) { i.Detail = "a\x00b" },
		"negative":     func(i *Inspection) { i.Secrets = -1 },
		"no time":      func(i *Inspection) { i.InspectedAt = time.Time{} },
		"invalid utf8": func(i *Inspection) { i.Detail = "\xff" },
	} {
		bad := good
		f(&bad)
		if err := s.PutInspection(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// testSecretFindings holds a secret finding (ADR 0140) to the path every
// finding takes: stored in a scan result, listed across repositories with
// what only a secret has, beside the vulnerabilities of another scanner.
func testSecretFindings(t *testing.T, s Store) {
	ctx := context.Background()
	repos := []SBOMRepo{{Name: "npm-hosted", Ecosystem: "npm", Content: SBOMContentHosted}}
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm-hosted", Name: "left-pad",
		Version: &HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)}, Files: []HostedFile{hostedFile("left-pad/-/left-pad-1.0.0.tgz", "tarball")},
		Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	sb := testSBOM(t, "npm:left-pad@1.0.0", "tarball", "generated")
	sb.Source = SBOMSourceGenerated
	stored, _, err := s.PutSBOM(ctx, sb, sbomComponents)
	if err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // G101: an excerpt, which holds no key.
	secret := ScanFinding{ID: "secret:private-key", Package: "package/id_rsa", Severity: SeverityHigh, Kind: FindingKindSecret,
		Layer: "sha256:abc", Line: 3, Excerpt: "-----BEGIN RSA PRIVATE KEY----- (body not stored)"}
	vuln := ScanFinding{ID: "CVE-2024-0001", Package: "lodash", Version: "4.17.20", Severity: SeverityCritical}
	if _, err := s.PutScanResult(ctx, ScanResult{SBOMID: stored.ID, Scanner: "stowhouse-secrets", Driver: ScanDriverSecrets,
		Findings: []ScanFinding{secret}, ScannedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutScanResult(ctx, ScanResult{SBOMID: stored.ID, Scanner: "osv", Driver: "osv", Findings: []ScanFinding{vuln}, ScannedAt: t0}); err != nil {
		t.Fatal(err)
	}
	rs, err := s.ListScanResults(ctx, []int64{stored.ID})
	if err != nil || len(rs) != 2 || !reflect.DeepEqual(rs[1].Findings, []ScanFinding{secret}) {
		t.Fatalf("results = %+v, %v", rs, err)
	}
	got, err := s.ListRepositoryFindings(ctx, RepositoryFindingFilter{Repos: repos, Scanners: []string{"osv", "stowhouse-secrets"}})
	if err != nil || len(got) != 2 {
		t.Fatalf("findings = %+v, %v", got, err)
	}
	if got[0].Finding.ID != vuln.ID || got[0].Finding.Kind != "" || got[0].Finding.Excerpt != "" {
		t.Errorf("the vulnerability = %+v", got[0].Finding)
	}
	f := got[1].Finding
	f.KnownSince, f.Aliases, f.FixedVersions = time.Time{}, nil, nil
	if !reflect.DeepEqual(f, secret) || got[1].Scanner != "stowhouse-secrets" || got[1].Path != "left-pad/-/left-pad-1.0.0.tgz" {
		t.Errorf("the secret = %+v of %+v, want %+v", f, got[1], secret)
	}
	if got, err = s.ListRepositoryFindings(ctx, RepositoryFindingFilter{Repos: repos, Scanners: []string{"stowhouse-secrets"}, Advisory: "SECRET:private-key"}); err != nil || len(got) != 1 {
		t.Errorf("by rule = %+v, %v", got, err)
	}

	for name, f := range map[string]func(*ScanFinding){
		"unknown kind":           func(f *ScanFinding) { f.Kind = "licence" },
		"excerpt without a kind": func(f *ScanFinding) { f.Kind = "" },
		"negative line":          func(f *ScanFinding) { f.Line = -1 },
		"long excerpt":           func(f *ScanFinding) { f.Excerpt = strings.Repeat("x", MaxScanIDBytes+1) },
		"NUL in the layer":       func(f *ScanFinding) { f.Layer = "sha256:\x00" },
		"invalid UTF-8 excerpt":  func(f *ScanFinding) { f.Excerpt = "\xff" },
	} {
		bad := secret
		f(&bad)
		if _, err := s.PutScanResult(ctx, ScanResult{SBOMID: stored.ID, Scanner: "stowhouse-secrets", Driver: ScanDriverSecrets,
			Findings: []ScanFinding{bad}, ScannedAt: t0}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

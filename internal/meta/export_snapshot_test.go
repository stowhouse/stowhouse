package meta

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// TestPostgresExport runs the export snapshot conformance suite against
// Postgres.
func TestPostgresExport(t *testing.T) {
	testDSN(t)
	for name, fn := range ExportConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

// seedExport writes one or more rows of every table an export snapshot
// reads, in an order unlike the snapshot's.
func seedExport(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	for _, name := range []string{"rule-b", "rule-a"} {
		if _, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: name, Spec: []byte(`{"type": "min-age"}`), Actor: "admin", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"repo-z", "repo-a"} {
		if _, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: name, Spec: []byte(`{"name": "` + name + `"}`),
			RuleRefs: []string{"rule-b", "rule-a"}, Actor: "admin", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateFederationRule(ctx, FederationRuleWrite{Name: "ci", Spec: []byte(`{"issuer": "https://ci"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	publishForPromotion(t, s, "h1", "pkg", "2.0.0", "alice", t0, "pkg/-/pkg-2.0.0.tgz", "two", "pkg/-/a.tgz", "a")
	publishForPromotion(t, s, "h1", "pkg", "1.0.0", "alice", t0, "pkg/-/pkg-1.0.0.tgz", "one")
	publishForPromotion(t, s, "h2", "other", "1.0", "bob", t0, "other/1.0/other.whl", "other")
	gen := hostedFile("dir/file.txt", "generic")
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "gen", Name: "dir/file.txt", Files: []HostedFile{gen}, Actor: "carol", Time: t0}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Attestation{
		testAttestation(t, "npm:pkg@2.0.0", "sha512:"+hexOf(64, 'b'), "bundle-2"),
		testAttestation(t, "npm:pkg@1.0.0", "sha512:"+hexOf(64, 'a'), "bundle-1"),
	} {
		if _, err := s.PutAttestation(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	for _, sb := range []SBOM{
		testSBOM(t, "npm:pkg@2.0.0", "two", "sbom-2"),
		testSBOM(t, "npm:pkg@1.0.0", "one", "sbom-1"),
	} {
		if _, _, err := s.PutSBOM(ctx, sb, sbomComponents); err != nil {
			t.Fatal(err)
		}
	}
	cfg := ociLink(t, s, "oci", "img", "config")
	child := ociManifest("img", "child-manifest")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: child, Refs: []OCIRef{{Kind: OCIRefBlob, Digest: cfg}}, Tag: "v1",
		Actor: "dave", Time: t0}); err != nil {
		t.Fatal(err)
	}
	index := ociManifest("img", "index")
	index.Subject = blob.Sum([]byte("elsewhere"))
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: index, Refs: []OCIRef{{Kind: OCIRefManifest, Digest: child.Digest}, {Kind: OCIRefBlob, Digest: cfg}},
		Actor: "dave", Time: t0}); err != nil {
		t.Fatal(err)
	}
	files, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "h1", Name: "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	var expect []HostedFile
	for _, f := range files {
		if f.Version == "1.0.0" {
			expect = append(expect, f)
		}
	}
	if _, err := s.PromoteHosted(ctx, promotion(s, "h1", "h3", "pkg", "1.0.0", expect)); err != nil {
		t.Fatal(err)
	}
	for _, d := range []Document{
		{Repo: "p1", Key: "z", ETag: "\x00\xff", FetchedAt: t0, Digest: blob.Sum([]byte("doc-z")), Size: 5},
		{Repo: "p1", Key: "a", FetchedAt: t0, Digest: blob.Sum([]byte("doc-a")), Size: 5},
		{Repo: "p1", Key: "missing", FetchedAt: t0, NotFound: true},
	} {
		if err := s.PutDocument(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"2.0", "1.0"} {
		a := Artifact{ArtifactKey: ArtifactKey{Repo: "p1", Coordinates: coord.Coordinates{Ecosystem: "pypi", Name: "lib", Version: v},
			Filename: "lib-" + v + ".tar.gz"}, Digest: blob.Sum([]byte("art-" + v)), Size: 3, CreatedAt: t0}
		if err := s.PutArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	recs := []MaliciousRecord{
		{Ecosystem: "npm", Name: "zed", ID: "MAL-2", Versions: []string{"1.0.0"}},
		{Ecosystem: "npm", Name: "evil", ID: "MAL-1", Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}}}}},
	}
	if err := s.ReplaceMalicious(ctx, "npm", recs, FeedState{Ecosystem: "npm", LastSuccess: t0, LastAttempt: t0}); err != nil {
		t.Fatal(err)
	}
}

// hexOf is n bytes of hex digit c.
func hexOf(n int, c byte) string { return strings.Repeat(string(c), n*2) }

// exported is what one snapshot yields, by iterator.
type exported struct {
	info         ExportInfo
	rules        []string
	repos        []RuntimeRepository
	federation   []string
	versions     []ExportVersion
	attestations []Attestation
	sboms        []SBOM
	components   [][]SBOMComponent
	claims       []string
	versionsRows []HostedVersion
	versionFiles [][]string
	files        []HostedFile
	tags         []HostedDistTag
	links        []OCIBlobLink
	manifests    []OCIManifest
	refs         [][]OCIRef
	ociTags      []OCITag
	promotions   []Promotion
	docs         []Document
	arts         []Artifact
	feeds        []FeedState
	malicious    []MaliciousRecord
}

func collectExport(t *testing.T, s Store, repos []string) exported {
	t.Helper()
	ctx := context.Background()
	var e exported
	err := s.ExportSnapshot(ctx, func(snap ExportSnapshot) error {
		var err error
		if e.info, err = snap.Info(ctx); err != nil {
			return err
		}
		return errors.Join(
			snap.RuntimeRules(ctx, func(r RuntimeRule) error { e.rules = append(e.rules, r.Name); return nil }),
			snap.RuntimeRepositories(ctx, func(r RuntimeRepository) error { e.repos = append(e.repos, r); return nil }),
			snap.FederationRules(ctx, func(r FederationRule) error { e.federation = append(e.federation, r.Name); return nil }),
			snap.Versions(ctx, repos, true, func(v ExportVersion) error { e.versions = append(e.versions, v); return nil }),
			snap.Attestations(ctx, func(a Attestation) error { e.attestations = append(e.attestations, a); return nil }),
			snap.SBOMs(ctx, func(sb SBOM, cs []SBOMComponent) error {
				e.sboms = append(e.sboms, sb)
				e.components = append(e.components, cs)
				return nil
			}),
			snap.HostedClaims(ctx, repos, func(c HostedClaim) error { e.claims = append(e.claims, c.Repo+"/"+c.Name); return nil }),
			snap.HostedVersions(ctx, repos, func(v HostedVersion, fs []HostedFile) error {
				e.versionsRows = append(e.versionsRows, v)
				e.versionFiles = append(e.versionFiles, paths(fs))
				return nil
			}),
			snap.HostedFiles(ctx, repos, func(f HostedFile) error { e.files = append(e.files, f); return nil }),
			snap.HostedDistTags(ctx, repos, func(t HostedDistTag) error { e.tags = append(e.tags, t); return nil }),
			snap.OCIBlobLinks(ctx, repos, func(l OCIBlobLink) error { e.links = append(e.links, l); return nil }),
			snap.OCIManifests(ctx, repos, func(m OCIManifest, refs []OCIRef) error {
				e.manifests = append(e.manifests, m)
				e.refs = append(e.refs, refs)
				return nil
			}),
			snap.OCITags(ctx, repos, func(t OCITag) error { e.ociTags = append(e.ociTags, t); return nil }),
			snap.Promotions(ctx, repos, func(p Promotion) error { e.promotions = append(e.promotions, p); return nil }),
			snap.Documents(ctx, repos, func(d Document) error { e.docs = append(e.docs, d); return nil }),
			snap.Artifacts(ctx, repos, func(a Artifact) error { e.arts = append(e.arts, a); return nil }),
			snap.FeedStates(ctx, func(f FeedState) error { e.feeds = append(e.feeds, f); return nil }),
			snap.Malicious(ctx, "npm", func(r MaliciousRecord) error { e.malicious = append(e.malicious, r); return nil }),
		)
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func testExportSnapshot(t *testing.T, s Store) {
	seedExport(t, s)
	all := collectExport(t, s, nil)
	if all.info.InstallID == "" {
		t.Error("export info has no install id")
	}
	if !slices.Equal(all.rules, []string{"rule-a", "rule-b"}) || !slices.Equal(all.federation, []string{"ci"}) {
		t.Errorf("rules %v, federation %v", all.rules, all.federation)
	}
	if len(all.repos) != 2 || all.repos[0].Name != "repo-a" || !slices.Equal(all.repos[0].RuleRefs, []string{"rule-a", "rule-b"}) {
		t.Errorf("runtime repositories %+v", all.repos)
	}
	if len(all.attestations) != 2 || all.attestations[0].Coordinates.Version != "1.0.0" || all.attestations[0].ID != 0 {
		t.Errorf("attestations %+v", all.attestations)
	}
	if len(all.sboms) != 2 || all.sboms[0].Coordinates.Version != "1.0.0" || all.sboms[0].ID != 0 ||
		!reflect.DeepEqual(all.components[0], sbomComponents) {
		t.Errorf("sboms %+v %+v", all.sboms, all.components)
	}
	if want := []string{"h1/pkg", "h2/other", "h3/pkg", "oci/img"}; !slices.Equal(all.claims, want) {
		t.Errorf("claims %v, want %v", all.claims, want)
	}
	var keys []string
	for _, v := range all.versionsRows {
		keys = append(keys, v.Repo+"/"+v.Name+"@"+v.Version)
	}
	if want := []string{"h1/pkg@1.0.0", "h1/pkg@2.0.0", "h2/other@1.0", "h3/pkg@1.0.0"}; !slices.Equal(keys, want) {
		t.Errorf("versions %v, want %v", keys, want)
	}
	if want := []string{"pkg/-/a.tgz", "pkg/-/pkg-2.0.0.tgz"}; !slices.Equal(all.versionFiles[1], want) {
		t.Errorf("files of h1 pkg 2.0.0 %v, want %v", all.versionFiles[1], want)
	}
	if v := all.versionsRows[0]; v.CreatedBy != "alice" || !v.CreatedAt.Equal(us(t0)) || !sameJSON(t, v.Metadata, []byte(`{"name": "pkg", "version": "1.0.0"}`)) {
		t.Errorf("version row %+v", v)
	}
	if len(all.files) != 1 || all.files[0].Path != "dir/file.txt" || all.files[0].Version != "" || all.files[0].Repo != "gen" {
		t.Errorf("unversioned files %+v", all.files)
	}
	if len(all.tags) != 2 || all.tags[0] != (HostedDistTag{Repo: "h1", Name: "pkg", Tag: "latest", Version: "1.0.0"}) {
		t.Errorf("dist-tags %+v", all.tags)
	}
	if len(all.links) != 1 || len(all.manifests) != 2 || len(all.ociTags) != 1 || all.ociTags[0].Tag != "v1" {
		t.Errorf("oci links %d, manifests %d, tags %+v", len(all.links), len(all.manifests), all.ociTags)
	}
	for i, m := range all.manifests {
		if i > 0 && bytes.Compare(all.manifests[i-1].Digest[:], m.Digest[:]) >= 0 {
			t.Errorf("manifests out of digest order")
		}
		if m.Digest == blob.Sum([]byte("index")) {
			if m.Subject != blob.Sum([]byte("elsewhere")) || len(all.refs[i]) != 2 || all.refs[i][0].Kind != OCIRefBlob {
				t.Errorf("index %+v refs %+v", m, all.refs[i])
			}
		}
	}
	if len(all.promotions) != 1 || all.promotions[0].To != "h3" || len(all.promotions[0].Files) != 1 || all.promotions[0].ID == 0 {
		t.Errorf("promotions %+v", all.promotions)
	}
	if len(all.docs) != 2 || all.docs[0].Key != "a" || all.docs[1].ETag != "\x00\xff" {
		t.Errorf("documents %+v", all.docs)
	}
	if len(all.arts) != 2 || all.arts[0].Coordinates.Version != "1.0" {
		t.Errorf("artifacts %+v", all.arts)
	}
	if len(all.feeds) != 1 || all.feeds[0].Records != 2 || len(all.malicious) != 2 || all.malicious[0].Name != "evil" {
		t.Errorf("osv %+v %+v", all.feeds, all.malicious)
	}
	kinds := map[string]int{}
	for _, v := range all.versions {
		kinds[v.Kind]++
	}
	if kinds[ExportVersionHosted] != 4 || kinds[ExportVersionOCI] != 2 || kinds[ExportVersionArtifact] != 2 {
		t.Errorf("versions by kind %v", kinds)
	}

	// A selection filters by repository; promotions match either side.
	h1 := collectExport(t, s, []string{"h1"})
	if len(h1.versionsRows) != 2 || len(h1.claims) != 1 || len(h1.files) != 0 || len(h1.manifests) != 0 || len(h1.docs) != 0 ||
		len(h1.promotions) != 1 || len(h1.tags) != 1 || len(h1.versions) != 2 {
		t.Errorf("h1 selection: versions %d claims %d files %d manifests %d docs %d promotions %d tags %d",
			len(h1.versionsRows), len(h1.claims), len(h1.files), len(h1.manifests), len(h1.docs), len(h1.promotions), len(h1.tags))
	}
	none := collectExport(t, s, []string{})
	if len(none.versionsRows)+len(none.claims)+len(none.docs)+len(none.promotions)+len(none.versions) != 0 {
		t.Errorf("an empty selection selected rows")
	}
	// Repository-less tables ignore the selection.
	if len(none.rules) != 2 || len(none.attestations) != 2 || len(none.feeds) != 1 {
		t.Errorf("empty selection: rules %d attestations %d feeds %d", len(none.rules), len(none.attestations), len(none.feeds))
	}
}

// testExportSnapshotStops checks that every iterator stops at its
// callback's error and returns it, and that the snapshot returns it.
func testExportSnapshotStops(t *testing.T, s Store) {
	seedExport(t, s)
	ctx := context.Background()
	stop := errors.New("stop")
	iterators := map[string]func(ExportSnapshot) error{
		"RuntimeRules": func(x ExportSnapshot) error { return x.RuntimeRules(ctx, func(RuntimeRule) error { return stop }) },
		"RuntimeRepositories": func(x ExportSnapshot) error {
			return x.RuntimeRepositories(ctx, func(RuntimeRepository) error { return stop })
		},
		"FederationRules": func(x ExportSnapshot) error {
			return x.FederationRules(ctx, func(FederationRule) error { return stop })
		},
		"VersionsHosted": func(x ExportSnapshot) error {
			return x.Versions(ctx, nil, true, func(ExportVersion) error { return stop })
		},
		"VersionsOCI": func(x ExportSnapshot) error {
			return x.Versions(ctx, []string{"oci"}, true, func(ExportVersion) error { return stop })
		},
		"VersionsArtifacts": func(x ExportSnapshot) error {
			return x.Versions(ctx, []string{"p1"}, true, func(ExportVersion) error { return stop })
		},
		"Attestations": func(x ExportSnapshot) error { return x.Attestations(ctx, func(Attestation) error { return stop }) },
		"SBOMs":        func(x ExportSnapshot) error { return x.SBOMs(ctx, func(SBOM, []SBOMComponent) error { return stop }) },
		"HostedClaims": func(x ExportSnapshot) error { return x.HostedClaims(ctx, nil, func(HostedClaim) error { return stop }) },
		"HostedVersions": func(x ExportSnapshot) error {
			return x.HostedVersions(ctx, nil, func(HostedVersion, []HostedFile) error { return stop })
		},
		"HostedFiles": func(x ExportSnapshot) error { return x.HostedFiles(ctx, nil, func(HostedFile) error { return stop }) },
		"HostedDistTags": func(x ExportSnapshot) error {
			return x.HostedDistTags(ctx, nil, func(HostedDistTag) error { return stop })
		},
		"OCIBlobLinks": func(x ExportSnapshot) error { return x.OCIBlobLinks(ctx, nil, func(OCIBlobLink) error { return stop }) },
		"OCIManifests": func(x ExportSnapshot) error {
			return x.OCIManifests(ctx, nil, func(OCIManifest, []OCIRef) error { return stop })
		},
		"OCITags":    func(x ExportSnapshot) error { return x.OCITags(ctx, nil, func(OCITag) error { return stop }) },
		"Promotions": func(x ExportSnapshot) error { return x.Promotions(ctx, nil, func(Promotion) error { return stop }) },
		"Documents":  func(x ExportSnapshot) error { return x.Documents(ctx, nil, func(Document) error { return stop }) },
		"Artifacts":  func(x ExportSnapshot) error { return x.Artifacts(ctx, nil, func(Artifact) error { return stop }) },
		"FeedStates": func(x ExportSnapshot) error { return x.FeedStates(ctx, func(FeedState) error { return stop }) },
		"Malicious": func(x ExportSnapshot) error {
			return x.Malicious(ctx, "npm", func(MaliciousRecord) error { return stop })
		},
	}
	for name, it := range iterators {
		calls := 0
		err := s.ExportSnapshot(ctx, func(x ExportSnapshot) error {
			calls++
			return it(x)
		})
		if !errors.Is(err, stop) || calls != 1 {
			t.Errorf("%s: snapshot returned %v after %d calls, want the callback's error", name, err, calls)
		}
	}
}

// testExportSnapshotIsolated checks that a write committed while a
// snapshot is open is not seen by it.
func testExportSnapshotIsolated(t *testing.T, s Store) {
	ctx := context.Background()
	if err := s.PutDocument(ctx, Document{Repo: "p1", Key: "before", FetchedAt: t0, Digest: blob.Sum([]byte("b")), Size: 1}); err != nil {
		t.Fatal(err)
	}
	var keys []string
	err := s.ExportSnapshot(ctx, func(snap ExportSnapshot) error {
		if _, err := snap.Info(ctx); err != nil {
			return err
		}
		if err := s.PutDocument(ctx, Document{Repo: "p1", Key: "after", FetchedAt: t0, Digest: blob.Sum([]byte("a")), Size: 1}); err != nil {
			return err
		}
		return snap.Documents(ctx, nil, func(d Document) error { keys = append(keys, d.Key); return nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys, []string{"before"}) {
		t.Errorf("snapshot saw %v, want only the row committed before it", keys)
	}
}

// testExportSnapshotCanceled checks that a canceled context fails the
// snapshot.
func testExportSnapshotCanceled(t *testing.T, s Store) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := s.ExportSnapshot(ctx, func(snap ExportSnapshot) error {
		_, err := snap.Info(ctx)
		return err
	})
	if err == nil {
		t.Error("snapshot with a canceled context succeeded")
	}
}

// TestExportedValidators checks the exported validators bundle readers
// call refuse what the store refuses.
func TestExportedValidators(t *testing.T) {
	for name, err := range map[string]error{
		"document":  Document{}.Validate(),
		"artifact":  Artifact{}.Validate(),
		"version":   HostedVersion{}.Validate(),
		"file":      HostedFile{}.Validate(),
		"manifest":  OCIManifest{}.Validate(),
		"malicious": MaliciousRecord{}.Validate("npm"),
		"feed":      FeedState{}.Validate(),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

package meta

import (
	"cmp"
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// testSBOMIndex ties SBOMs to the repositories that hold their bytes: a
// hosted repository's files, a proxy's cached artifacts and an oci
// repository's manifests, with filters, paging and coverage.
func testSBOMIndex(t *testing.T, s Store) {
	ctx := context.Background()
	repos := []SBOMRepo{
		{Name: "npm-hosted", Ecosystem: "npm", Content: SBOMContentHosted},
		{Name: "npm-proxy", Ecosystem: "npm", Content: SBOMContentCached},
		{Name: "oci", Ecosystem: "oci", Content: SBOMContentOCI},
		{Name: "npm-all", Ecosystem: "npm", Content: "group"},
		{Name: "npm-empty", Ecosystem: "npm", Content: SBOMContentHosted},
		{Name: "oci-proxy", Ecosystem: "oci", Content: SBOMContentCachedOCI},
	}
	if l, err := s.ListRepositorySBOMs(ctx, RepositorySBOMFilter{Repos: repos}); err != nil || l == nil || len(l) != 0 {
		t.Fatalf("empty store = %v, %v", l, err)
	}

	// npm-hosted stores left-pad 1.0.0 (two files) and 2.0.0; npm-proxy has
	// cached the same 1.0.0 tarball and express 4.0.0.
	for v, files := range map[string][]HostedFile{
		"1.0.0": {hostedFile("left-pad/-/left-pad-1.0.0.tgz", "tarball"), hostedFile("left-pad/-/extra-1.0.0.tgz", "extra")},
		"2.0.0": {hostedFile("left-pad/-/left-pad-2.0.0.tgz", "tarball two")},
	} {
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm-hosted", Name: "left-pad",
			Version: &HostedVersion{Version: v, Metadata: []byte(`{}`)}, Files: files, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	for c, content := range map[string]string{"npm:left-pad@1.0.0": "tarball", "npm:express@4.0.0": "express"} {
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "npm-proxy", Coordinates: mustCoord(t, c), Filename: "pkg.tgz"},
			Digest: blob.Sum([]byte(content)), Size: 1, UpstreamURL: "https://registry.example/pkg.tgz", CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	// oci holds an image and an artifact attached to it, which is not a
	// version of its own.
	img := ociManifest("library/app", "image")
	att := ociManifest("library/app", "attached")
	att.Subject = img.Digest
	for _, m := range []OCIManifest{img, att} {
		if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	// A legacy cosign signature has no subject: its fallback tag attaches
	// it to the image, so it is no version either. A fallback tag on the
	// manifest it names attaches nothing.
	sig := ociManifest("library/app", "signature")
	hex := strings.TrimPrefix(img.Digest.String(), "sha256:")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: sig, Tag: "sha256-" + hex + ".sig", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Tag: "sha256-" + hex, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	// oci-proxy has cached the image's manifest, another manifest and a
	// blob; only the manifests are versions.
	for content, file := range map[string]string{"image": OCICachedManifestFilename, "cached": OCICachedManifestFilename, "layer": "blob"} {
		d := blob.Sum([]byte(content))
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "oci-proxy", Coordinates: mustCoord(t, "oci:library/app@"+d.String()), Filename: file},
			Digest: d, Size: 1, UpstreamURL: "https://registry.example/v2/library/app", CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}

	put := func(c, artifact, document, format, source string) SBOM {
		t.Helper()
		sb := testSBOM(t, c, artifact, document)
		sb.Format, sb.Source = format, source
		got, _, err := s.PutSBOM(ctx, sb, sbomComponents)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	tarball := put("npm:left-pad@1.0.0", "tarball", "doc-1", SBOMFormatCycloneDX, SBOMSourceUpload)
	second := put("npm:left-pad@1.0.0", "tarball", "doc-2", SBOMFormatSPDX, SBOMSourceAttestation)
	image := put("oci:library/app@"+img.Digest.String(), "image", "doc-3", SBOMFormatSPDX, SBOMSourceReferrer)
	// SBOMs of bytes no repository holds, of another version's bytes, and
	// of an oci version that is not the manifest's digest: never listed.
	put("npm:left-pad@1.0.0", "other bytes", "doc-4", SBOMFormatSPDX, SBOMSourceUpload)
	put("npm:left-pad@2.0.0", "tarball", "doc-5", SBOMFormatSPDX, SBOMSourceUpload)
	put("oci:library/app@v1", "image", "doc-6", SBOMFormatSPDX, SBOMSourceUpload)
	put("oci:library/other@"+img.Digest.String(), "image", "doc-7", SBOMFormatSPDX, SBOMSourceUpload)

	hostedPath := "left-pad/-/left-pad-1.0.0.tgz"
	all := []RepositorySBOM{
		{SBOM: image, Repo: "oci"}, {SBOM: image, Repo: "oci-proxy"},
		{SBOM: second, Repo: "npm-hosted", Path: hostedPath}, {SBOM: second, Repo: "npm-proxy", Path: "pkg.tgz"},
		{SBOM: tarball, Repo: "npm-hosted", Path: hostedPath}, {SBOM: tarball, Repo: "npm-proxy", Path: "pkg.tgz"},
	}
	for _, tc := range []struct {
		name string
		f    RepositorySBOMFilter
		want []RepositorySBOM
	}{
		{"all", RepositorySBOMFilter{Repos: repos}, all},
		{"no repositories", RepositorySBOMFilter{}, []RepositorySBOM{}},
		{"one repository", RepositorySBOMFilter{Repos: repos[1:2]}, []RepositorySBOM{all[3], all[5]}},
		{"group only", RepositorySBOMFilter{Repos: repos[3:4]}, []RepositorySBOM{}},
		{"wrong ecosystem", RepositorySBOMFilter{Repos: []SBOMRepo{{Name: "npm-hosted", Ecosystem: "pypi", Content: SBOMContentHosted}}}, []RepositorySBOM{}},
		{"format", RepositorySBOMFilter{Repos: repos, Format: SBOMFormatSPDX}, all[:4]},
		{"source", RepositorySBOMFilter{Repos: repos, Source: SBOMSourceUpload}, all[4:]},
		{"format and source", RepositorySBOMFilter{Repos: repos, Format: SBOMFormatCycloneDX, Source: SBOMSourceReferrer}, []RepositorySBOM{}},
		{"limit", RepositorySBOMFilter{Repos: repos, Limit: 2}, all[:2]},
		{"offset", RepositorySBOMFilter{Repos: repos, Offset: 2, Limit: 2}, all[2:4]},
		{"oci proxy", RepositorySBOMFilter{Repos: repos[5:]}, all[1:2]},
		{"past the end", RepositorySBOMFilter{Repos: repos, Offset: 9}, []RepositorySBOM{}},
		{"negative offset", RepositorySBOMFilter{Repos: repos, Offset: -1, Limit: 1}, all[:1]},
	} {
		got, err := s.ListRepositorySBOMs(ctx, tc.f)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}

	type row = RepositorySBOM
	checkListSorts(t, SBOMSorts, map[ListSort]func(a, b row) int{
		SortName:       func(a, b row) int { return strings.Compare(a.Coordinates.Name, b.Coordinates.Name) },
		SortVersion:    func(a, b row) int { return strings.Compare(a.Coordinates.Version, b.Coordinates.Version) },
		SortRepository: func(a, b row) int { return strings.Compare(a.Repo, b.Repo) },
		SortCreated:    func(a, b row) int { return cmp.Compare(a.ID, b.ID) },
	}, func(by ListSort, desc bool, offset, limit int) ([]row, error) {
		return s.ListRepositorySBOMs(ctx, RepositorySBOMFilter{Repos: repos, Sort: by, Desc: desc, Offset: offset, Limit: limit})
	})

	cov, err := s.SBOMCoverage(ctx, repos)
	want := []SBOMCoverage{
		{Repo: "npm-hosted", Versions: 2, WithSBOM: 1},
		{Repo: "npm-proxy", Versions: 2, WithSBOM: 1},
		{Repo: "oci", Versions: 1, WithSBOM: 1},
		{Repo: "npm-empty"},
		{Repo: "oci-proxy", Versions: 2, WithSBOM: 1},
	}
	if err != nil || !reflect.DeepEqual(cov, want) {
		t.Errorf("coverage = %+v, %v; want %+v", cov, err, want)
	}
	if cov, err := s.SBOMCoverage(ctx, nil); err != nil || cov == nil || len(cov) != 0 {
		t.Errorf("coverage of nothing = %v, %v", cov, err)
	}
}

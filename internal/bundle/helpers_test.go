package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1" //nolint:gosec // npm and the hosted store keep SHA-1 beside SHA-256.
	"crypto/sha512"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 11, 27, 10, 0, 0, 123456000, time.UTC)

// source is a populated installation to export from.
type source struct {
	t     testing.TB
	store *testutil.Store
	blobs *blob.FS
	dir   string
	repos []config.Repository
	key   ed25519.PrivateKey
	pub   ed25519.PublicKey
}

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// newSource returns an empty source with the file's repositories.
func newSource(t testing.TB) *source {
	t.Helper()
	store := testutil.NewStore()
	dir := t.TempDir()
	fsys, err := blob.NewFS(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fsys, store)
	pub, priv := newKey(t)
	return &source{t: t, store: store, blobs: fsys, dir: dir, key: priv, pub: pub, repos: []config.Repository{
		{Name: "npm-internal", Format: config.FormatNPM, Type: config.TypeHosted},
		{Name: "npm-prod", Format: config.FormatNPM, Type: config.TypeHosted},
		{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted},
		{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted},
		{Name: "npm-proxy", Format: config.FormatNPM, Type: config.TypeProxy},
		{Name: "npm-all", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm-internal", "npm-proxy"}}},
	}}
}

// put stores content and returns its digest and pin.
func (s *source) put(content string) (blob.Digest, blob.PinID) {
	s.t.Helper()
	info, err := s.blobs.Put(s.t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		s.t.Fatal(err)
	}
	return info.Digest, info.Pin
}

// file returns a hosted file at path holding content, stored.
func (s *source) file(path, content string) meta.HostedFile {
	d, pin := s.put(content)
	s1 := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	s512 := sha512.Sum512([]byte(content))
	return meta.HostedFile{Path: path, Digest: d, Size: int64(len(content)), ContentType: "application/octet-stream",
		SHA1: s1[:], SHA512: s512[:], Pin: pin}
}

// publish publishes version of name in repo with one file.
func (s *source) publish(repo, name, version string) []meta.HostedFile {
	s.t.Helper()
	f := s.file(name+"/-/"+name+"-"+version+".tgz", repo+name+version)
	_, err := s.store.PutHosted(s.t.Context(), meta.HostedPublish{Repo: repo, Name: name,
		Version:  &meta.HostedVersion{Version: version, Metadata: []byte(`{"name":"` + name + `","version":"` + version + `"}`)},
		Files:    []meta.HostedFile{f},
		DistTags: map[string]string{"latest": version},
		Claim:    true, Redeploy: true, Actor: "alice", Time: t0})
	if err != nil {
		s.t.Fatal(err)
	}
	f.Repo, f.Name, f.Version, f.Pin = repo, name, version, 0
	return []meta.HostedFile{f}
}

func (s *source) attest(c coord.Coordinates, content string) {
	s.t.Helper()
	d, pin := s.put(content)
	_, err := s.store.PutAttestation(s.t.Context(), meta.Attestation{Coordinates: c,
		ArtifactDigest: "sha256:" + blob.Sum([]byte(c.String())).Hex(), PredicateType: "https://slsa.dev/provenance/v1",
		BundleDigest: d, BundleSize: int64(len(content)), Pin: pin, Source: "upload",
		Result: []byte(`{"ok":true}`), TrustedRootID: "root-1", VerifiedAt: t0, Verified: true, CreatedAt: t0})
	if err != nil {
		s.t.Fatal(err)
	}
}

// sbom stores an SBOM document for c with two components.
func (s *source) sbom(c coord.Coordinates, doc string) {
	s.t.Helper()
	d, pin := s.put(doc)
	comps := []meta.SBOMComponent{{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0", Licences: []string{"WTFPL"}}, {Name: "bare"}}
	if _, _, err := s.store.PutSBOM(s.t.Context(), meta.SBOM{Coordinates: c, ArtifactDigest: blob.Sum([]byte(c.String())),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", Tool: "syft", DocumentDigest: d, DocumentSize: int64(len(doc)), Pin: pin,
		Components: len(comps), Source: meta.SBOMSourceUpload, CreatedAt: t0, CreatedBy: "ci"}, comps); err != nil {
		s.t.Fatal(err)
	}
}

// seed fills the source with rows of every kind.
func (s *source) seed() {
	t, ctx := s.t, s.t.Context()
	if _, err := s.store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "young", Spec: []byte(`{"type":"min-age","min_age":"72h"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm-runtime",
		Spec:     []byte(`{"name":"npm-runtime","format":"npm","type":"hosted","policy":["young"]}`),
		RuleRefs: []string{"young"}, Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateFederationRule(ctx, meta.FederationRuleWrite{Name: "ci", Spec: []byte(`{"issuer":"https://ci.example"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	src := s.publish("npm-internal", "pkg", "1.0.0")
	s.publish("npm-internal", "pkg", "2.0.0")
	s.publish("npm-runtime", "rt", "0.1.0")
	gen := s.file("docs/readme.txt", "generic file")
	if _, err := s.store.PutHosted(ctx, meta.HostedPublish{Repo: "files", Name: gen.Path, Files: []meta.HostedFile{gen}, Actor: "carol", Time: t0, Claim: true}); err != nil {
		t.Fatal(err)
	}
	s.attest(coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"}, "bundle for pkg")
	s.attest(coord.Coordinates{Ecosystem: "npm", Name: "unrelated", Version: "9.9.9"}, "bundle for unrelated")
	s.sbom(coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"}, `{"bomFormat":"CycloneDX"}`)
	s.sbom(coord.Coordinates{Ecosystem: "npm", Name: "unrelated", Version: "9.9.9"}, `{"bomFormat":"CycloneDX","x":1}`)

	// An image: config and layer, a manifest, an index listing it, a
	// tag, and a referrer whose subject is the manifest.
	for _, c := range []string{"config", "layer"} {
		d, pin := s.put(c)
		if err := s.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: "images", Name: "app", Digest: d, CreatedAt: t0, CreatedBy: "dave", Pin: pin}); err != nil {
			t.Fatal(err)
		}
	}
	manifest := s.ociPut("app", "manifest-body", meta.OCIRef{Kind: meta.OCIRefBlob, Digest: blob.Sum([]byte("config"))},
		meta.OCIRef{Kind: meta.OCIRefBlob, Digest: blob.Sum([]byte("layer"))})
	index := s.ociPut("app", "index-body", meta.OCIRef{Kind: meta.OCIRefManifest, Digest: manifest})
	s.ociTag("app", "v1", index)
	ref := s.ociManifest("app", "referrer-body")
	ref.Subject, ref.ArtifactType, ref.Annotations = manifest, "application/vnd.dev.sigstore.bundle.v0.3+json", `{"a":"b"}`
	d, pin := s.put("referrer-body")
	if _, err := s.store.PutOCIManifest(ctx, meta.OCIManifestPut{Manifest: ref, Refs: []meta.OCIRef{{Kind: meta.OCIRefBlob, Digest: blob.Sum([]byte("config"))}},
		Actor: "dave", Time: t0, Pin: pin}); err != nil || d != ref.Digest {
		t.Fatal(err)
	}

	v, err := s.store.GetHostedVersion(ctx, "npm-internal", "pkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.PromoteHosted(ctx, meta.HostedPromotion{From: "npm-internal", To: "npm-prod", Name: "pkg", Version: "1.0.0",
		Expect: src, ExpectVersion: v, Claim: true, Actor: "promoter", Time: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	dd, dpin := s.put(`{"name":"left-pad"}`)
	for _, doc := range []meta.Document{
		{Repo: "npm-proxy", Key: "/left-pad", ETag: "\"abc\"", ContentType: "application/json", FetchedAt: t0, Digest: dd, Size: 19, Pin: dpin},
		{Repo: "npm-proxy", Key: "/absent", FetchedAt: t0, NotFound: true},
	} {
		if err := s.store.PutDocument(ctx, doc); err != nil {
			t.Fatal(err)
		}
	}
	ad, apin := s.put("left-pad tarball")
	if err := s.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm-proxy",
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}, Filename: "left-pad-1.3.0.tgz"},
		Digest: ad, Size: 16, UpstreamURL: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", CreatedAt: t0, Pin: apin}); err != nil {
		t.Fatal(err)
	}
	s.attest(coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}, "bundle for left-pad")
	if err := s.store.ReplaceMalicious(ctx, "npm", []meta.MaliciousRecord{
		{Ecosystem: "npm", Name: "evil", ID: "MAL-1", Versions: []string{"1.0.0"}, Modified: t0},
		{Ecosystem: "npm", Name: "worse", ID: "MAL-2", Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}}}}},
	}, meta.FeedState{Ecosystem: "npm", ETag: "e", LastAttempt: t0, LastSuccess: t0}); err != nil {
		t.Fatal(err)
	}
}

func (s *source) ociManifest(name, body string) meta.OCIManifest {
	return meta.OCIManifest{Repo: "images", Name: name, Digest: blob.Sum([]byte(body)),
		MediaType: "application/vnd.oci.image.manifest.v1+json", Size: int64(len(body))}
}

// ociPut stores a manifest of body with refs.
func (s *source) ociPut(name, body string, refs ...meta.OCIRef) blob.Digest {
	s.t.Helper()
	m := s.ociManifest(name, body)
	_, pin := s.put(body)
	if _, err := s.store.PutOCIManifest(s.t.Context(), meta.OCIManifestPut{Manifest: m, Refs: refs, Actor: "dave", Time: t0, Pin: pin}); err != nil {
		s.t.Fatal(err)
	}
	return m.Digest
}

func (s *source) ociTag(name, tag string, d blob.Digest) {
	s.t.Helper()
	if _, err := s.store.PutOCIManifest(s.t.Context(), meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: "images", Name: name, Digest: d,
		MediaType: "application/vnd.oci.image.index.v1+json"}, Tag: tag, Actor: "dave", Time: t0}); err != nil {
		s.t.Fatal(err)
	}
}

// opts returns export options over the source, signed by its key, with
// a fixed clock and id so exports are reproducible.
func (s *source) opts() ExportOptions {
	return ExportOptions{Store: s.store, Blobs: s.blobs, Repositories: s.repos, Signers: []ed25519.PrivateKey{s.key},
		Version: "test", now: func() time.Time { return t0 }, newID: func() string { return "00000000-0000-4000-8000-000000000000" }}
}

// export writes a bundle with opts.
func (s *source) export(opts ExportOptions) ([]byte, *ExportReport) {
	s.t.Helper()
	var buf bytes.Buffer
	rep, err := Export(s.t.Context(), &buf, opts)
	if err != nil {
		s.t.Fatalf("export: %v", err)
	}
	return buf.Bytes(), rep
}

// blobFile returns the FS path of d.
func (s *source) blobFile(d blob.Digest) string {
	s.t.Helper()
	var found string
	_ = filepath.WalkDir(s.dir, func(p string, e fs.DirEntry, _ error) error {
		if e != nil && !e.IsDir() && e.Name() == d.Hex() {
			found = p
		}
		return nil
	})
	if found == "" {
		s.t.Fatalf("blob %s not on disk", d)
	}
	return found
}

func (s *source) verify(b []byte) (*VerifyReport, error) {
	return Verify(context.Background(), bytes.NewReader(b), VerifyOptions{TrustedKeys: []ed25519.PublicKey{s.pub}})
}

// entry is one tar entry, read whole.
type entry struct {
	hdr  tar.Header
	data []byte
}

func readEntries(t testing.TB, b []byte) []entry {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(b))
	var out []entry
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, entry{hdr: *h, data: data})
	}
}

func writeEntries(t testing.TB, es []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range es {
		h := e.hdr
		h.Size = int64(len(e.data))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// decodeAll returns every record in a bundle's parts, by kind.
func decodeAll(t *testing.T, b []byte) map[string][]record.Record {
	t.Helper()
	out := map[string][]record.Record{}
	for _, e := range readEntries(t, b) {
		if !strings.HasPrefix(e.hdr.Name, recordsDir) {
			continue
		}
		for line := range bytes.SplitSeq(bytes.TrimSuffix(e.data, []byte("\n")), []byte("\n")) {
			l, err := record.Decode(line, record.OpPut)
			if err != nil {
				t.Fatalf("%s: %v", e.hdr.Name, err)
			}
			out[l.Kind] = append(out[l.Kind], l.Rec)
		}
	}
	return out
}

// mustRead reads a file.
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // A test path.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// jsonUnmarshal decodes b into v.
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func jsonMarshalIndent(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return append(b, '\n'), err
}

// MarshalPrivateKey encodes key as PKCS#8 PEM, as openssl writes it.
func MarshalPrivateKey(t testing.TB, key ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// MarshalPublicKey encodes pub as PKIX PEM, as openssl writes it.
func MarshalPublicKey(pub ed25519.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// upstreamSBOM stores an SBOM document for c as one its upstream sent.
func upstreamSBOM(t testing.TB, store meta.SBOMs, blobs blob.Store, c coord.Coordinates, doc string) {
	t.Helper()
	info, err := blobs.Put(t.Context(), strings.NewReader(doc), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.PutSBOM(t.Context(), meta.SBOM{Coordinates: c, ArtifactDigest: blob.Sum([]byte(c.String())),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6", DocumentDigest: info.Digest, DocumentSize: info.Size, Pin: info.Pin,
		Source: meta.SBOMSourceUpstream, CreatedAt: t0, CreatedBy: "upstream"}, nil); err != nil {
		t.Fatal(err)
	}
}

package bundle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// Group expansion (ADR 0039, amendment of #167).

func TestExportExpandsGroups(t *testing.T) {
	s := newSource(t)
	s.seed()
	if _, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "rt-group",
		Spec: []byte(`{"name":"rt-group","format":"npm","type":"group","group":{"members":["npm-internal"]}}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	opts := s.opts()
	opts.IncludeCache = true
	// A group, one of its members and another group naming it: each
	// member once, in the manifest as in the records.
	opts.Repos = []string{"npm-all", "npm-internal", "rt-group"}
	b, rep := s.export(opts)
	if _, err := s.verify(b); err != nil {
		t.Fatal(err)
	}
	if want := []string{"npm-internal", "npm-proxy"}; !slices.Equal(rep.Manifest.Selection.Repos, want) {
		t.Errorf("selection %v, want %v", rep.Manifest.Selection.Repos, want)
	}
	if !slices.Equal(rep.Expanded["npm-all"], []string{"npm-internal", "npm-proxy"}) || !slices.Equal(rep.Expanded["rt-group"], []string{"npm-internal"}) {
		t.Errorf("expanded %v", rep.Expanded)
	}
	recs := decodeAll(t, b)
	if len(recs[record.KindHostedVersion]) != 2 || len(recs[record.KindDocument]) != 1 || len(recs[record.KindArtifact]) != 1 {
		t.Errorf("%d versions, %d documents, %d artifacts: the members' content", len(recs[record.KindHostedVersion]),
			len(recs[record.KindDocument]), len(recs[record.KindArtifact]))
	}
	for _, k := range []string{record.KindOCIManifest, record.KindHostedFile} {
		if len(recs[k]) != 0 {
			t.Errorf("%d %s records of repositories no group names", len(recs[k]), k)
		}
	}
	// Naming a group's members is the same bundle.
	opts.Repos = []string{"npm-internal", "npm-proxy"}
	if c, _ := s.export(opts); !bytes.Equal(c, b) {
		t.Error("naming the members gives another bundle than naming the group")
	}
}

// Renaming on import (--map).

func TestImportMapRenamesRepositories(t *testing.T) {
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.Repos = []string{"npm-internal"}
	b, _ := s.export(opts)
	// The bundle also carries the promotion of npm-internal to npm-prod,
	// which names both: swapping the two renames it consistently.
	tg := newTarget(t, importConfig(t, nil, nil))
	iopts := tg.opts(s.pub)
	iopts.Map = map[string]string{"npm-internal": "npm-prod", "npm-prod": "npm-internal"}
	iopts.SkipPublishPolicy = true
	rep, err := tg.importBytes(b, iopts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[record.KindHostedVersion].Written != 2 {
		t.Errorf("counts %+v", rep.Counts[record.KindHostedVersion])
	}
	if vs, _ := tg.store.ListHostedVersions(t.Context(), "npm-prod", "pkg"); len(vs) != 2 {
		t.Errorf("%d versions of pkg in npm-prod, want 2", len(vs))
	}
	if vs, _ := tg.store.ListHostedVersions(t.Context(), "npm-internal", "pkg"); len(vs) != 0 {
		t.Errorf("%d versions of pkg in npm-internal, the repository the bundle named", len(vs))
	}
	tags, err := tg.store.GetHostedDistTags(t.Context(), "npm-prod", "pkg")
	if err != nil || tags["latest"] != "2.0.0" {
		t.Errorf("dist tags %v, %v", tags, err)
	}
	// The run records the renaming, so a resume with another is a new run,
	// and a replication seed can tell.
	runs, err := tg.store.ListBundleImports(t.Context(), rep.BundleID, 1)
	if err != nil || len(runs) != 1 {
		t.Fatal(runs, err)
	}
	if m, err := RunRenames(runs[0]); err != nil || m["npm-internal"] != "npm-prod" || len(m) != 2 {
		t.Errorf("run renames %v, %v", m, err)
	}
}

func TestImportMapRefusals(t *testing.T) {
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.Repos = []string{"npm-internal"}
	b, _ := s.export(opts)
	full := fullExport(s)
	for name, tc := range map[string]struct {
		bundle []byte
		m      map[string]string
		want   string
	}{
		"destination missing": {b, map[string]string{"npm-internal": "nowhere"}, `"nowhere" (the bundle's "npm-internal", mapped to it)`},
		"source absent":       {b, map[string]string{"images": "npm-prod"}, "holds no records for"},
		"wrong format":        {b, map[string]string{"npm-internal": "files"}, "format"},
		"same destination":    {b, map[string]string{"npm-internal": "npm-prod", "files": "npm-prod"}, "each destination takes one source"},
		"promotion to itself": {b, map[string]string{"npm-internal": "npm-prod"}, "from and to the same repository"},
		"to itself":           {b, map[string]string{"npm-internal": "npm-internal"}, "to itself"},
		"empty":               {b, map[string]string{"npm-internal": ""}, "needs a source and a destination"},
		"configuration":       {full, map[string]string{"npm-internal": "npm-prod"}, "cannot be renamed"},
	} {
		t.Run(name, func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			iopts := tg.opts(s.pub)
			iopts.Map, iopts.SkipPublishPolicy = tc.m, true
			_, err := tg.importBytes(tc.bundle, iopts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
			if vs, _ := tg.store.ListHostedVersions(t.Context(), "npm-prod", "pkg"); len(vs) != 0 {
				t.Errorf("a refused import wrote %d versions", len(vs))
			}
		})
	}
}

// Incremental bundles.

// incrementalSource returns a seeded source, its full bundle (bundle id
// "base") and a base read from it.
func incrementalSource(t *testing.T) (*source, []byte, *Base) {
	t.Helper()
	s := newSource(t)
	s.seed()
	opts := s.iopts()
	opts.newID = func() string { return "base" }
	base, _ := s.export(opts)
	b, err := ReadBase(t.Context(), bytes.NewReader(base))
	if err != nil {
		t.Fatal(err)
	}
	return s, base, b
}

// change publishes a new version and tags the image, on top of seed.
func (s *source) change() {
	s.t.Helper()
	s.publish("npm-internal", "pkg", "3.0.0")
	d := blob.Sum([]byte("index-body"))
	s.ociTag("app", "v2", d)
}

// iopts selects the repositories a target built by importConfig has.
func (s *source) iopts() ExportOptions {
	o := s.opts()
	o.Repos = []string{"files", "images", "npm-internal", "npm-prod", "npm-proxy"}
	return o
}

func (s *source) incremental(base *Base) ([]byte, *ExportReport) {
	s.t.Helper()
	opts := s.iopts()
	opts.Since = []*Base{base}
	opts.newID = func() string { return "increment" }
	return s.export(opts)
}

func TestIncrementalExportCarriesOnlyChanges(t *testing.T) {
	s, full, base := incrementalSource(t)
	if base.ID != "base" || len(base.lines) == 0 || len(base.blobs) == 0 {
		t.Fatalf("base %+v", base)
	}
	// Nothing changed: no records, no blobs.
	b, rep := s.incremental(base)
	if _, err := s.verify(b); err != nil {
		t.Fatalf("empty increment: %v", err)
	}
	if len(rep.Manifest.Records) != 0 || rep.Manifest.Blobs.Count != 0 || rep.Unchanged == 0 ||
		rep.Manifest.Incremental == nil || rep.Manifest.Incremental.Since != "base" || len(rep.Manifest.Incremental.ExpectedBlobs) != 0 {
		t.Errorf("an increment of nothing: %+v unchanged %d", rep.Manifest, rep.Unchanged)
	}

	s.change()
	b, rep = s.incremental(base)
	if _, err := s.verify(b); err != nil {
		t.Fatalf("increment: %v", err)
	}
	if len(b) >= len(full) {
		t.Errorf("increment of %d bytes is not smaller than the %d of the full bundle", len(b), len(full))
	}
	recs := decodeAll(t, b)
	if len(recs[record.KindHostedVersion]) != 1 || recs[record.KindHostedVersion][0].(*record.HostedVersion).Version != "3.0.0" {
		t.Errorf("hosted versions %v", recs[record.KindHostedVersion])
	}
	if len(recs[record.KindHostedDistTag]) != 1 {
		t.Errorf("dist tags %d: the moved latest", len(recs[record.KindHostedDistTag]))
	}
	// An image with a changed tag is carried whole: its reader checks
	// the manifests, links and tags against each other.
	if len(recs[record.KindOCIManifest]) != 3 || len(recs[record.KindOCITag]) != 2 || len(recs[record.KindOCIBlobLink]) != 2 {
		t.Errorf("image: %d manifests, %d tags, %d links", len(recs[record.KindOCIManifest]), len(recs[record.KindOCITag]), len(recs[record.KindOCIBlobLink]))
	}
	for _, k := range []string{record.KindRuntimeRule, record.KindAttestation, record.KindSBOM, record.KindHostedName, record.KindHostedFile, record.KindPromotion} {
		if len(recs[k]) != 0 {
			t.Errorf("%d unchanged %s records carried", len(recs[k]), k)
		}
	}
	inc := rep.Manifest.Incremental
	if inc == nil || inc.Since != "base" || len(inc.ExpectedBlobs) == 0 {
		t.Fatalf("incremental %+v", inc)
	}
	carried := map[blob.Digest]bool{}
	for _, e := range readEntries(t, b) {
		if d, ok := strings.CutPrefix(e.hdr.Name, blobsDir); ok {
			bd, _ := blob.ParseHex(d)
			carried[bd] = true
		}
	}
	for _, d := range inc.ExpectedBlobs {
		if carried[d] || !base.blobs[d] {
			t.Errorf("expected blob %s is carried (%t) or not the base's (%t)", d, carried[d], base.blobs[d])
		}
	}
	if !carried[blob.Sum([]byte("npm-internalpkg3.0.0"))] || len(carried) != 1 {
		t.Errorf("carried blobs %v: want the new tarball only", carried)
	}
	if !slices.IsSortedFunc(inc.ExpectedBlobs, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) }) {
		t.Error("expected blobs are not sorted")
	}
}

func TestIncrementalExportRefusals(t *testing.T) {
	s, _, base := incrementalSource(t)
	other := *base
	other.InstallID = "someone-else"
	opts := s.iopts()
	opts.Since = []*Base{&other}
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), "not this one") {
		t.Errorf("a base of another installation: %v", err)
	}
	// Bases of two installations cannot be merged.
	opts.Since = []*Base{base, &other}
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), "different installations") {
		t.Errorf("bases of two installations: %v", err)
	}
	for name, f := range map[string]func(b []byte) []byte{
		"truncated": func(b []byte) []byte { return b[:len(b)/2] },
		"no manifest": func(b []byte) []byte {
			es := readEntries(t, b)
			return writeEntries(t, es[:len(es)-2])
		},
		"changed part": func(b []byte) []byte {
			es := readEntries(t, b)
			i := index(t, es, `^records/hosted_version/`)
			es[i].data = bytes.Replace(es[i].data, []byte("pkg"), []byte("pkk"), 1)
			return writeEntries(t, es)
		},
	} {
		full, _ := s.export(s.iopts())
		if _, err := ReadBase(t.Context(), bytes.NewReader(f(full))); err == nil {
			t.Errorf("%s: ReadBase accepted it", name)
		}
	}
}

func TestIncrementalChain(t *testing.T) {
	s, _, base := incrementalSource(t)
	s.change()
	_, rep1 := s.incremental(base)
	opts := s.iopts()
	opts.Since = []*Base{base}
	opts.newID = func() string { return "increment" }
	var buf bytes.Buffer
	if _, err := Export(t.Context(), &buf, opts); err != nil {
		t.Fatal(err)
	}
	inc1, err := ReadBase(t.Context(), bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	// An increment knows the blobs it carries and those it expects, not
	// the whole chain's.
	if want := int(rep1.Manifest.Blobs.Count) + len(rep1.Manifest.Incremental.ExpectedBlobs); inc1.ID != "increment" || len(inc1.blobs) != want {
		t.Errorf("the base made of an increment knows %d blobs, want %d", len(inc1.blobs), want)
	}
	// Against both, the second increment carries what changed since the first.
	s.publish("npm-internal", "pkg", "4.0.0")
	opts.Since = []*Base{base, inc1}
	opts.newID = func() string { return "increment-2" }
	b, rep := s.export(opts)
	if _, err := s.verify(b); err != nil {
		t.Fatal(err)
	}
	if rep.Manifest.Incremental.Since != "increment" || len(decodeAll(t, b)[record.KindHostedVersion]) != 1 {
		t.Errorf("second increment %+v", rep.Manifest.Incremental)
	}
	// Against the later one alone it would carry what it does not know:
	// still correct, only larger.
	opts.Since = []*Base{inc1}
	b2, _ := s.export(opts)
	if len(b2) <= len(b) {
		t.Errorf("an increment on a partial base (%d bytes) is not larger than on the whole chain (%d)", len(b2), len(b))
	}
}

func TestIncrementalImport(t *testing.T) {
	s, full, base := incrementalSource(t)
	s.change()
	inc, _ := s.incremental(base)

	// A target without the base lacks the blobs the increment leaves out.
	empty := newTarget(t, importConfig(t, nil, nil))
	eopts := empty.opts(s.pub)
	eopts.SkipPublishPolicy, eopts.ImportConfig = true, false
	_, err := empty.importBytes(inc, eopts)
	if !errors.Is(err, ErrPreflight) || !strings.Contains(err.Error(), `builds on bundle "base"`) || !strings.Contains(err.Error(), "import the earlier bundle first") {
		t.Fatalf("increment into an empty target: %v", err)
	}
	if vs, _ := empty.store.ListHostedVersions(t.Context(), "npm-internal", "pkg"); len(vs) != 0 {
		t.Errorf("a refused increment wrote %d versions", len(vs))
	}

	tg := newTarget(t, importConfig(t, nil, nil))
	topts := tg.opts(s.pub)
	topts.SkipPublishPolicy, topts.ImportConfig = true, false
	if _, err := tg.importBytes(full, topts); err != nil {
		t.Fatal(err)
	}
	// The moved dist tag differs from the target's: the default refuses
	// it, replace applies it.
	if _, err := tg.importBytes(inc, topts); err == nil || !strings.Contains(err.Error(), "differs from the target") {
		t.Errorf("a changed record under fail: %v", err)
	}
	topts.OnConflict = ConflictReplace
	rep, err := tg.importBytes(inc, topts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Since != "base" || !rep.BaseImported {
		t.Errorf("report: since %q, base imported %t", rep.Since, rep.BaseImported)
	}
	// The increment's one blob was copied (by the refused run, which
	// stores blobs before it judges the records), and nothing else.
	if ok, err := tg.blobs.Exists(t.Context(), blob.Sum([]byte("npm-internalpkg3.0.0"))); err != nil || !ok {
		t.Errorf("the increment's tarball is not in the target: %t, %v", ok, err)
	}
	if rep.BlobsWritten+rep.BlobsPresent != 6 {
		t.Errorf("the increment touched %d blobs, want its one and the five it expects", rep.BlobsWritten+rep.BlobsPresent)
	}
	if tags, _ := tg.store.GetHostedDistTags(t.Context(), "npm-internal", "pkg"); tags["latest"] != "3.0.0" {
		t.Errorf("dist tags %v", tags)
	}
	// The target now holds what the source does.
	src, _ := s.export(s.iopts())
	dst, _ := exportTarget(t, tg, s)
	if !sameRecords(t, src, dst) {
		t.Error("the target's export differs from the source's after the increment")
	}
}

// exportTarget exports everything the target holds, as the source would.
func exportTarget(t *testing.T, tg *target, s *source) ([]byte, *ExportReport) {
	t.Helper()
	opts := s.iopts()
	opts.Store, opts.Blobs = tg.store, tg.blobs
	var buf bytes.Buffer
	rep, err := Export(t.Context(), &buf, opts)
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), rep
}

func sameRecords(t *testing.T, a, b []byte) bool {
	t.Helper()
	ra, rb := decodeAll(t, a), decodeAll(t, b)
	for _, k := range record.Kinds {
		if len(ra[k.Name]) != len(rb[k.Name]) {
			t.Logf("%s: %d against %d records", k.Name, len(ra[k.Name]), len(rb[k.Name]))
			return false
		}
	}
	return true
}

func TestIncrementalVerifyIsExact(t *testing.T) {
	s, _, base := incrementalSource(t)
	s.change()
	inc, rep := s.incremental(base)
	expected := rep.Manifest.Incremental.ExpectedBlobs
	carried := blob.Sum([]byte("npm-internalpkg3.0.0"))
	for name, tc := range map[string]struct {
		edit func(m *Manifest)
		want string
	}{
		"unreferenced": {func(m *Manifest) {
			m.Incremental.ExpectedBlobs = append(slices.Clone(expected), blob.Sum([]byte("nobody"))) //nolint:gocritic // A test edit.
			slices.SortFunc(m.Incremental.ExpectedBlobs, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
		}, "no record references"},
		"carried": {func(m *Manifest) {
			m.Incremental.ExpectedBlobs = append(slices.Clone(expected), carried)
			slices.SortFunc(m.Incremental.ExpectedBlobs, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
		}, "also carries"},
		"one fewer": {func(m *Manifest) { m.Incremental.ExpectedBlobs = expected[1:] }, "missing from the bundle"},
		"unsorted": {func(m *Manifest) {
			m.Incremental.ExpectedBlobs = slices.Clone(expected)
			slices.Reverse(m.Incremental.ExpectedBlobs)
		}, "ascending"},
		"no base": {func(m *Manifest) { m.Incremental.Since = "" }, "base bundle id"},
	} {
		t.Run(name, func(t *testing.T) {
			es := setManifest(t, readEntries(t, inc), s.key, tc.edit)
			if _, err := s.verify(writeEntries(t, es)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%v, want %q", err, tc.want)
			}
		})
	}
	// The same bundle presented as a complete one is refused: strip the
	// incremental section.
	es := setManifest(t, readEntries(t, inc), s.key, func(m *Manifest) { m.Incremental = nil })
	if _, err := s.verify(writeEntries(t, es)); err == nil || !strings.Contains(err.Error(), "missing from the bundle") {
		t.Errorf("an increment without its declaration: %v", err)
	}
}

// Keyless signatures.

type keyless struct {
	fake  *fakesigstore.Sigstore
	id    fakesigstore.Identity
	trust *SigstoreTrust
}

func newKeyless(t *testing.T) *keyless {
	t.Helper()
	fake, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := fake.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	root, err := sigstore.ParseTrustedRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	id := fakesigstore.GitHubRun("acme/mirror", ".github/workflows/export.yml", "refs/heads/main")
	return &keyless{fake: fake, id: id, trust: &SigstoreTrust{Verifier: sigstore.NewVerifier(root),
		Policy: sigstore.Policy{Identities: []sigstore.Identity{{Issuer: id.Issuer, Subject: id.Subject}}}}}
}

func (k *keyless) signer(id fakesigstore.Identity) KeylessSigner {
	return func(_ context.Context, manifest []byte) ([]byte, error) {
		return k.fake.SignBlob(id, manifest, fakesigstore.Options{})
	}
}

func TestKeylessSignature(t *testing.T) {
	s := newSource(t)
	s.seed()
	k := newKeyless(t)

	opts := s.opts()
	opts.Signers, opts.Keyless = nil, k.signer(k.id)
	b, rep := s.export(opts)
	if !rep.Keyless || len(rep.KeyIDs) != 0 {
		t.Errorf("report %+v", rep)
	}
	sigs := readEntries(t, b)
	sig, err := ParseSignatures(sigs[len(sigs)-1].data)
	if err != nil || len(sig.Signatures) != 1 || sig.Signatures[0].Alg != AlgSigstore || sig.Signatures[0].KeyID != "" {
		t.Fatalf("signatures %+v, %v", sig, err)
	}

	vr, err := Verify(t.Context(), bytes.NewReader(b), VerifyOptions{Sigstore: k.trust})
	if err != nil {
		t.Fatalf("keyless bundle: %v", err)
	}
	if want := "sigstore:" + k.id.Subject + " (" + k.id.Issuer + ")"; vr.KeyID != want || vr.Unsigned {
		t.Errorf("key id %q, want %q", vr.KeyID, want)
	}

	// A reader that trusts no keyless signer, or another, refuses the
	// bundle: it was meant to be signed, so AllowUnsigned does not help.
	other := &SigstoreTrust{Verifier: k.trust.Verifier, Policy: sigstore.Policy{Identities: []sigstore.Identity{{Issuer: k.id.Issuer, Subject: "https://example.test/other"}}}}
	for name, vo := range map[string]VerifyOptions{
		"no trust":       {},
		"allow unsigned": {AllowUnsigned: true},
		"other identity": {Sigstore: other},
		"a key only":     {TrustedKeys: []ed25519.PublicKey{s.pub}},
	} {
		if _, err := Verify(t.Context(), bytes.NewReader(b), vo); err == nil || !strings.Contains(err.Error(), "no signature verifies") {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The signature is over this manifest: change it and re-use the
	// signature, and the bundle is refused.
	es := readEntries(t, b)
	mi := index(t, es, `^bundle\.json$`)
	mutated := setManifest(t, readEntries(t, b), s.key, func(m *Manifest) { m.Source.StowhouseVersion = "other" })
	mutated[index(t, mutated, `^bundle\.sig$`)].data = es[index(t, es, `^bundle\.sig$`)].data
	_ = mi
	if _, err := Verify(t.Context(), bytes.NewReader(writeEntries(t, mutated)), VerifyOptions{Sigstore: k.trust}); err == nil {
		t.Error("a keyless signature of another manifest verified")
	}
}

func TestKeylessWithKey(t *testing.T) {
	s := newSource(t)
	s.seed()
	k := newKeyless(t)
	opts := s.opts()
	opts.Keyless = k.signer(k.id)
	b, rep := s.export(opts)
	if len(rep.KeyIDs) != 1 || !rep.Keyless {
		t.Fatalf("report %+v", rep)
	}
	// Either signature carries the bundle.
	if vr, err := s.verify(b); err != nil || vr.KeyID != KeyID(s.pub) {
		t.Errorf("by key: %+v, %v", vr, err)
	}
	vr, err := Verify(t.Context(), bytes.NewReader(b), VerifyOptions{Sigstore: k.trust})
	if err != nil || !strings.HasPrefix(vr.KeyID, "sigstore:") {
		t.Errorf("by identity: %+v, %v", vr, err)
	}
}

func TestKeylessSignerFailures(t *testing.T) {
	s := newSource(t)
	opts := s.opts()
	opts.Signers = nil
	opts.Keyless = func(context.Context, []byte) ([]byte, error) { return nil, errors.New("fulcio is down") }
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), "fulcio is down") {
		t.Errorf("a failing signer: %v", err)
	}
	opts.Keyless = func(context.Context, []byte) ([]byte, error) { return []byte("not a bundle"), nil }
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), "keyless signature") {
		t.Errorf("a signer returning junk: %v", err)
	}
}

func TestSignatureEntryShapes(t *testing.T) {
	k := newKeyless(t)
	good, err := k.fake.SignBlob(k.id, []byte("m"), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	q := func(s string) string { return strings.NewReplacer("'", `"`).Replace(s) }
	for name, tc := range map[string]struct {
		in   string
		want string
	}{
		"bundle":         {q(`{'signatures':[{'alg':'sigstore','bundle':`) + string(good) + `}]}`, ""},
		"key id":         {q(`{'signatures':[{'alg':'sigstore','key_id':'`+strings.Repeat("a", 64)+`','bundle':`) + string(good) + `}]}`, "a bundle, not a key id"},
		"no bundle":      {q(`{'signatures':[{'alg':'sigstore'}]}`), "sigstore bundle"},
		"junk bundle":    {q(`{'signatures':[{'alg':'sigstore','bundle':{'x':1}}]}`), "sigstore bundle"},
		"ed25519 bundle": {q(`{'signatures':[{'alg':'ed25519','key_id':'` + strings.Repeat("a", 64) + `','sig':'` + strings.Repeat("A", 86) + `==','bundle':{}}]}`), "carries no bundle"},
		"unknown alg":    {q(`{'signatures':[{'alg':'rsa'}]}`), `is not "ed25519" or "sigstore"`},
	} {
		_, err := ParseSignatures([]byte(tc.in))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

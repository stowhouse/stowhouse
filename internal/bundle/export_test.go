package bundle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestExportRoundTripEveryKind is ADR 0039's in-memory round trip for
// BUNDLE-1: export every kind, verify the bundle, decode every record and
// compare it with the row it came from; every blob entry holds its blob.
func TestExportRoundTripEveryKind(t *testing.T) {
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.IncludeConfig, opts.IncludeCache, opts.IncludeOSV = true, true, true
	b, rep := s.export(opts)
	vr, err := s.verify(b)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if vr.KeyID != KeyID(s.pub) || vr.Unsigned || !reflect.DeepEqual(vr.Manifest, rep.Manifest) {
		t.Errorf("verify report %+v, export manifest %+v", vr, rep.Manifest)
	}
	if !slices.Equal(rep.KeyIDs, []string{KeyID(s.pub)}) {
		t.Errorf("key ids %v", rep.KeyIDs)
	}
	recs := decodeAll(t, b)
	for _, k := range record.Kinds {
		if len(recs[k.Name]) == 0 {
			t.Errorf("no %s records", k.Name)
		}
		if vr.Counts[k.Name] != int64(len(recs[k.Name])) {
			t.Errorf("%s: verify counted %d, decoded %d", k.Name, vr.Counts[k.Name], len(recs[k.Name]))
		}
	}

	// Every record converts back to the row it came from.
	ctx := t.Context()
	err = s.store.ExportSnapshot(ctx, func(snap meta.ExportSnapshot) error {
		info, _ := snap.Info(ctx)
		if rep.Manifest.Source.InstallID != info.InstallID || rep.Manifest.Source.StowhouseVersion != "test" {
			t.Errorf("manifest source %+v", rep.Manifest.Source)
		}
		var i int
		check := func(kind string, want any, got func(record.Record) any) {
			t.Helper()
			if i >= len(recs[kind]) {
				t.Errorf("%s: fewer records than rows", kind)
				return
			}
			if g := got(recs[kind][i]); !reflect.DeepEqual(g, want) {
				t.Errorf("%s %d:\n got %+v\nwant %+v", kind, i, g, want)
			}
			i++
		}
		i = 0
		_ = snap.RuntimeRules(ctx, func(r meta.RuntimeRule) error {
			r.Version = 0
			check(record.KindRuntimeRule, r, func(x record.Record) any { return x.(*record.RuntimeRule).Meta() })
			return nil
		})
		i = 0
		_ = snap.RuntimeRepositories(ctx, func(r meta.RuntimeRepository) error {
			r.Version = 0
			check(record.KindRuntimeRepository, r, func(x record.Record) any { return x.(*record.RuntimeRepository).Meta() })
			return nil
		})
		i = 0
		_ = snap.FederationRules(ctx, func(r meta.FederationRule) error {
			r.Version = 0
			check(record.KindFederationRule, r, func(x record.Record) any { return x.(*record.FederationRule).Meta() })
			return nil
		})
		i = 0
		_ = snap.Attestations(ctx, func(a meta.Attestation) error {
			check(record.KindAttestation, a, func(x record.Record) any { return x.(*record.Attestation).Meta() })
			return nil
		})
		i = 0
		_ = snap.SBOMs(ctx, func(sb meta.SBOM, cs []meta.SBOMComponent) error {
			check(record.KindSBOM, [2]any{sb, cs}, func(x record.Record) any {
				m, c := x.(*record.SBOM).Meta()
				return [2]any{m, c}
			})
			return nil
		})
		i = 0
		_ = snap.HostedClaims(ctx, nil, func(c meta.HostedClaim) error {
			check(record.KindHostedName, c, func(x record.Record) any { return x.(*record.HostedName).Meta() })
			return nil
		})
		i = 0
		_ = snap.HostedVersions(ctx, nil, func(v meta.HostedVersion, fs []meta.HostedFile) error {
			check(record.KindHostedVersion, []any{v, fs}, func(x record.Record) any { mv, mf := x.(*record.HostedVersion).Meta(); return []any{mv, mf} })
			return nil
		})
		i = 0
		_ = snap.HostedFiles(ctx, nil, func(f meta.HostedFile) error {
			check(record.KindHostedFile, f, func(x record.Record) any { return x.(*record.HostedFile).Meta() })
			return nil
		})
		i = 0
		_ = snap.HostedDistTags(ctx, nil, func(tg meta.HostedDistTag) error {
			check(record.KindHostedDistTag, tg, func(x record.Record) any { return x.(*record.HostedDistTag).Meta() })
			return nil
		})
		i = 0
		_ = snap.OCIBlobLinks(ctx, nil, func(l meta.OCIBlobLink) error {
			check(record.KindOCIBlobLink, l, func(x record.Record) any { return x.(*record.OCIBlobLink).Meta() })
			return nil
		})
		i = 0
		_ = snap.OCITags(ctx, nil, func(tg meta.OCITag) error {
			check(record.KindOCITag, tg, func(x record.Record) any { return x.(*record.OCITag).Meta() })
			return nil
		})
		i = 0
		_ = snap.Promotions(ctx, nil, func(p meta.Promotion) error {
			p.ID = 0
			check(record.KindPromotion, p, func(x record.Record) any { return x.(*record.Promotion).Meta() })
			return nil
		})
		i = 0
		_ = snap.Documents(ctx, nil, func(d meta.Document) error {
			check(record.KindDocument, d, func(x record.Record) any { return x.(*record.Document).Meta() })
			return nil
		})
		i = 0
		_ = snap.Artifacts(ctx, nil, func(a meta.Artifact) error {
			check(record.KindArtifact, a, func(x record.Record) any { return x.(*record.Artifact).Meta() })
			return nil
		})
		// OCI manifests come children first; compare as a set.
		var manifests []any
		_ = snap.OCIManifests(ctx, nil, func(m meta.OCIManifest, refs []meta.OCIRef) error {
			manifests = append(manifests, []any{m, refs})
			return nil
		})
		for _, r := range recs[record.KindOCIManifest] {
			m, refs := r.(*record.OCIManifest).Meta()
			if !slices.ContainsFunc(manifests, func(x any) bool { return reflect.DeepEqual(x, []any{m, refs}) }) {
				t.Errorf("oci manifest %+v %+v is not a row", m, refs)
			}
		}
		if len(manifests) != len(recs[record.KindOCIManifest]) {
			t.Errorf("%d manifests, %d records", len(manifests), len(recs[record.KindOCIManifest]))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st, mal := recs[record.KindOSVFeed][0].(*record.OSVFeed).Meta()
	if st.Records != 2 || len(mal) != 2 || mal[0].Name != "evil" || !mal[0].Modified.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("osv %+v %+v", st, mal)
	}

	// Every blob entry holds its blob, and only referenced blobs are
	// carried: three hosted files (the promoted copy shares its
	// source's), the generic file, three attestations, two links, three
	// manifests, a document and an artifact.
	var blobs int
	for _, e := range readEntries(t, b) {
		if !strings.HasPrefix(e.hdr.Name, blobsDir) {
			continue
		}
		blobs++
		d, err := blob.ParseHex(strings.TrimPrefix(e.hdr.Name, blobsDir))
		if err != nil || blob.Sum(e.data) != d {
			t.Errorf("blob entry %s holds other content", e.hdr.Name)
		}
	}
	if blobs != 16 || rep.Manifest.Blobs.Count != 16 { // 14, plus two SBOM documents
		t.Errorf("%d blob entries, manifest %d, want 16", blobs, rep.Manifest.Blobs.Count)
	}
}

// TestExportDeterministic checks byte determinism: two exports of one
// snapshot are identical, and with another id and time only the manifest,
// the signature and the headers' mtime differ.
func TestExportDeterministic(t *testing.T) {
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.IncludeConfig, opts.IncludeCache, opts.IncludeOSV = true, true, true
	a, _ := s.export(opts)
	b, _ := s.export(opts)
	if !bytes.Equal(a, b) {
		t.Fatal("two exports of the same snapshot with the same id and time differ")
	}
	opts.now = func() time.Time { return t0.Add(time.Hour) }
	opts.newID = func() string { return "11111111-1111-4111-8111-111111111111" }
	c, rep := s.export(opts)
	ea, ec := readEntries(t, a), readEntries(t, c)
	if len(ea) != len(ec) {
		t.Fatalf("%d entries, then %d", len(ea), len(ec))
	}
	for i := range ea {
		if ea[i].hdr.Name != ec[i].hdr.Name {
			t.Errorf("entry %d: %s, then %s", i, ea[i].hdr.Name, ec[i].hdr.Name)
		}
		same := bytes.Equal(ea[i].data, ec[i].data)
		meta := ea[i].hdr.Name == ManifestEntry || ea[i].hdr.Name == SignatureEntry
		if same == meta {
			t.Errorf("entry %s: same content %t", ea[i].hdr.Name, same)
		}
	}
	if rep.Manifest.BundleID != "11111111-1111-4111-8111-111111111111" || !rep.Manifest.CreatedAt.Equal(t0.Add(time.Hour).Truncate(time.Second)) {
		t.Errorf("manifest %+v", rep.Manifest)
	}
}

// TestExportSelection checks section 2's selection rules: --repos selects
// the named repositories' rows, the attestations of their versions, the
// promotions of either side; config, cache and OSV only by their flags.
func TestExportSelection(t *testing.T) {
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.Repos = []string{"npm-internal", "npm-internal"}
	b, rep := s.export(opts)
	if _, err := s.verify(b); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.Manifest.Selection.Repos, []string{"npm-internal"}) || rep.Manifest.Selection.IncludeConfig {
		t.Errorf("selection %+v", rep.Manifest.Selection)
	}
	recs := decodeAll(t, b)
	for _, k := range []string{record.KindRuntimeRule, record.KindRuntimeRepository, record.KindFederationRule, record.KindDocument,
		record.KindArtifact, record.KindOSVFeed, record.KindOCIManifest, record.KindHostedFile} {
		if len(recs[k]) != 0 {
			t.Errorf("%d %s records in a selection without them", len(recs[k]), k)
		}
	}
	for _, r := range recs[record.KindHostedVersion] {
		if r.(*record.HostedVersion).Repo != "npm-internal" {
			t.Errorf("hosted version of %s", r.(*record.HostedVersion).Repo)
		}
	}
	if len(recs[record.KindHostedVersion]) != 2 || len(recs[record.KindPromotion]) != 1 {
		t.Errorf("%d versions, %d promotions", len(recs[record.KindHostedVersion]), len(recs[record.KindPromotion]))
	}
	if len(recs[record.KindAttestation]) != 1 || recs[record.KindAttestation][0].(*record.Attestation).Name != "pkg" {
		t.Errorf("attestations %+v", recs[record.KindAttestation])
	}
	// SBOMs are selected by version as attestations are.
	if len(recs[record.KindSBOM]) != 1 || recs[record.KindSBOM][0].(*record.SBOM).Name != "pkg" {
		t.Errorf("sboms %+v", recs[record.KindSBOM])
	}

	// The cache adds the proxy's rows and its artifacts' attestations;
	// an OCI repository's manifests select attestations by digest.
	s.attest(coord.Coordinates{Ecosystem: "oci", Name: "app", Version: blob.Sum([]byte("manifest-body")).String()}, "image signature")
	opts.Repos, opts.IncludeCache = []string{"npm-proxy", "images", "npm-runtime"}, true
	b, _ = s.export(opts)
	recs = decodeAll(t, b)
	if len(recs[record.KindDocument]) != 1 || len(recs[record.KindArtifact]) != 1 || len(recs[record.KindOCIManifest]) != 3 ||
		len(recs[record.KindHostedVersion]) != 1 {
		t.Errorf("documents %d artifacts %d manifests %d versions %d", len(recs[record.KindDocument]), len(recs[record.KindArtifact]),
			len(recs[record.KindOCIManifest]), len(recs[record.KindHostedVersion]))
	}
	var names []string
	for _, r := range recs[record.KindAttestation] {
		names = append(names, r.(*record.Attestation).Name)
	}
	if !slices.Equal(names, []string{"left-pad", "app"}) {
		t.Errorf("attestations of %v, want the cached artifact's and the image's", names)
	}
}

// TestExportUnknownAndBrokenSelection checks that naming an unknown
// repository is an error, a group naming an unknown member is one, and a
// runtime repository with an unreadable spec is still selectable.
func TestExportUnknownAndBrokenSelection(t *testing.T) {
	s := newSource(t)
	opts := s.opts()
	opts.Repos = []string{"nope"}
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), `"nope" is neither`) {
		t.Errorf("unknown repository: %v", err)
	}
	if _, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "rt-ghost",
		Spec: []byte(`{"name":"rt-ghost","format":"npm","type":"group","group":{"members":["ghost"]}}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "rt-broken",
		Spec: []byte(`{"unknown":"field"}`), Actor: "admin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	opts.Repos = []string{"rt-ghost"}
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), `member "ghost"`) {
		t.Errorf("group with an unknown member: %v", err)
	}
	opts.Repos = []string{"rt-broken"}
	if _, err := Export(t.Context(), io.Discard, opts); err != nil {
		t.Errorf("runtime repository with an unreadable spec: %v", err)
	}
}

// TestExportOptionsRequired checks the option errors.
func TestExportOptionsRequired(t *testing.T) {
	s := newSource(t)
	if _, err := Export(t.Context(), io.Discard, ExportOptions{}); err == nil {
		t.Error("export without stores succeeded")
	}
	opts := s.opts()
	opts.Signers = nil
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), "signing key") {
		t.Errorf("export without a key: %v", err)
	}
	opts.Unsigned = true
	opts.now, opts.newID = nil, nil
	var buf bytes.Buffer
	rep, err := Export(t.Context(), &buf, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.KeyIDs) != 0 || len(rep.Manifest.BundleID) != 36 || rep.Manifest.CreatedAt.IsZero() {
		t.Errorf("unsigned report %+v", rep)
	}
	if _, err := s.verify(buf.Bytes()); !errors.Is(err, ErrUnsigned) {
		t.Errorf("verify of an unsigned bundle: %v", err)
	}
	vr, err := Verify(t.Context(), bytes.NewReader(buf.Bytes()), VerifyOptions{AllowUnsigned: true})
	if err != nil || !vr.Unsigned || vr.KeyID != "" {
		t.Errorf("verify -allow-unsigned: %+v %v", vr, err)
	}
}

// TestExportMissingBlob checks section 6: a blob already gone fails the
// export, naming the digest and the record, unless SkipMissingCache drops
// the cache records that reference it. Hosted records are never dropped.
func TestExportMissingBlob(t *testing.T) {
	s := newSource(t)
	s.seed()
	artifact := blob.Sum([]byte("left-pad tarball"))
	if err := os.Remove(s.blobFile(artifact)); err != nil {
		t.Fatal(err)
	}
	opts := s.opts()
	opts.IncludeCache = true
	_, err := Export(t.Context(), io.Discard, opts)
	if err == nil || !strings.Contains(err.Error(), artifact.String()) || !strings.Contains(err.Error(), `artifact ["npm-proxy"`) {
		t.Fatalf("export with a missing cache blob: %v", err)
	}
	opts.SkipMissingCache = true
	b, rep := s.export(opts)
	if len(rep.Dropped) != 1 || !strings.Contains(rep.Dropped[0], artifact.String()) {
		t.Errorf("dropped %v", rep.Dropped)
	}
	if _, err := s.verify(b); err != nil {
		t.Errorf("verify after dropping: %v", err)
	}
	if n := len(decodeAll(t, b)[record.KindArtifact]); n != 0 {
		t.Errorf("%d artifact records after dropping", n)
	}

	hosted := blob.Sum([]byte("npm-internalpkg1.0.0"))
	if err := os.Remove(s.blobFile(hosted)); err != nil {
		t.Fatal(err)
	}
	if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), hosted.String()) {
		t.Errorf("export with a missing hosted blob and SkipMissingCache: %v", err)
	}
}

// TestExportCorruptBlob checks section 7: Get checks the digest at the end
// of the stream, and a mismatch aborts the export; a blob whose size
// changed after it was pinned does too.
func TestExportCorruptBlob(t *testing.T) {
	for name, content := range map[string]string{"same size": "generic filX", "other size": "short"} {
		t.Run(name, func(t *testing.T) {
			s := newSource(t)
			s.seed()
			d := blob.Sum([]byte("generic file"))
			opts := s.opts()
			calls := 0
			opts.now = func() time.Time {
				calls++
				return t0
			}
			opts.afterRecords = func() {
				if err := os.WriteFile(s.blobFile(d), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Export(t.Context(), io.Discard, opts); err == nil || !strings.Contains(err.Error(), d.String()) {
				t.Errorf("export of a corrupted blob: %v", err)
			}
		})
	}
}

// TestExportPinKeepsBlobFromGC is section 6's GC race for export: a row
// deleted on the live database after the snapshot began leaves its blob
// unreferenced, but export's pin keeps GC's mark (and so its sweep) off it
// until the blob pass has read it.
func TestExportPinKeepsBlobFromGC(t *testing.T) {
	s := newSource(t)
	s.seed()
	clock := t0
	s.store.SetGCClock(func() time.Time { return clock })
	d := blob.Sum([]byte("generic file"))
	control, _ := s.put("unreferenced control")
	opts := s.opts()
	opts.PinTTL = 72 * time.Hour
	opts.afterRecords = func() {
		ctx := context.Background()
		if _, err := s.store.DeleteHostedFile(ctx, "files", "docs/readme.txt"); err != nil {
			t.Fatal(err)
		}
		// Past the Puts' pins (24h), within export's (72h).
		clock = t0.Add(25 * time.Hour)
		old := t0.Add(-48 * time.Hour)
		n, err := s.store.MarkBlobs(ctx, []meta.GCMark{{Digest: d, Size: 12, MTime: old}, {Digest: control, Size: 20, MTime: old}})
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("marked %d blobs, want only the control", n)
		}
		ex, err := s.store.ExplainBlob(ctx, d)
		if err != nil || ex.Candidate != nil || len(ex.References) != 0 || ex.LivePins == 0 {
			t.Errorf("exported blob: %+v %v", ex, err)
		}
	}
	b, _ := s.export(opts)
	if _, err := s.verify(b); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range readEntries(t, b) {
		found = found || e.hdr.Name == BlobPath(d)
	}
	if !found {
		t.Error("the blob of the row deleted mid-export is not in the bundle")
	}
}

// TestExportRenewsPins checks that a pin older than half its lifetime is
// renewed before its blob is read.
func TestExportRenewsPins(t *testing.T) {
	s := newSource(t)
	s.seed()
	d := blob.Sum([]byte("generic file"))
	before, err := s.store.ExplainBlob(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	opts := s.opts()
	opts.PinTTL = time.Hour
	now := t0
	opts.now = func() time.Time { return now }
	opts.afterRecords = func() { now = t0.Add(31 * time.Minute) }
	// Counted as export releases them.
	var after meta.GCExplanation
	opts.Store = releaseSpy{Store: s.store, release: func() {
		var err error
		if after, err = s.store.ExplainBlob(t.Context(), d); err != nil {
			t.Error(err)
		}
	}}
	s.export(opts)
	if got := after.Pins - before.Pins; got != 2 {
		t.Errorf("export took %d pins of the blob, want 2 (record pass and renewal)", got)
	}
}

// releaseSpy calls release before each ReleasePins.
type releaseSpy struct {
	meta.Store
	release func()
}

func (r releaseSpy) ReleasePins(ctx context.Context, owner string) (int64, error) {
	r.release()
	return r.Store.ReleasePins(ctx, owner)
}

// TestExportReleasesPins checks export's pins go when it returns, whether
// it wrote the bundle or failed: they guarded only its reads, and are
// the export's own (ExportPinOwner).
func TestExportReleasesPins(t *testing.T) {
	s := newSource(t)
	s.seed()
	d := blob.Sum([]byte("generic file"))
	before, err := s.store.ExplainBlob(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	opts := s.opts()
	pinned := false
	opts.afterRecords = func() {
		x, err := s.store.ExplainBlob(t.Context(), d)
		pinned = err == nil && x.LivePins > before.LivePins
	}
	s.export(opts)
	if !pinned {
		t.Fatal("export held no pin of the blob while reading")
	}
	after, err := s.store.ExplainBlob(t.Context(), d)
	if err != nil || after.LivePins != before.LivePins {
		t.Errorf("after export: %d live pins, %v; want %d", after.LivePins, err, before.LivePins)
	}

	// A writer failing in the blob pass, after the record pass's pins.
	pinned = false
	if _, err := Export(t.Context(), &failWriter{n: 20000}, opts); err == nil || !pinned {
		t.Fatalf("export to a failing writer: %v, pinned %t; want a failure in the blob pass", err, pinned)
	}
	if after, err := s.store.ExplainBlob(t.Context(), d); err != nil || after.LivePins != before.LivePins {
		t.Errorf("after a failed export: %d live pins, %v; want %d", after.LivePins, err, before.LivePins)
	}
}

// TestExportPartsSplit checks that parts hold at most the part limit, or
// one line, and number from 000001.
func TestExportPartsSplit(t *testing.T) {
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.IncludeConfig, opts.IncludeCache, opts.IncludeOSV = true, true, true
	opts.partLimit = 1
	b, rep := s.export(opts)
	if _, err := s.verify(b); err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.Manifest.Records {
		if p.Count != 1 {
			t.Errorf("part %s holds %d lines", p.Path, p.Count)
		}
	}
	if rep.Manifest.Records[1].Path != PartPath(record.KindRuntimeRepository, 1) {
		t.Errorf("second part %s", rep.Manifest.Records[1].Path)
	}
	var hv []string
	for _, p := range rep.Manifest.Records {
		if p.Kind == record.KindHostedVersion {
			hv = append(hv, p.Path)
		}
	}
	if !slices.Equal(hv, []string{PartPath(record.KindHostedVersion, 1), PartPath(record.KindHostedVersion, 2),
		PartPath(record.KindHostedVersion, 3), PartPath(record.KindHostedVersion, 4)}) {
		t.Errorf("hosted version parts %v", hv)
	}
}

// TestExportOSVParts checks that an ecosystem's OSV records travel in
// lines of at most record.MaxOSVPart, every line naming the part count.
func TestExportOSVParts(t *testing.T) {
	for _, n := range []int{0, record.MaxOSVPart, record.MaxOSVPart + 1} {
		s := newSource(t)
		recs := make([]meta.MaliciousRecord, n)
		for i := range recs {
			recs[i] = meta.MaliciousRecord{Ecosystem: "PyPI", Name: "p", ID: fmt.Sprintf("MAL-%06d", i)}
		}
		if err := s.store.ReplaceMalicious(t.Context(), "PyPI", recs, meta.FeedState{Ecosystem: "PyPI"}); err != nil {
			t.Fatal(err)
		}
		opts := s.opts()
		opts.IncludeOSV = true
		b, _ := s.export(opts)
		if _, err := s.verify(b); err != nil {
			t.Fatalf("%d records: %v", n, err)
		}
		lines := decodeAll(t, b)[record.KindOSVFeed]
		want := max(1, (n+record.MaxOSVPart-1)/record.MaxOSVPart)
		if len(lines) != want {
			t.Errorf("%d records in %d lines, want %d", n, len(lines), want)
		}
		total := 0
		for i, l := range lines {
			f := l.(*record.OSVFeed)
			total += len(f.Records)
			if f.Part != i+1 || f.Parts != want {
				t.Errorf("line %d: part %d of %d", i, f.Part, f.Parts)
			}
		}
		if total != n {
			t.Errorf("%d records exported, want %d", total, n)
		}
	}
}

// TestChildrenFirst checks the OCI manifest order: by depth, then digest;
// a cycle or a child the image does not hold is an error.
func TestChildrenFirst(t *testing.T) {
	d := func(s string) blob.Digest { return blob.Sum([]byte(s)) }
	m := func(name string, children ...string) *record.OCIManifest {
		out := &record.OCIManifest{Repo: "r", Name: "i", Digest: d(name)}
		for _, c := range children {
			out.Refs = append(out.Refs, record.Ref{Kind: meta.OCIRefManifest, Digest: d(c)})
		}
		out.Refs = append(out.Refs, record.Ref{Kind: meta.OCIRefBlob, Digest: d("layer")})
		return out
	}
	got, err := childrenFirst([]*record.OCIManifest{m("top", "mid"), m("mid", "leaf1", "leaf2"), m("leaf2"), m("leaf1")})
	if err != nil {
		t.Fatal(err)
	}
	var order []blob.Digest
	for _, x := range got {
		order = append(order, x.Digest)
	}
	leaves := []blob.Digest{d("leaf1"), d("leaf2")}
	slices.SortFunc(leaves, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	if want := slices.Concat(leaves, []blob.Digest{d("mid"), d("top")}); !slices.Equal(order, want) {
		t.Errorf("order %v, want %v", order, want)
	}
	if _, err := childrenFirst([]*record.OCIManifest{m("a", "b"), m("b", "a")}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("cycle: %v", err)
	}
	if _, err := childrenFirst([]*record.OCIManifest{m("a", "gone")}); err == nil || !strings.Contains(err.Error(), "does not hold") {
		t.Errorf("missing child: %v", err)
	}
}

// failStore fails chosen calls of the metadata store.
type failStore struct {
	meta.Store
	snapshot, pin error
	wrap          func(meta.ExportSnapshot) meta.ExportSnapshot
}

func (f failStore) ExportSnapshot(ctx context.Context, fn func(meta.ExportSnapshot) error) error {
	if f.snapshot != nil {
		return f.snapshot
	}
	return f.Store.ExportSnapshot(ctx, func(s meta.ExportSnapshot) error {
		if f.wrap != nil {
			s = f.wrap(s)
		}
		return fn(s)
	})
}

func (f failStore) PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) ([]blob.PinID, []bool, error) {
	if f.pin != nil {
		return nil, nil, f.pin
	}
	return f.Store.PinBlobs(ctx, ds, ttl)
}

// failSnapshot fails one iterator, or reports another feed record count.
type failSnapshot struct {
	meta.ExportSnapshot
	fail    string
	records int
}

var errInjected = errors.New("injected")

func (f failSnapshot) Info(ctx context.Context) (meta.ExportInfo, error) {
	if f.fail == "Info" {
		return meta.ExportInfo{}, errInjected
	}
	return f.ExportSnapshot.Info(ctx)
}

func (f failSnapshot) RuntimeRepositories(ctx context.Context, fn func(meta.RuntimeRepository) error) error {
	if f.fail == "RuntimeRepositories" {
		return errInjected
	}
	return f.ExportSnapshot.RuntimeRepositories(ctx, fn)
}

func (f failSnapshot) RuntimeRules(ctx context.Context, fn func(meta.RuntimeRule) error) error {
	if f.fail == "RuntimeRules" {
		return errInjected
	}
	return f.ExportSnapshot.RuntimeRules(ctx, fn)
}

func (f failSnapshot) FederationRules(ctx context.Context, fn func(meta.FederationRule) error) error {
	if f.fail == "FederationRules" {
		return errInjected
	}
	return f.ExportSnapshot.FederationRules(ctx, fn)
}

func (f failSnapshot) Versions(ctx context.Context, repos []string, cache bool, fn func(meta.ExportVersion) error) error {
	if f.fail == "Versions" {
		return errInjected
	}
	return f.ExportSnapshot.Versions(ctx, repos, cache, fn)
}

func (f failSnapshot) Attestations(ctx context.Context, fn func(meta.Attestation) error) error {
	if f.fail == "Attestations" {
		return errInjected
	}
	return f.ExportSnapshot.Attestations(ctx, fn)
}

func (f failSnapshot) OCIManifests(ctx context.Context, repos []string, fn func(meta.OCIManifest, []meta.OCIRef) error) error {
	if f.fail == "OCIManifests" {
		return errInjected
	}
	if f.fail == "OCIManifestsLate" {
		return f.ExportSnapshot.OCIManifests(ctx, repos, func(m meta.OCIManifest, refs []meta.OCIRef) error {
			if m.Digest == blob.Sum([]byte("referrer-body")) {
				return errInjected
			}
			return fn(m, refs)
		})
	}
	if f.fail == "OCICycle" {
		return f.ExportSnapshot.OCIManifests(ctx, repos, func(m meta.OCIManifest, refs []meta.OCIRef) error {
			return fn(m, append(refs, meta.OCIRef{Kind: meta.OCIRefManifest, Digest: blob.Sum([]byte("not held"))}))
		})
	}
	return f.ExportSnapshot.OCIManifests(ctx, repos, fn)
}

func (f failSnapshot) FeedStates(ctx context.Context, fn func(meta.FeedState) error) error {
	if f.fail == "FeedStates" {
		return errInjected
	}
	return f.ExportSnapshot.FeedStates(ctx, func(st meta.FeedState) error {
		if f.records >= 0 {
			st.Records = f.records
		}
		return fn(st)
	})
}

func (f failSnapshot) Malicious(ctx context.Context, eco string, fn func(meta.MaliciousRecord) error) error {
	if f.fail == "Malicious" {
		return errInjected
	}
	return f.ExportSnapshot.Malicious(ctx, eco, fn)
}

// failBlobs fails Stat or Get.
type failBlobs struct {
	blob.Store
	stat, get error
}

func (f failBlobs) Stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	if f.stat != nil {
		return blob.Info{}, f.stat
	}
	return f.Store.Stat(ctx, d)
}

func (f failBlobs) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	if f.get != nil {
		return nil, blob.Info{}, f.get
	}
	return f.Store.Get(ctx, d)
}

// failWriter fails once n bytes have been written.
type failWriter struct{ n int }

func (w *failWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		return 0, errInjected
	}
	w.n -= len(p)
	return len(p), nil
}

// TestExportErrors checks that every failure of the stores or the writer
// fails the export.
func TestExportErrors(t *testing.T) {
	s := newSource(t)
	s.seed()
	base := s.opts()
	base.IncludeConfig, base.IncludeCache, base.IncludeOSV = true, true, true
	cases := map[string]func(o *ExportOptions, w *io.Writer){
		"snapshot":   func(o *ExportOptions, _ *io.Writer) { o.Store = failStore{Store: s.store, snapshot: errInjected} },
		"pin":        func(o *ExportOptions, _ *io.Writer) { o.Store = failStore{Store: s.store, pin: errInjected} },
		"stat":       func(o *ExportOptions, _ *io.Writer) { o.Blobs = failBlobs{Store: s.blobs, stat: errInjected} },
		"get":        func(o *ExportOptions, _ *io.Writer) { o.Blobs = failBlobs{Store: s.blobs, get: errInjected} },
		"write":      func(_ *ExportOptions, w *io.Writer) { *w = &failWriter{n: 0} },
		"write late": func(_ *ExportOptions, w *io.Writer) { *w = &failWriter{n: 20000} },
		"renew pin": func(o *ExportOptions, _ *io.Writer) {
			fs := &failStore{Store: s.store}
			o.Store = fs
			o.PinTTL = time.Hour
			now := t0
			o.now = func() time.Time { return now }
			o.afterRecords = func() { now = t0.Add(time.Hour); fs.pin = errInjected }
		},
		"osv count low":  func(o *ExportOptions, _ *io.Writer) { o.Store = s.wrapped("", 1) },
		"osv count high": func(o *ExportOptions, _ *io.Writer) { o.Store = s.wrapped("", 5) },
		"oci child":      func(o *ExportOptions, _ *io.Writer) { o.Store = s.wrapped("OCICycle", -1) },
		"oci late":       func(o *ExportOptions, _ *io.Writer) { o.Store = s.wrapped("OCIManifestsLate", -1) },
	}
	for _, it := range []string{"Info", "RuntimeRepositories", "RuntimeRules", "FederationRules", "Versions", "Attestations",
		"OCIManifests", "FeedStates", "Malicious"} {
		cases["snapshot "+it] = func(o *ExportOptions, _ *io.Writer) { o.Store = s.wrapped(it, -1) }
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := base
			w := io.Discard
			mutate(&o, &w)
			if name == "snapshot Versions" {
				o.Repos = []string{"npm-internal"}
			}
			if _, err := Export(t.Context(), w, o); err == nil {
				t.Error("export succeeded")
			}
		})
	}
}

func (s *source) wrapped(fail string, records int) meta.Store {
	return failStore{Store: s.store, wrap: func(x meta.ExportSnapshot) meta.ExportSnapshot {
		return failSnapshot{ExportSnapshot: x, fail: fail, records: records}
	}}
}

// TestExportLineTooLong checks that a record over record.MaxLine fails the
// export rather than writing a line every reader refuses.
func TestExportLineTooLong(t *testing.T) {
	s := newSource(t)
	big := `{"readme":"` + strings.Repeat("x", record.MaxLine) + `"}`
	f := s.file("big/-/big-1.0.0.tgz", "big")
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: "big",
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(big)}, Files: []meta.HostedFile{f}, Actor: "a", Time: t0}); err != nil {
		t.Fatal(err)
	}
	if _, err := Export(t.Context(), io.Discard, s.opts()); !errors.Is(err, record.ErrInvalid) {
		t.Errorf("export of an oversized record: %v", err)
	}
}

// TestExportPinsOutliveTTL checks that pins never lapse however long the
// record pass runs: with the clock passing several pin lifetimes before
// the blob pass, a blob whose row is deleted mid-export is still pinned,
// GC does not mark it, and the export succeeds.
func TestExportPinsOutliveTTL(t *testing.T) {
	s := newSource(t)
	s.seed()
	clock := t0
	s.store.SetGCClock(func() time.Time { return clock })
	d := blob.Sum([]byte("generic file"))
	control := blob.Sum([]byte("never stored, never pinned"))
	opts := s.opts()
	opts.PinTTL = time.Hour
	// Every call of export's clock moves both clocks on five minutes.
	opts.now = func() time.Time { clock = clock.Add(5 * time.Minute); return clock }
	opts.afterRecords = func() {
		if clock.Sub(t0) < 2*opts.PinTTL {
			t.Fatalf("the record pass took %v, want more than two pin lifetimes", clock.Sub(t0))
		}
		ctx := context.Background()
		if _, err := s.store.DeleteHostedFile(ctx, "files", "docs/readme.txt"); err != nil {
			t.Fatal(err)
		}
		old := t0.Add(-48 * time.Hour)
		n, err := s.store.MarkBlobs(ctx, []meta.GCMark{{Digest: d, Size: 12, MTime: old}, {Digest: control, Size: 20, MTime: old}})
		if err != nil || n != 1 {
			t.Errorf("marked %d blobs (%v), want only the control", n, err)
		}
	}
	b, _ := s.export(opts)
	if _, err := s.verify(b); err != nil {
		t.Fatal(err)
	}
}

// TestRenewingReader checks that a long copy renews pins and that a failed
// renewal stops it.
func TestRenewingReader(t *testing.T) {
	calls := 0
	r := &renewingReader{r: strings.NewReader("abc"), n: renewEvery - 1, renew: func() error { calls++; return nil }}
	if _, err := io.ReadAll(r); err != nil || calls != 1 {
		t.Errorf("read: %v, %d renewals", err, calls)
	}
	r = &renewingReader{r: strings.NewReader("abc"), n: renewEvery - 1, renew: func() error { return errInjected }}
	if _, err := io.ReadAll(r); !errors.Is(err, errInjected) {
		t.Errorf("failed renewal: %v", err)
	}
}

// countingStore records the pin calls export makes.
type countingStore struct {
	meta.Store
	single  *int
	batches *[]int
}

func (c countingStore) PinBlob(ctx context.Context, d blob.Digest, ttl time.Duration) (blob.PinID, bool, error) {
	*c.single++
	return c.Store.PinBlob(ctx, d, ttl)
}

func (c countingStore) PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) ([]blob.PinID, []bool, error) {
	*c.batches = append(*c.batches, len(ds))
	return c.Store.PinBlobs(ctx, ds, ttl)
}

// TestExportBatchesPins checks that export pins in batches of at most its
// batch size (one transaction each on Postgres), never one digest per
// call, and that the batched export is the same bundle.
func TestExportBatchesPins(t *testing.T) {
	s := newSource(t)
	s.seed()
	opts := s.opts()
	opts.IncludeConfig, opts.IncludeCache, opts.IncludeOSV = true, true, true
	want, _ := s.export(opts)
	single, batches := 0, []int{}
	opts.Store = countingStore{Store: s.store, single: &single, batches: &batches}
	opts.pinBatch = 3
	got, _ := s.export(opts)
	if !bytes.Equal(got, want) {
		t.Error("the batched export differs")
	}
	if single != 0 || len(batches) == 0 || slices.Max(batches) > 3 || !slices.ContainsFunc(batches, func(n int) bool { return n > 1 }) {
		t.Errorf("%d single pins, batches %v", single, batches)
	}
}

// stallWriter blocks its first write after stall is closed until release
// is closed, as a stdout consumer that stops reading does.
type stallWriter struct {
	w              io.Writer
	stall, stalled chan struct{}
	release        chan struct{}
	once           sync.Once
}

func (s *stallWriter) Write(p []byte) (int, error) {
	select {
	case <-s.stall:
		s.once.Do(func() { close(s.stalled); <-s.release })
	default:
	}
	return s.w.Write(p)
}

// notifyStore reports each PinBlobs call.
type notifyStore struct {
	meta.Store
	pinned chan []blob.Digest
}

func (n notifyStore) PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) ([]blob.PinID, []bool, error) {
	p, f, err := n.Store.PinBlobs(ctx, ds, ttl)
	n.pinned <- slices.Clone(ds)
	return p, f, err
}

// TestExportRenewsWhileStalled checks that pins are renewed while export
// is blocked writing (a stalled stdout consumer): with the clock past a
// quarter of the pin lifetime, a background tick renews every unread pin
// before the writer is released.
func TestExportRenewsWhileStalled(t *testing.T) {
	s := newSource(t)
	s.seed()
	var mu sync.Mutex
	clock := t0
	opts := s.opts()
	opts.PinTTL = time.Hour
	opts.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	tick := make(chan time.Time)
	opts.renewTick = tick
	pinned := make(chan []blob.Digest, 100)
	opts.Store = notifyStore{Store: s.store, pinned: pinned}
	w := &stallWriter{w: io.Discard, stall: make(chan struct{}), stalled: make(chan struct{}), release: make(chan struct{})}
	opts.afterRecords = func() { close(w.stall) }
	var renewed []blob.Digest
	go func() {
		<-w.stalled
		for len(pinned) > 0 { // the record pass's pins
			<-pinned
		}
		mu.Lock()
		clock = clock.Add(20 * time.Minute)
		mu.Unlock()
		tick <- clock
		renewed = <-pinned
		close(w.release)
	}()
	if _, err := Export(t.Context(), w, opts); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(renewed, blob.Sum([]byte("generic file"))) {
		t.Errorf("the stalled export renewed %v", renewed)
	}
}

// TestExportBackgroundRenewalFailure checks that a failed background
// renewal fails the export.
func TestExportBackgroundRenewalFailure(t *testing.T) {
	s := newSource(t)
	s.seed()
	var mu sync.Mutex
	clock := t0
	opts := s.opts()
	opts.PinTTL = time.Hour
	opts.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	tick := make(chan time.Time)
	opts.renewTick = tick
	fs := &switchStore{Store: s.store}
	opts.Store = fs
	opts.afterRecords = func() {
		mu.Lock()
		clock = clock.Add(20 * time.Minute)
		mu.Unlock()
		fs.fail.Store(true)
		tick <- clock
		// The tick is taken; wait until the renewal has failed.
		for !fs.failed.Load() {
			time.Sleep(time.Millisecond)
		}
	}
	if _, err := Export(t.Context(), io.Discard, opts); !errors.Is(err, errInjected) {
		t.Errorf("export after a failed renewal: %v", err)
	}
}

// switchStore fails PinBlobs once fail is set.
type switchStore struct {
	meta.Store
	fail, failed atomic.Bool
}

func (f *switchStore) PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) ([]blob.PinID, []bool, error) {
	if f.fail.Load() {
		defer f.failed.Store(true)
		return nil, nil, errInjected
	}
	return f.Store.PinBlobs(ctx, ds, ttl)
}

// TestExportChangesSeq checks the manifest carries the highest
// replication change sequence number of the snapshot (ADR 0045): zero
// for a store that is no replication source, and the feed's head once
// it is one.
func TestExportChangesSeq(t *testing.T) {
	s := newSource(t)
	s.publish("npm-internal", "early", "1.0.0")
	if _, rep := s.export(s.opts()); rep.Manifest.Source.ChangesSeq != 0 {
		t.Fatalf("no replication source: changes_seq %d", rep.Manifest.Source.ChangesSeq)
	}
	if _, err := s.store.EnableReplicationSource(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.publish("npm-internal", "lib", "1.0.0")
	var head int64
	if err := s.store.ReplicationFeed(t.Context(), "npm-internal", 0, 10, func(h meta.FeedHead, _ []meta.Change, _ meta.FeedSnapshot) error {
		head = h.Head
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b, rep := s.export(s.opts())
	if rep.Manifest.Source.ChangesSeq < head || head == 0 {
		t.Fatalf("changes_seq %d, feed head %d", rep.Manifest.Source.ChangesSeq, head)
	}
	if !bytes.Contains(b, []byte(`"changes_seq"`)) {
		t.Error("the signed manifest does not carry changes_seq")
	}
}

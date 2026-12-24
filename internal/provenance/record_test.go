package provenance_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

func (w *world) recorder() *provenance.Recorder {
	return &provenance.Recorder{Store: w.store, Blobs: w.blobs, Roots: w.roots()}
}

// TestRecorderCheck: a genuine keyless bundle over the digest passes and
// says who signed and built it; anything else is refused with the error
// the npm publish path maps to its status.
func TestRecorderCheck(t *testing.T) {
	w := newWorld(t)
	rec := w.recorder()
	bundle := attest(t, release, npmSubject(tarball))
	chk, err := rec.Check(bundle, npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	want := provenance.Signed{
		Issuer: release.Issuer, Subject: release.Subject, PredicateType: provenance.PredicateSLSAProvenanceV1,
		SourceRepository: acmeRepo, Workflow: ".github/workflows/release.yml", BuilderID: githubBuilder, BuildConfig: release.BuildConfig,
	}
	if chk.Signed != want || chk.Digest != npmDigest(tarball) || string(chk.Bundle) != string(bundle) {
		t.Errorf("Check = %+v, want signed %+v", chk, want)
	}

	fs, _ := testSigstore(t)
	sig, err := fs.SignBlob(release, tarball, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	chk, err = rec.Check(sig, pypiDigest(tarball))
	if err != nil {
		t.Fatalf("message signature: %v", err)
	}
	if chk.Signed != (provenance.Signed{Issuer: release.Issuer, Subject: release.Subject, SourceRepository: acmeRepo, Workflow: ".github/workflows/release.yml", BuildConfig: release.BuildConfig}) {
		t.Errorf("message signature signed = %+v", chk.Signed)
	}

	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := key.Attest(fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, slsaV1(), npmSubject(tarball)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		bundle []byte
		digest string
		want   error
	}{
		"other artifact": {bundle, npmDigest([]byte("other bytes")), sigstore.ErrUnverified},
		"tampered":       {tamper(t, bundle, npmSubject([]byte("evil"))), npmDigest(tarball), sigstore.ErrUnverified},
		"key-signed":     {keyed, npmDigest(tarball), sigstore.ErrUnverified},
		"not a bundle":   {[]byte(`{"mediaType":"x"}`), npmDigest(tarball), sigstore.ErrInvalidBundle},
		"bad digest":     {bundle, "sha512:XYZ", sigstore.ErrInvalidPolicy},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := rec.Check(tc.bundle, tc.digest); !errors.Is(err, tc.want) {
				t.Errorf("Check: %v, want %v", err, tc.want)
			}
		})
	}
}

// TestRecorderSave stores a checked bundle as a verified attestation
// whose result records the chain check and the signer, and reads it back.
func TestRecorderSave(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	at := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	rec := w.recorder()
	rec.Now = func() time.Time { return at }
	bundle := attest(t, release, npmSubject(tarball))
	chk, err := rec.Check(bundle, npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	a, err := rec.Save(ctx, npmLib, chk, provenance.SourcePublish)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Verified || a.Source != provenance.SourcePublish || a.PredicateType != provenance.PredicateSLSAProvenanceV1 ||
		a.TrustedRootID != w.roots().Current().ID || !a.VerifiedAt.Equal(at) || !a.CreatedAt.Equal(at) ||
		a.BundleDigest != blob.Digest(sha256.Sum256(bundle)) || a.ArtifactDigest != npmDigest(tarball) {
		t.Errorf("Save = %+v", a)
	}
	var res struct {
		Check  string            `json:"check"`
		Root   string            `json:"trusted_root_id"`
		Signed provenance.Signed `json:"signed"`
		Stamps []any             `json:"timestamps"`
	}
	if err := json.Unmarshal(a.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.Check != provenance.CheckResult || res.Root != a.TrustedRootID || res.Signed != chk.Signed || len(res.Stamps) == 0 {
		t.Errorf("result = %s", a.Result)
	}
	again, err := rec.Save(ctx, npmLib, chk, provenance.SourceUpstream)
	if err != nil || again.ID != a.ID || again.Source != provenance.SourceUpstream {
		t.Errorf("same bundle again = %+v, %v (want row %d updated)", again, err, a.ID)
	}

	got, err := rec.Bundles(ctx, npmLib, npmDigest(tarball))
	if err != nil || len(got) != 1 || string(got[0].Data) != string(bundle) || got[0].Attestation.ID != a.ID {
		t.Errorf("Bundles = %+v, %v", got, err)
	}
	if got, err := rec.Bundles(ctx, npmLib, ""); err != nil || len(got) != 1 {
		t.Errorf("Bundles of every artifact = %d, %v", len(got), err)
	}
	if got, err := rec.Bundles(ctx, npmLib, npmDigest(wheel)); err != nil || len(got) != 0 {
		t.Errorf("Bundles of another artifact = %d, %v", len(got), err)
	}
	if got, err := (&provenance.Recorder{Store: w.store, Blobs: w.blobs, Roots: w.roots()}).Bundles(ctx, pypiLib, ""); err != nil || len(got) != 0 {
		t.Errorf("Bundles of a version with none = %d, %v", len(got), err)
	}
}

func TestRecorderSaveFailures(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	chk, err := w.recorder().Check(attest(t, release, npmSubject(tarball)), npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	broken := &provenance.Recorder{Store: w.store, Blobs: failingPut{w.blobs}, Roots: w.roots()}
	if _, err := broken.Save(ctx, npmLib, chk, provenance.SourcePublish); err == nil {
		t.Error("Save with a failing blob store succeeded")
	}
	noVersion := coord.Coordinates{Ecosystem: npmLib.Ecosystem, Name: npmLib.Name}
	if _, err := w.recorder().Save(ctx, noVersion, chk, provenance.SourcePublish); !errors.Is(err, meta.ErrInvalid) {
		t.Errorf("Save without a version: %v, want meta.ErrInvalid", err)
	}
	for i := range meta.MaxAttestationsPerArtifact {
		w.put(t, npmLib, npmDigest(tarball), []byte(fmt.Sprintf(`{"filler":%d}`, i)))
	}
	if _, err := w.recorder().Save(ctx, npmLib, chk, provenance.SourcePublish); !errors.Is(err, meta.ErrInvalid) {
		t.Errorf("Save beyond the cap: %v, want meta.ErrInvalid", err)
	}
}

func TestRecorderBundlesFailures(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	w.put(t, npmLib, npmDigest(tarball), attest(t, release, npmSubject(tarball)))
	listFails := &provenance.Recorder{Store: failingUpload{UploadStore: w.store, fail: "list"}, Blobs: w.blobs, Roots: w.roots()}
	if _, err := listFails.Bundles(ctx, npmLib, ""); err == nil {
		t.Error("Bundles with a failing store succeeded")
	}
	getFails := &provenance.Recorder{Store: w.store, Blobs: brokenBlobs{w.blobs}, Roots: w.roots()}
	if _, err := getFails.Bundles(ctx, npmLib, ""); err == nil {
		t.Error("Bundles with a failing blob store succeeded")
	}
}

// TestRecorderSaveDuringGCDelete: a bundle whose blob garbage collection
// is deleting, written without a live pin, is refused by the blob guard
// with meta.ErrBlobUnpinned (the npm publish answers 503 Retry-After) and
// leaves no row.
func TestRecorderSaveDuringGCDelete(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	bundle := attest(t, release, npmSubject(tarball))
	d := blob.Digest(sha256.Sum256(bundle))
	if n, err := w.store.MarkBlobs(ctx, []meta.GCMark{{Digest: d, Size: int64(len(bundle)), MTime: time.Now().Add(-time.Hour)}}); err != nil || n != 1 {
		t.Fatalf("mark = %d, %v", n, err)
	}
	run, err := w.store.StartGCRun(ctx, meta.GCRun{Mode: meta.GCModeDelete, Trigger: "test", Principal: "t"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := w.store.ExplainBlob(ctx, d)
	if err != nil || e.Candidate == nil {
		t.Fatalf("explain = %+v, %v", e, err)
	}
	if dec, err := w.store.DecideBlobDelete(ctx, *e.Candidate, run, 0, time.Hour); err != nil || !dec.Proceed {
		t.Fatalf("A = %+v, %v", dec, err)
	}
	unpinned, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rec := &provenance.Recorder{Store: w.store, Blobs: unpinned, Roots: w.roots()}
	chk, err := rec.Check(bundle, npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rec.Save(ctx, npmLib, chk, provenance.SourcePublish); !errors.Is(err, meta.ErrBlobUnpinned) {
		t.Fatalf("Save during the delete: %v, want meta.ErrBlobUnpinned", err)
	}
	if got, err := w.store.ListAttestations(ctx, npmLib); err != nil || len(got) != 0 {
		t.Errorf("attestations after the refusal = %+v, %v", got, err)
	}
}

package oci

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// readBlob refuses a missing blob, one over its limit and one whose bytes
// are not its digest's.
func TestReadBlob(t *testing.T) {
	e := newEnv(t, false)
	ctx := t.Context()
	d := e.putBlob(repoImages, "acme/app", "twelve bytes")
	if b, err := readBlob(ctx, e.blobs, d, 12); err != nil || string(b) != "twelve bytes" {
		t.Fatalf("readBlob = %q, %v", b, err)
	}
	if _, err := readBlob(ctx, e.blobs, d, 4); err == nil || !strings.Contains(err.Error(), "larger than 4") {
		t.Errorf("over the limit = %v", err)
	}
	if _, err := readBlob(ctx, e.blobs, blob.Sum([]byte("absent")), 12); err == nil {
		t.Error("missing blob read")
	}
	e.blobs.corrupt = true
	if _, err := readBlob(ctx, e.blobs, d, 12); err == nil {
		t.Error("corrupt blob read")
	}
	e.blobs.corrupt = false
	// A blob stored under another digest's name.
	other := blob.Sum([]byte("other"))
	if _, err := e.blobs.Put(ctx, strings.NewReader("other"), other); err != nil {
		t.Fatal(err)
	}
	if _, err := readBlob(ctx, &digestSwap{brokenBlobs: e.blobs, from: d, to: other}, d, 12); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("swapped blob = %v", err)
	}
	if logger(slog.Default()) != slog.Default() {
		t.Error("logger replaced a given logger")
	}
}

// digestSwap serves blob to in place of from.
type digestSwap struct {
	*brokenBlobs
	from, to blob.Digest
}

func (s *digestSwap) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	if d == s.from {
		d = s.to
	}
	return s.brokenBlobs.Get(ctx, d)
}

// The hosted store's reads fail with the metadata store, and a manifest
// or layer that is not linked under the image is not read.
func TestHostedEvidenceStoreErrors(t *testing.T) {
	e := newEnv(t, false)
	ctx := t.Context()
	st := hostedEvidence{repo: repoImages, store: e.store, blobs: e.blobs}
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	stray := blob.Sum([]byte("stray"))
	if _, err := st.manifest(ctx, "acme/app", stray); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("unlinked manifest = %v", err)
	}
	if _, err := st.layer(ctx, "acme/app", stray, 5); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("unlinked layer = %v", err)
	}
	down := errors.New("store down")
	e.store.err, e.store.failing = down, map[string]bool{"GetOCITag": true}
	if _, err := st.tagged(ctx, "acme/app", cosignTag(img, ".sig")); !errors.Is(err, down) || errors.Is(err, errNoEvidence) {
		t.Errorf("tag read with the store down = %v", err)
	}
}

// recordPushed skips layers it cannot read or that are not genuine
// keyless signatures, and logs a failed save without failing the push.
func TestRecordPushedSkips(t *testing.T) {
	e := newEnv(t, false)
	e.sign(keyRule(t, provenance.RuleSignature, "fail-closed", ""))
	fs, _, _ := testSigstore(t)
	img, _ := e.pushImageHTTP(repoImages, "acme/app", "1.0", tokAdmin, "layer")
	keyless, err := fs.Attest(releaseID, fakesigstore.Statement(cosignSignPredicate, nil, manifestSubject(img)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Layers: a bundle declared larger than any bundle, one whose blob the
	// manifest names but nobody uploaded, a broken legacy layer, and a
	// genuine one stored in a repository whose record store is full.
	put := func(s string) blob.Digest { return e.uploadBlob(repoImages, "acme/app", tokAdmin, s) }
	body := evidenceBody(func(s string) blob.Digest {
		if s == "never uploaded" {
			return blob.Sum([]byte(s))
		}
		return put(s)
	}, "application/vnd.dev.sigstore.bundle.v0.3+json", img,
		bundleLayer("too large"), bundleLayer("never uploaded"),
		evLayer{mediaType: "application/vnd.dev.cosign.simplesigning.v1+json", data: "{}"},
		bundleLayer(string(keyless)))
	body = strings.Replace(body, `"size":9}`, `"size":99999999}`, 1)
	m, err := ParseManifest(MediaTypeImageManifest, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{repo: repoImages, deps: e.deps, log: slog.New(slog.DiscardHandler)}
	_, tr, _ := testSigstore(t)
	h.deps.Provenance = &provenance.Recorder{Store: failingRecords{e.store}, Blobs: e.blobs, Roots: tr, Now: time.Now}
	h.recordPushed(t.Context(), "acme/app", nil, m, []byte(body))
	if rows, _ := e.store.ListAttestations(t.Context(), coords("acme/app", img)); len(rows) != 0 {
		t.Errorf("recorded %d with a failing store", len(rows))
	}
}

// failingRecords is a record store whose saves fail.
type failingRecords struct{ provenance.RecordStore }

func (failingRecords) PutAttestation(context.Context, meta.Attestation) (meta.Attestation, error) {
	return meta.Attestation{}, errors.New("disk full")
}

package provenance_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

func TestStoredFacts(t *testing.T) {
	ctx := t.Context()
	fromSource := []byte(`{"from":"source"}`)
	stored := []byte(`{"stored":1}`)
	var asked []string
	w := newWorld(t, sourceFunc(func(_ context.Context, _ coord.Coordinates, digest string) ([]provenance.Bundle, error) {
		asked = append(asked, digest)
		return []provenance.Bundle{{Data: stored, Source: "upstream"}, {Data: fromSource, Source: "upstream"}}, nil
	}))
	_, tr := testSigstore(t)
	if w.facts.TrustedRoots().Current() != tr {
		t.Error("TrustedRoots is not the root given")
	}
	w.put(t, npmLib, npmDigest(tarball), stored)
	w.put(t, npmLib, npmDigest([]byte("other")), []byte(`{"other":1}`))
	w.put(t, coord.Coordinates{Ecosystem: "npm", Name: "@acme/lib", Version: "2.0.0"}, npmDigest(tarball), []byte(`{"v2":1}`))

	facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball))
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 2 || !bytes.Equal(facts[0].Data, stored) || facts[0].Source != "upload" || facts[0].RecordedAt.IsZero() ||
		!bytes.Equal(facts[1].Data, fromSource) || facts[1].Source != "upstream" || facts[1].Digest != npmDigest(tarball) || facts[0].Kind != policy.FactAttestation {
		t.Errorf("facts = %+v", facts)
	}
	if len(asked) != 1 || asked[0] != npmDigest(tarball) {
		t.Errorf("source asked for %v", asked)
	}
	all, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, "")
	if err != nil || len(all) != 2 || len(asked) != 1 {
		t.Errorf("every artifact: %d facts, %v; source asked %d times", len(all), err, len(asked))
	}
	if sb, err := w.facts.StoredFacts(ctx, policy.FactSBOM, npmLib, npmDigest(tarball)); sb != nil || err != nil {
		t.Errorf("SBOM facts = %v, %v", sb, err)
	}
}

func TestStoredFactsFailures(t *testing.T) {
	ctx := t.Context()
	t.Run("store", func(t *testing.T) {
		f := provenance.NewFacts(failingStore{}, nil, nil)
		if _, err := f.StoredFacts(ctx, policy.FactAttestation, npmLib, ""); err == nil || !strings.Contains(err.Error(), "list failed") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("missing blob", func(t *testing.T) {
		w := newWorld(t)
		bundle := []byte(`{"gone":1}`)
		a := w.put(t, npmLib, npmDigest(tarball), bundle)
		if err := w.blobs.Delete(ctx, a.BundleDigest); err != nil {
			t.Fatal(err)
		}
		if _, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball)); !errors.Is(err, blob.ErrNotFound) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("size differs", func(t *testing.T) {
		w := newWorld(t)
		bundle := []byte(`{"size":1}`)
		sum := blob.Digest(sha256.Sum256(bundle))
		info, err := w.blobs.Put(ctx, bytes.NewReader(bundle), sum)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.store.PutAttestation(ctx, meta.Attestation{Coordinates: npmLib, ArtifactDigest: npmDigest(tarball), BundleDigest: sum,
			BundleSize: 3, Source: "upload", Result: json.RawMessage("{}"), CreatedAt: time.Now(), Pin: info.Pin}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball)); err == nil || !strings.Contains(err.Error(), "is not the 3 bytes recorded") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("read fails", func(t *testing.T) {
		w := newWorld(t)
		w.put(t, npmLib, npmDigest(tarball), []byte(`{"x":1}`))
		f := provenance.NewFacts(w.store, brokenBlobs{w.blobs}, nil)
		if _, err := f.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball)); err == nil || !strings.Contains(err.Error(), "disk on fire") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("one source fails", func(t *testing.T) {
		ok := sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
			return []provenance.Bundle{{Data: []byte(`{"ok":1}`), Source: "upstream"}}, nil
		})
		bad := sourceFunc(func(context.Context, coord.Coordinates, string) ([]provenance.Bundle, error) {
			return nil, errors.New("upstream down")
		})
		w := newWorld(t, bad, ok)
		facts, err := w.facts.StoredFacts(ctx, policy.FactAttestation, npmLib, npmDigest(tarball))
		if len(facts) != 1 || err == nil || !strings.Contains(err.Error(), "upstream down") {
			t.Errorf("facts %v, err %v", facts, err)
		}
	})
}

type failingStore struct{}

func (failingStore) ListAttestations(context.Context, coord.Coordinates) ([]meta.Attestation, error) {
	return nil, errors.New("list failed")
}

// brokenBlobs fails every read after opening it.
type brokenBlobs struct{ blob.Store }

func (b brokenBlobs) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	rc, info, err := b.Store.Get(ctx, d)
	if err != nil {
		return nil, info, err
	}
	_ = rc.Close()
	return io.NopCloser(errReader{}), info, nil
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

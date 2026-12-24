package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var clock = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func newIngester(t *testing.T) (*Ingester, *testutil.Store, blob.Store) {
	t.Helper()
	blobs, err := blob.NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewStore()
	testutil.Pin(blobs, store)
	return NewIngester(store, blobs, func() time.Time { return clock }), store, blobs
}

func subject(t *testing.T, c string) Subject {
	t.Helper()
	co, err := coord.Parse(c)
	if err != nil {
		t.Fatal(err)
	}
	return Subject{Coordinates: co, ArtifactDigest: blob.Sum([]byte("artifact")), Source: meta.SBOMSourceUpload, Actor: "ci"}
}

func TestIngest(t *testing.T) {
	ctx := context.Background()
	in, store, blobs := newIngester(t)
	doc := readFixture(t, "syft-cyclonedx.json")
	s := subject(t, "npm:acme-app@1.0.0")
	row, created, err := in.Ingest(ctx, s, meta.SBOMFormatCycloneDX, bytes.NewReader(doc))
	if err != nil || !created {
		t.Fatalf("Ingest = %+v, %v, %v", row, created, err)
	}
	if row.Coordinates != s.Coordinates || row.ArtifactDigest != s.ArtifactDigest || row.Format != "cyclonedx" || row.SpecVersion != "1.7" ||
		row.DocumentDigest != blob.Sum(doc) || row.DocumentSize != int64(len(doc)) || row.Components != 4 ||
		row.Source != "upload" || row.CreatedBy != "ci" || !row.CreatedAt.Equal(clock) || row.Tool != "syft [not provided]" {
		t.Errorf("row = %+v", row)
	}
	// The document is stored as received.
	rc, _, err := blobs.Get(ctx, row.DocumentDigest)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, doc) {
		t.Error("stored document differs")
	}
	comps, err := store.ListSBOMComponents(ctx, row.ID)
	if err != nil || len(comps) != 4 || comps[2].Name != "left-pad" {
		t.Errorf("components = %+v, %v", comps, err)
	}
	// Again: the same row, not new.
	again, created, err := in.Ingest(ctx, s, meta.SBOMFormatCycloneDX, bytes.NewReader(doc))
	if err != nil || created || again.ID != row.ID {
		t.Errorf("repeat = %+v, %v, %v", again, created, err)
	}
	// A document with no components is stored with none.
	empty, _, err := in.Ingest(ctx, s, meta.SBOMFormatSPDX, strings.NewReader(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}`))
	if err != nil || empty.Components != 0 {
		t.Errorf("empty = %+v, %v", empty, err)
	}
}

func TestIngestRefused(t *testing.T) {
	ctx := context.Background()
	in, store, blobs := newIngester(t)
	s := subject(t, "npm:acme-app@1.0.0")
	bad := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"version":"1"}]}`
	if _, _, err := in.Ingest(ctx, s, meta.SBOMFormatCycloneDX, strings.NewReader(bad)); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid: err = %v, want ErrInvalid", err)
	}
	if ok, _ := blobs.Exists(ctx, blob.Sum([]byte(bad))); ok {
		t.Error("a refused document was stored")
	}
	if _, _, err := in.Ingest(ctx, s, "swid", strings.NewReader(`{}`)); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unsupported: err = %v", err)
	}
	// The store's refusal: coordinates without a version.
	noVersion := s
	noVersion.Coordinates.Version = ""
	if _, _, err := in.Ingest(ctx, noVersion, meta.SBOMFormatCycloneDX, bytes.NewReader(readFixture(t, "syft-cyclonedx.json"))); !errors.Is(err, meta.ErrInvalid) {
		t.Errorf("store refusal: err = %v, want meta.ErrInvalid", err)
	}
	if l, _ := store.ListSBOMsByDigest(ctx, s.ArtifactDigest); len(l) != 0 {
		t.Errorf("stored %+v", l)
	}
	// A reader failure is reported as itself.
	boom := errors.New("boom")
	if _, _, err := in.Ingest(ctx, s, meta.SBOMFormatCycloneDX, iotest.ErrReader(boom)); !errors.Is(err, boom) {
		t.Errorf("reader failure: err = %v", err)
	}
}

// failingBlobs is a blob store whose Put fails after reading a little.
type failingBlobs struct {
	blob.Store
	err error
}

func (f failingBlobs) Put(_ context.Context, r io.Reader, _ blob.Digest) (blob.Info, error) {
	_, _ = r.Read(make([]byte, 8))
	return blob.Info{}, f.err
}

func TestIngestBlobFailure(t *testing.T) {
	_, store, blobs := newIngester(t)
	boom := errors.New("disk full")
	in := NewIngester(store, failingBlobs{Store: blobs, err: boom}, nil)
	_, _, err := in.Ingest(context.Background(), subject(t, "npm:a@1"), meta.SBOMFormatCycloneDX,
		bytes.NewReader(readFixture(t, "syft-cyclonedx.json")))
	if !errors.Is(err, boom) || errors.Is(err, ErrInvalid) {
		t.Errorf("err = %v, want the blob store's", err)
	}
}

func statement(t *testing.T, predicateType string, predicate []byte, digests ...map[string]string) *sigstore.Statement {
	t.Helper()
	st := &sigstore.Statement{Type: sigstore.StatementTypeV1, PredicateType: predicateType, Predicate: predicate}
	for i, d := range digests {
		st.Subjects = append(st.Subjects, sigstore.Subject{Name: string(rune('a' + i)), Digest: d})
	}
	return st
}

func TestIngestStatement(t *testing.T) {
	ctx := context.Background()
	in, store, _ := newIngester(t)
	c := subject(t, "oci:acme/app@sha256:"+strings.Repeat("ab", 32)).Coordinates
	d1, d2 := blob.Sum([]byte("one")), blob.Sum([]byte("two"))
	st := statement(t, PredicateSPDX+"/v2.3", readFixture(t, "syft-spdx.json"),
		map[string]string{"sha256": d1.Hex()}, map[string]string{"sha256": d2.Hex()})
	row, created, err := in.IngestStatement(ctx, c, d1, st, "verifier")
	if err != nil || !created || row.ArtifactDigest != d1 || row.Source != meta.SBOMSourceAttestation || row.Format != "spdx" || row.CreatedBy != "verifier" {
		t.Fatalf("IngestStatement = %+v, %v, %v", row, created, err)
	}
	// Only the artifact asked for, not the statement's other subject.
	if l, _ := store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: c}); len(l) != 1 {
		t.Errorf("stored %d", len(l))
	}
	for name, tt := range map[string]struct {
		st   *sigstore.Statement
		want error
	}{
		"provenance":   {statement(t, "https://slsa.dev/provenance/v1", []byte(`{}`), map[string]string{"sha256": d1.Hex()}), ErrUnsupported},
		"bad document": {statement(t, PredicateCycloneDX, []byte(`{}`), map[string]string{"sha256": d1.Hex()}), ErrInvalid},
	} {
		if _, _, err := in.IngestStatement(ctx, c, d1, tt.st, "verifier"); !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tt.want)
		}
	}
}

// An Attacher logs what it could not store and returns nothing, stores
// nothing for a statement that carries no SBOM, and gives up its wait for a
// slot when the request ends.
func TestAttacher(t *testing.T) {
	in, store, _ := newIngester(t)
	var log bytes.Buffer
	a := NewAttacher(in, slog.New(slog.NewTextHandler(&log, nil)))
	c := subject(t, "npm:acme-app@1.0.0").Coordinates
	d := blob.Sum([]byte("one"))
	sha := map[string]string{"sha256": d.Hex()}
	stored := func() int {
		l, err := store.ListSBOMs(t.Context(), meta.SBOMFilter{Coordinates: c})
		if err != nil {
			t.Fatal(err)
		}
		return len(l)
	}
	step := func(name string, rows int, logged string, f func()) {
		t.Helper()
		log.Reset()
		f()
		if n := stored(); n != rows {
			t.Errorf("%s: %d SBOMs, want %d", name, n, rows)
		}
		if s := log.String(); (logged == "") != (s == "") || !strings.Contains(s, logged) {
			t.Errorf("%s: logged %q, want %q", name, s, logged)
		}
	}
	good := statement(t, PredicateSPDX, readFixture(t, "syft-spdx.json"), sha)
	read := func(name string) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(readFixture(t, name))), nil }
	}
	step("no SBOM", 0, "", func() {
		a.AttachStatement(t.Context(), c, d, statement(t, "https://slsa.dev/provenance/v1", []byte(`{}`), sha), "ci")
	})
	step("refused", 0, "level=WARN", func() { a.AttachStatement(t.Context(), c, d, statement(t, PredicateSPDX, []byte(`{}`), sha), "ci") })
	step("unknown media type", 0, "level=WARN", func() { a.AttachDocument(t.Context(), c, d, "text/plain", read("syft-spdx.json"), "ci") })
	step("unreadable", 0, "level=ERROR", func() {
		a.AttachDocument(t.Context(), c, d, MediaTypeSPDX, func() (io.ReadCloser, error) { return nil, errors.New("disk gone") }, "ci")
	})
	step("no slot", 0, "context canceled", func() {
		for range cap(a.slots) {
			a.slots <- struct{}{}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		a.AttachStatement(ctx, c, d, good, "ci")
		for range cap(a.slots) {
			<-a.slots
		}
	})
	step("statement", 1, "indexed an attached SBOM", func() { a.AttachStatement(t.Context(), c, d, good, "ci") })
	step("again", 1, "", func() { a.AttachStatement(t.Context(), c, d, good, "ci") })
	step("document", 2, "source=oci-referrer", func() { a.AttachDocument(t.Context(), c, d, MediaTypeCycloneDX, read("syft-cyclonedx.json"), "ci") })
	NewAttacher(in, nil).AttachStatement(t.Context(), c, d, statement(t, PredicateSPDX, []byte(`{}`), sha), "ci")
}

func TestFacts(t *testing.T) {
	ctx := context.Background()
	in, store, blobs := newIngester(t)
	doc := readFixture(t, "syft-cyclonedx.json")
	s := subject(t, "npm:acme-app@1.0.0")
	row, _, err := in.Ingest(ctx, s, meta.SBOMFormatCycloneDX, bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	f := NewFacts(store, blobs)
	var _ policy.Facts = f
	for name, digest := range map[string]string{"any artifact": "", "this artifact": s.ArtifactDigest.String()} {
		facts, err := f.StoredFacts(ctx, policy.FactSBOM, s.Coordinates, digest)
		if err != nil || len(facts) != 1 {
			t.Fatalf("%s: facts = %+v, %v", name, facts, err)
		}
		got := facts[0]
		if got.Kind != policy.FactSBOM || got.Digest != s.ArtifactDigest.String() || got.Source != "upload" ||
			!got.RecordedAt.Equal(row.CreatedAt) || !bytes.Equal(got.Data, doc) {
			t.Errorf("%s: fact = %+v", name, got)
		}
	}
	for name, tt := range map[string]struct {
		kind   policy.FactKind
		digest string
	}{
		"attestations":     {policy.FactAttestation, ""},
		"sha512":           {policy.FactSBOM, "sha512:" + strings.Repeat("00", 64)},
		"other artifact":   {policy.FactSBOM, blob.Sum([]byte("x")).String()},
		"malformed digest": {policy.FactSBOM, "nope"},
	} {
		if facts, err := f.StoredFacts(ctx, tt.kind, s.Coordinates, tt.digest); err != nil || len(facts) != 0 {
			t.Errorf("%s: facts = %+v, %v; want none", name, facts, err)
		}
	}

	// A document missing from the blob store is an error, not silence.
	empty, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lost := NewFacts(store, empty)
	if _, err := lost.StoredFacts(ctx, policy.FactSBOM, s.Coordinates, ""); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("lost document: err = %v", err)
	}
	broken := NewFacts(failingList{store}, blobs)
	if _, err := broken.StoredFacts(ctx, policy.FactSBOM, s.Coordinates, ""); err == nil {
		t.Error("store failure: no error")
	}
}

// failingList is an SBOM store whose listing fails.
type failingList struct{ meta.SBOMs }

func (failingList) ListSBOMs(context.Context, meta.SBOMFilter) ([]meta.SBOM, error) {
	return nil, errors.New("store down")
}

// The Ingester's errors carry the coordinates, and a JSON-ish document
// that is valid but not an SBOM names what is missing.
func TestIngestErrorText(t *testing.T) {
	in, _, _ := newIngester(t)
	_, _, err := in.Ingest(context.Background(), subject(t, "npm:a@1"), meta.SBOMFormatCycloneDX, strings.NewReader(`{"a":1}`))
	var syntax *json.SyntaxError
	if err == nil || errors.As(err, &syntax) || !strings.Contains(err.Error(), "bomFormat") {
		t.Errorf("err = %v", err)
	}
}

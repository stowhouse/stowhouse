package meta

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The conformance suite of the blob scrub's store (ADR 0080), held by
// Postgres (TestPostgresBlobScrub) and the in-memory store
// (TestInMemoryBlobScrub).

// BlobScrubConformance are the suite's tests by name.
var BlobScrubConformance = map[string]func(t *testing.T, s Store){
	"State":     testBlobScrubState,
	"Findings":  testBlobScrubFindings,
	"Referrers": testBlobScrubReferrers,
}

// TestPostgresBlobScrub runs the suite on Postgres.
func TestPostgresBlobScrub(t *testing.T) {
	testDSN(t)
	for name, fn := range BlobScrubConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

func testBlobScrubState(t *testing.T, s Store) {
	ctx := context.Background()
	if st, err := s.BlobScrubState(ctx); err != nil || st != (BlobScrubState{}) {
		t.Fatalf("state of a new store = %+v, %v; want none", st, err)
	}
	at := t0.Truncate(time.Microsecond) // what Postgres keeps
	running := BlobScrubState{StartedAt: at, Position: gcDigest(t, "at"),
		Counts:        BlobScrubCounts{Blobs: 1, Bytes: 2, Mismatched: 3, Missing: 4, Unreadable: 5},
		LastStartedAt: at.Add(-2 * time.Hour), LastCompletedAt: at.Add(-time.Hour),
		Last: BlobScrubCounts{Blobs: 6, Bytes: 7, Mismatched: 8, Missing: 9, Unreadable: 10}}
	idle := BlobScrubState{LastStartedAt: at, LastCompletedAt: at.Add(time.Hour), Last: running.Counts}
	for _, want := range []BlobScrubState{running, idle} {
		if err := s.SaveBlobScrubState(ctx, want); err != nil {
			t.Fatal(err)
		}
		if got, err := s.BlobScrubState(ctx); err != nil || got != want {
			t.Errorf("state = %+v, %v\nwant %+v", got, err, want)
		}
	}
}

func testBlobScrubFindings(t *testing.T, s Store) {
	ctx := context.Background()
	a, b, c := gcDigest(t, "a"), gcDigest(t, "b"), gcDigest(t, "c")
	record := func(d blob.Digest, problem, detail string, stored, fresh bool) {
		t.Helper()
		gotStored, gotFresh, err := s.RecordBlobProblem(ctx, d, problem, detail, 2)
		if err != nil || gotStored != stored || gotFresh != fresh {
			t.Fatalf("RecordBlobProblem(%s) = %v, %v, %v; want %v, %v", problem, gotStored, gotFresh, err, stored, fresh)
		}
	}
	list := func(before time.Time) []BlobScrubFinding {
		t.Helper()
		fs, err := s.BlobScrubFindings(ctx, before, 10)
		if err != nil {
			t.Fatal(err)
		}
		return fs
	}
	record(a, BlobUnreadable, "one", true, true)
	time.Sleep(2 * time.Millisecond)
	record(b, BlobMissing, "nul \x00 and \xff "+strings.Repeat("é", MaxBlobScrubDetail), true, true)
	// The limit refuses a third, never an update.
	record(c, BlobMismatch, "", false, true)
	between := gcNow(t, s)
	time.Sleep(2 * time.Millisecond)
	record(a, BlobUnreadable, "two", true, false)
	record(a, BlobMismatch, "three", true, true)

	fs := list(time.Time{})
	if len(fs) != 2 || fs[0].Digest != b || fs[1].Digest != a {
		t.Fatalf("findings = %+v, want b then a", fs)
	}
	if f := fs[1]; f.Problem != BlobMismatch || f.Detail != "three" || !f.CheckedAt.After(f.FoundAt) {
		t.Errorf("a = %+v", f)
	}
	if f := fs[0]; len(f.Detail) > MaxBlobScrubDetail || !strings.HasPrefix(f.Detail, "nul ? and ? é") {
		t.Errorf("b's detail is %d bytes: %.20q", len(f.Detail), f.Detail)
	}
	if fs := list(between); len(fs) != 1 || fs[0].Digest != b {
		t.Errorf("findings not checked since = %+v, want b", fs)
	}
	if fs, err := s.BlobScrubFindings(ctx, time.Time{}, 1); err != nil || len(fs) != 1 {
		t.Errorf("limit 1 = %+v, %v", fs, err)
	}

	for _, want := range []bool{true, false} {
		if got, err := s.ResolveBlobProblem(ctx, b); err != nil || got != want {
			t.Errorf("ResolveBlobProblem = %v, %v; want %v", got, err, want)
		}
	}
	record(c, BlobMismatch, "", true, true)

	for what, err := range map[string]error{
		"zero digest":     second(s.RecordBlobProblem(ctx, blob.Digest{}, BlobMissing, "", 1)),
		"unknown problem": second(s.RecordBlobProblem(ctx, a, "odd", "", 1)),
		"zero limit":      second(s.RecordBlobProblem(ctx, a, BlobMissing, "", 0)),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", what, err)
		}
	}
	if _, err := s.BlobScrubFindings(ctx, time.Time{}, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("findings with limit 0: %v", err)
	}
}

func second(_, _ bool, err error) error { return err }

// testBlobScrubReferrers: the names of what references a blob, ordered and
// bounded; none for a blob nothing references.
func testBlobScrubReferrers(t *testing.T, s Store) {
	ctx := context.Background()
	d := gcDigest(t, "shared")
	if refs, more, err := s.BlobReferrers(ctx, d, 5); err != nil || more || len(refs) != 0 {
		t.Fatalf("referrers of an unreferenced blob = %+v, %v, %v", refs, more, err)
	}
	p, _ := gcPin(t, s, d, time.Hour)
	for _, f := range []string{"b.whl", "a.whl"} {
		if err := s.PutArtifact(ctx, gcArtifact(t, d, f, p)); err != nil {
			t.Fatal(err)
		}
	}
	for _, repo := range []string{"oci2", "oci1"} {
		if err := s.LinkOCIBlob(ctx, OCIBlobLink{Repo: repo, Name: "app", Digest: d, CreatedAt: t0, CreatedBy: "ci", Pin: p}); err != nil {
			t.Fatal(err)
		}
	}
	art := gcArtifact(t, d, "a.whl", p)
	name := art.Coordinates.Name + "@" + art.Coordinates.Version + " "
	want := []BlobReferrer{
		{Source: "artifacts.digest", Repo: art.Repo, Name: name + "a.whl"},
		{Source: "artifacts.digest", Repo: art.Repo, Name: name + "b.whl"},
		{Source: "oci_blob_links.digest", Repo: "oci1", Name: "app"},
		{Source: "oci_blob_links.digest", Repo: "oci2", Name: "app"},
	}
	for limit := 1; limit <= 5; limit++ {
		n := min(limit, len(want))
		refs, more, err := s.BlobReferrers(ctx, d, limit)
		if err != nil || !slices.Equal(refs, want[:n]) || more != (limit < len(want)) {
			t.Errorf("limit %d = %+v, %v, %v; want %+v", limit, refs, more, err, want[:n])
		}
	}
	if _, _, err := s.BlobReferrers(ctx, blob.Digest{}, 5); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero digest: %v", err)
	}
	if _, _, err := s.BlobReferrers(ctx, d, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0: %v", err)
	}
}

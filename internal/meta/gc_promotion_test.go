package meta

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// publishUnpinned publishes version of name in repo with one file of
// content, pinned for the publish as a Put would, and returns the stored
// files. Its pin is gone: only the rows keep the blob.
func publishUnpinned(t *testing.T, s Store, repo, name, version, content string) []HostedFile {
	t.Helper()
	ctx := context.Background()
	f := hostedFile(name+"-"+version+".tgz", content)
	pin, release := gcPinHeld(t, s, f.Digest)
	f.Pin = pin
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: name,
		Version: &HostedVersion{Version: version, Metadata: []byte(`{}`)}, Files: []HostedFile{f},
		Claim: true, Actor: "ci", Time: t0}); err != nil {
		t.Fatalf("publish %s %s %s: %v", repo, name, version, err)
	}
	release()
	files, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: repo, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// blobRefs are the registered columns with a row naming d.
func blobRefs(t *testing.T, s Store, d blob.Digest) []string {
	t.Helper()
	e, err := s.ExplainBlob(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	return e.References
}

// testPromotionVersusDeleting promotes (a copy, and a move) a version
// whose file's blob GC is deleting: the promotion expected the file, but
// the source dropped it and A then decided on the unreferenced digest.
// The promotion must be refused (ErrSourceChanged, wrapping the guard's
// ErrBlobUnpinned) and write nothing, so no row names the deleted blob.
func testPromotionVersusDeleting(t *testing.T, s Store) {
	ctx := context.Background()
	for _, move := range []bool{false, true} {
		name := "copy"
		if move {
			name = "move"
		}
		files := publishUnpinned(t, s, "staging", name, "1.0.0", t.Name()+name)
		d := files[0].Digest
		p := promotion(s, "staging", "prod", name, "1.0.0", files)
		p.Move = move
		if _, err := s.DeleteHostedVersion(ctx, "staging", name, "1.0.0"); err != nil {
			t.Fatal(err)
		}
		if n, err := s.MarkBlobs(ctx, []GCMark{{Digest: d, Size: files[0].Size, MTime: t0}}); err != nil || n != 1 {
			t.Fatalf("%s: mark = %d, %v", name, n, err)
		}
		run := gcRun(t, s)
		dec := gcDecide(t, s, *gcCandidate(t, s, d), run, time.Hour)
		if !dec.Proceed {
			t.Fatalf("%s: A = %+v", name, dec)
		}
		_, err := s.PromoteHosted(ctx, p)
		if !errors.Is(err, ErrSourceChanged) || !errors.Is(err, ErrBlobUnpinned) {
			t.Fatalf("%s: promotion during the delete = %v, want ErrSourceChanged and ErrBlobUnpinned", name, err)
		}
		if _, err := s.GetHostedFile(ctx, "prod", files[0].Path); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: the refused promotion wrote %s: %v", name, files[0].Path, err)
		}
		if err := s.FinishBlobDelete(ctx, run, d, dec.Deadline); err != nil {
			t.Fatal(err)
		}
		if refs := blobRefs(t, s, d); len(refs) != 0 {
			t.Fatalf("%s: references to the deleted blob: %v", name, refs)
		}
	}
}

// testPromotionVersusSweep moves a version back and forth between two
// repositories while a sweeper keeps trying to mark and delete its blob:
// the blob is referenced by one side or the other at every commit, so
// mark (and so A) never succeeds, and every move succeeds.
func testPromotionVersusSweep(t *testing.T, s Store) {
	ctx := context.Background()
	files := publishUnpinned(t, s, "staging", "lib", "1.0.0", t.Name())
	d := files[0].Digest
	const moves = 40
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	marks, deletes := 0, 0
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			n, err := s.MarkBlobs(ctx, []GCMark{{Digest: d, Size: files[0].Size, MTime: t0}})
			if err != nil {
				t.Errorf("mark: %v", err)
				return
			}
			marks += n
			if c := gcCandidate(t, s, d); c != nil && c.State == GCMarked {
				dec, err := s.DecideBlobDelete(ctx, *c, gcRun(t, s), 0, time.Hour)
				if err != nil {
					t.Errorf("decide: %v", err)
					return
				}
				if dec.Proceed {
					deletes++
				}
			}
		}
	}()
	from, to := "staging", "prod"
	for i := range moves {
		cur, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: from, Name: "lib"})
		if err != nil {
			t.Fatal(err)
		}
		p := promotion(s, from, to, "lib", "1.0.0", cur)
		p.Move = true
		if _, err := s.PromoteHosted(ctx, p); err != nil {
			t.Fatalf("move %d %s to %s: %v", i, from, to, err)
		}
		from, to = to, from
	}
	close(done)
	wg.Wait()
	if marks != 0 || deletes != 0 {
		t.Fatalf("a referenced blob was marked %d times and decided for deletion %d times", marks, deletes)
	}
	if refs := blobRefs(t, s, d); len(refs) == 0 {
		t.Fatal("no reference after the moves")
	}
}

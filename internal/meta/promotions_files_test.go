package meta

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// putFile stores content at path of repo, a file of no version, and
// returns it as stored.
func putFile(t *testing.T, s Store, repo, path, content string, at time.Time) HostedFile {
	t.Helper()
	ctx := context.Background()
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: path, Files: []HostedFile{hostedFile(path, content)},
		Claim: true, Redeploy: true, Actor: "ci", Time: at}); err != nil {
		t.Fatalf("put %s %s: %v", repo, path, err)
	}
	return genericFile(t, s, repo, path)
}

func genericFile(t *testing.T, s Store, repo, path string) HostedFile {
	t.Helper()
	f, err := s.GetHostedFile(context.Background(), repo, path)
	if err != nil {
		t.Fatalf("file %s %s: %v", repo, path, err)
	}
	return f
}

func filePromotion(from, to, path, toPath string, expect HostedFile) FilePromotion {
	return FilePromotion{From: from, To: to, Path: path, ToPath: toPath, Expect: expect, Actor: "promoter", Time: t0.Add(time.Hour)}
}

func noFile(t *testing.T, s Store, repo, path string) {
	t.Helper()
	if _, err := s.GetHostedFile(context.Background(), repo, path); !errors.Is(err, ErrNotFound) {
		t.Errorf("%s holds %s: %v", repo, path, err)
	}
}

func testPromotionFile(t *testing.T, s Store) {
	ctx := context.Background()
	src := putFile(t, s, "staging", "rc/app.tgz", "app", t0)
	if _, err := s.ChangeHostedProperties(ctx, "staging", "rc/app.tgz", "", PropertyChange{Set: Properties{"team": "web"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "staging", Name: "rc/app.tgz", At: t0.Add(time.Minute)}}, time.Second); err != nil {
		t.Fatal(err)
	}

	res, err := s.PromoteHostedFile(ctx, filePromotion("staging", "prod", "rc/app.tgz", "v1/app.tgz", src))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Promotion
	want := PromotedFile{Path: "v1/app.tgz", Digest: src.Digest, Size: 3, SourcePath: "rc/app.tgz"}
	if p.ID == 0 || p.Name != "v1/app.tgz" || p.Version != "" || p.Move || p.Replaced || !slices.Equal(p.Files, []PromotedFile{want}) || p.SourceName() != "rc/app.tgz" {
		t.Errorf("promotion = %+v", p)
	}
	f := genericFile(t, s, "prod", "v1/app.tgz")
	if f.Name != "v1/app.tgz" || f.Version != "" || f.Digest != src.Digest || f.ContentType != src.ContentType || !slices.Equal(f.SHA512, src.SHA512) ||
		!f.CreatedAt.Equal(us(t0)) || f.CreatedBy != "ci" || f.Properties["team"] != "web" {
		t.Errorf("copy = %+v", f)
	}
	genericFile(t, s, "staging", "rc/app.tgz")
	if c, err := s.GetHostedClaim(ctx, "prod", "v1/app.tgz"); err != nil || c.ClaimedBy != "promoter" {
		t.Errorf("claim = %+v, %v", c, err)
	}

	// The same bytes again are no promotion.
	if res, err = s.PromoteHostedFile(ctx, filePromotion("staging", "prod", "rc/app.tgz", "v1/app.tgz", src)); err != nil || !res.Unchanged || res.Promotion.ID != 0 {
		t.Errorf("again = %+v, %v", res, err)
	}
	log, err := s.ListPromotions(ctx, PromotionFilter{Name: "v1/app.tgz"})
	if err != nil || len(log) != 1 || !slices.Equal(log[0].Files, []PromotedFile{want}) {
		t.Fatalf("log = %+v, %v", log, err)
	}

	// The promotion is what the age of the copy counts from.
	rs, err := s.RetentionHostedFiles(ctx, "prod", "", 10)
	if err != nil || len(rs) != 1 || !rs[0].PromotedAt.Equal(us(t0.Add(time.Hour))) || !rs[0].LastAccessed.IsZero() {
		t.Errorf("retention = %+v, %v", rs, err)
	}
	var kept *RetentionKeptError
	cond := HostedFileCond{Repo: "prod", Path: "v1/app.tgz", Digest: src.Digest, CreatedAt: f.CreatedAt, AgeBefore: t0.Add(time.Minute)}
	if _, err := s.DeleteHostedFileIf(ctx, cond); !errors.As(err, &kept) || kept.Reason != KeptYoung {
		t.Errorf("deletion of a file just promoted: %v", err)
	}

	// Other bytes need Redeploy.
	other := putFile(t, s, "staging", "rc/app.tgz", "other", t0.Add(2*time.Hour))
	np := filePromotion("staging", "prod", "rc/app.tgz", "v1/app.tgz", other)
	var exists *ExistsError
	if _, err := s.PromoteHostedFile(ctx, np); !errors.As(err, &exists) || exists.Path != "v1/app.tgz" {
		t.Errorf("occupied path: %v", err)
	}
	np.Redeploy = true
	if res, err := s.PromoteHostedFile(ctx, np); err != nil || !res.Promotion.Replaced || genericFile(t, s, "prod", "v1/app.tgz").Digest != other.Digest {
		t.Errorf("redeploy = %+v, %v", res, err)
	}
}

func testPromotionFileMove(t *testing.T, s Store) {
	ctx := context.Background()
	src := putFile(t, s, "staging", "a.bin", "a", t0)
	if _, err := s.TouchAccess(ctx, []AccessTouch{{Repo: "staging", Name: "a.bin", At: t0.Add(time.Minute)}}, time.Second); err != nil {
		t.Fatal(err)
	}
	p := filePromotion("staging", "prod", "a.bin", "a.bin", src)
	p.Move = true
	res, err := s.PromoteHostedFile(ctx, p)
	if err != nil || !res.Promotion.Move || res.Promotion.Files[0].SourcePath != "" || res.Promotion.SourceName() != "a.bin" {
		t.Fatalf("move = %+v, %v", res, err)
	}
	noFile(t, s, "staging", "a.bin")
	genericFile(t, s, "prod", "a.bin")
	if _, err := s.PromoteHostedFile(ctx, p); !errors.Is(err, ErrNotFound) {
		t.Errorf("a second move: %v", err)
	}

	// The use of the file moved is not the next one's.
	putFile(t, s, "staging", "a.bin", "a", t0)
	if rs, err := s.RetentionHostedFiles(ctx, "staging", "", 10); err != nil || len(rs) != 1 || !rs[0].LastAccessed.IsZero() {
		t.Errorf("retention of the source = %+v, %v", rs, err)
	}

	// A target that has the bytes keeps its row; the source goes all the
	// same.
	if res, err = s.PromoteHostedFile(ctx, p); err != nil || !res.Unchanged || res.Promotion.ID == 0 || res.Promotion.Replaced {
		t.Errorf("move onto the same bytes = %+v, %v", res, err)
	}
	noFile(t, s, "staging", "a.bin")
	genericFile(t, s, "prod", "a.bin")

	// A refused move leaves the source.
	b := putFile(t, s, "staging", "a.bin", "b", t0)
	p.Expect = b
	if _, err := s.PromoteHostedFile(ctx, p); !errors.Is(err, ErrConflict) {
		t.Errorf("move onto other bytes: %v", err)
	}
	p.Redeploy, p.MaxBytes = true, 0
	big := putFile(t, s, "staging", "big.bin", "0123456789", t0)
	q := filePromotion("staging", "prod", "big.bin", "big.bin", big)
	q.Move, q.MaxBytes = true, 5
	var qe *QuotaError
	if _, err := s.PromoteHostedFile(ctx, q); !errors.As(err, &qe) {
		t.Errorf("move over the quota: %v", err)
	}
	genericFile(t, s, "staging", "a.bin")
	genericFile(t, s, "staging", "big.bin")
	noFile(t, s, "prod", "big.bin")
}

func testPromotionFileChanged(t *testing.T, s Store) {
	ctx := context.Background()
	old := putFile(t, s, "staging", "a.bin", "a", t0)
	putFile(t, s, "staging", "a.bin", "b", t0.Add(time.Minute))
	for _, move := range []bool{false, true} {
		p := filePromotion("staging", "prod", "a.bin", "a.bin", old)
		p.Move = move
		if _, err := s.PromoteHostedFile(ctx, p); !errors.Is(err, ErrSourceChanged) {
			t.Errorf("move %v of a replaced file: %v", move, err)
		}
	}
	noFile(t, s, "prod", "a.bin")
	ok := filePromotion("staging", "prod", "a.bin", "a.bin", old)
	for name, change := range map[string]func(*FilePromotion){
		"no path":    func(p *FilePromotion) { p.Path = "" },
		"no target":  func(p *FilePromotion) { p.ToPath = "" },
		"no actor":   func(p *FilePromotion) { p.Actor = "" },
		"same repo":  func(p *FilePromotion) { p.To = p.From },
		"no time":    func(p *FilePromotion) { p.Time = time.Time{} },
		"no digest":  func(p *FilePromotion) { p.Expect.Digest = [32]byte{} },
		"unstorable": func(p *FilePromotion) { p.ToPath = "a\x00b" },
	} {
		p := ok
		change(&p)
		if _, err := s.PromoteHostedFile(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// testPromotionFileConcurrent moves one file back and forth, from both
// sides at once, while others write, delete and copy it: at the end of
// every step either a side holds the bytes or a delete took them.
func testPromotionFileConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	src := putFile(t, s, "east", "a.bin", "a", t0)
	const n = 8
	errs := make([]error, n)
	moved := make([]bool, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			p := filePromotion("east", "west", "a.bin", "a.bin", src)
			p.Move = true
			res, err := s.PromoteHostedFile(ctx, p)
			errs[i], moved[i] = err, err == nil && res.Promotion.ID != 0
		})
	}
	wg.Wait()
	wins := 0
	for i := range n {
		if moved[i] {
			wins++
		} else if !errors.Is(errs[i], ErrNotFound) && !errors.Is(errs[i], ErrSourceChanged) {
			t.Errorf("loser: %v", errs[i])
		}
	}
	if wins != 1 {
		t.Errorf("%d moves of one file, want 1", wins)
	}
	genericFile(t, s, "west", "a.bin")

	// Opposite directions, renames, a redeploy and a delete in between:
	// clean outcomes, and the file is not lost but to the delete.
	for round := range 10 {
		e, w := putFile(t, s, "east", "x", "same", t0), putFile(t, s, "west", "x", "same", t0)
		run := []func() error{
			func() error {
				p := filePromotion("east", "west", "x", "x", e)
				p.Move = true
				_, err := s.PromoteHostedFile(ctx, p)
				return err
			},
			func() error {
				p := filePromotion("west", "east", "x", "x", w)
				p.Move = true
				_, err := s.PromoteHostedFile(ctx, p)
				return err
			},
			func() error {
				p := filePromotion("west", "east", "x", "y", w)
				p.Redeploy = true
				_, err := s.PromoteHostedFile(ctx, p)
				return err
			},
		}
		if round%2 == 1 {
			run = append(run, func() error { _, err := s.DeleteHostedFile(ctx, "east", "x"); return err })
		}
		for i, fn := range run {
			wg.Go(func() {
				if err := fn(); err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrConflict) {
					t.Errorf("round %d, racer %d: %v", round, i, err)
				}
			})
		}
		wg.Wait()
		if round%2 == 0 {
			_, e1 := s.GetHostedFile(ctx, "east", "x")
			_, e2 := s.GetHostedFile(ctx, "west", "x")
			if e1 != nil && e2 != nil {
				t.Fatalf("round %d: both moves removed the file: %v, %v", round, e1, e2)
			}
		}
	}
}

// testPromotionFileVersusDeleting is testPromotionVersusDeleting for a
// generic file.
func testPromotionFileVersusDeleting(t *testing.T, s Store) {
	ctx := context.Background()
	for _, move := range []bool{false, true} {
		path := map[bool]string{false: "copy.bin", true: "move.bin"}[move]
		f := hostedFile(path, t.Name()+path)
		pin, release := gcPinHeld(t, s, f.Digest)
		f.Pin = pin
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "staging", Name: path, Files: []HostedFile{f}, Claim: true, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
		release()
		p := filePromotion("staging", "prod", path, path, genericFile(t, s, "staging", path))
		p.Move = move
		if _, err := s.DeleteHostedFile(ctx, "staging", path); err != nil {
			t.Fatal(err)
		}
		gcDeleting(t, s, f.Digest, time.Hour)
		if _, err := s.PromoteHostedFile(ctx, p); !errors.Is(err, ErrSourceChanged) || !errors.Is(err, ErrBlobUnpinned) {
			t.Errorf("%s during the delete = %v, want ErrSourceChanged and ErrBlobUnpinned", path, err)
		}
		noFile(t, s, "prod", path)
	}
}

// testPromotionFileVersusSweep is testPromotionVersusSweep for a generic
// file: the blob of a file moved back and forth is referenced at every
// commit, so a sweep never gets to mark it.
func testPromotionFileVersusSweep(t *testing.T, s Store) {
	ctx := context.Background()
	f := hostedFile("a.bin", t.Name())
	pin, release := gcPinHeld(t, s, f.Digest)
	f.Pin = pin
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "staging", Name: "a.bin", Files: []HostedFile{f}, Claim: true, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	release()
	done := make(chan struct{})
	marks := 0
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			n, err := s.MarkBlobs(ctx, []GCMark{{Digest: f.Digest, Size: f.Size, MTime: t0}})
			if err != nil {
				t.Errorf("mark: %v", err)
				return
			}
			marks += n
		}
	})
	from, to := "staging", "prod"
	for i := range 40 {
		p := filePromotion(from, to, "a.bin", "a.bin", genericFile(t, s, from, "a.bin"))
		p.Move = true
		if _, err := s.PromoteHostedFile(ctx, p); err != nil {
			t.Errorf("move %d: %v", i, err)
			break
		}
		from, to = to, from
	}
	close(done)
	wg.Wait()
	if marks != 0 {
		t.Errorf("a referenced blob was marked %d times", marks)
	}
}

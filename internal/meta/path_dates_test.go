package meta

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// PathDateConformance exposes the path date tests to the external test
// package, for the in-memory store format handler tests use.
var PathDateConformance = map[string]func(t *testing.T, s Store){
	"PathDate":           testPathDate,
	"PathDateConcurrent": testPathDateConcurrent,
	"PathDateValidation": testPathDateValidation,
}

func testPathDate(t *testing.T, s Store) {
	ctx := context.Background()
	const p = "pool/main/h/hello/hello_2.10-3_amd64.deb"
	a, b, c := blob.Sum([]byte("a")), blob.Sum([]byte("b")), blob.Sum([]byte("c"))
	sec := t0.Truncate(time.Second)
	at := sec.Add(300 * time.Millisecond)
	got, err := s.PathDate(ctx, "debian", p, a, at)
	if err != nil || !got.Equal(sec) || got.Location() != time.UTC {
		t.Fatalf("first PathDate = %v, %v; want %v in UTC", got, err, sec)
	}
	// The record is kept, whatever candidate a later caller brings.
	for _, cand := range []time.Time{at.Add(time.Hour), at.Add(-time.Hour)} {
		if got, err := s.PathDate(ctx, "debian", p, a, cand); err != nil || !got.Equal(sec) {
			t.Errorf("PathDate with candidate %v = %v, %v; want %v", cand, got, err, sec)
		}
	}
	// Another content of the path, cached in the same second, gets the
	// next free second, and a third the one after.
	if got, err := s.PathDate(ctx, "debian", p, b, at.Add(600*time.Millisecond)); err != nil || !got.Equal(sec.Add(time.Second)) {
		t.Errorf("second content = %v, %v; want %v", got, err, sec.Add(time.Second))
	}
	if got, err := s.PathDate(ctx, "debian", p, c, at); err != nil || !got.Equal(sec.Add(2*time.Second)) {
		t.Errorf("third content = %v, %v; want %v", got, err, sec.Add(2*time.Second))
	}
	if got, err := s.PathDate(ctx, "debian", p, b, at); err != nil || !got.Equal(sec.Add(time.Second)) {
		t.Errorf("second content again = %v, %v; want %v", got, err, sec.Add(time.Second))
	}
	// The same content at another path, and the same path in another
	// repository, are dated on their own.
	for _, k := range [][2]string{{"debian", "pool/main/h/hello/hello_2.10-3_arm64.deb"}, {"debian-2", p}} {
		if got, err := s.PathDate(ctx, k[0], k[1], b, at); err != nil || !got.Equal(sec) {
			t.Errorf("PathDate(%s, %s) = %v, %v; want %v", k[0], k[1], got, err, sec)
		}
	}
}

func testPathDateConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const n = 12
	contents := []blob.Digest{blob.Sum([]byte("a")), blob.Sum([]byte("b")), blob.Sum([]byte("c")), blob.Sum([]byte("d"))}
	got := make([]time.Time, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			// Four contents, three callers each, one candidate second.
			got[i], errs[i] = s.PathDate(ctx, "debian", "pool/x.deb", contents[i%4], t0.Add(time.Duration(i)*time.Millisecond))
		})
	}
	wg.Wait()
	held := map[time.Time]int{}
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if !got[i].Equal(got[i%4]) {
			t.Fatalf("callers of content %d disagree: %v and %v", i%4, got[i%4], got[i])
		}
		if i < 4 {
			held[got[i]]++
		}
	}
	if len(held) != 4 {
		t.Fatalf("four contents hold %d seconds: %v", len(held), held)
	}
}

func testPathDateValidation(t *testing.T, s Store) {
	ctx := context.Background()
	d := blob.Sum([]byte("a"))
	for name, call := range map[string]func() error{
		"no repo":   func() error { _, err := s.PathDate(ctx, "", "p", d, t0); return err },
		"no path":   func() error { _, err := s.PathDate(ctx, "r", "", d, t0); return err },
		"no digest": func() error { _, err := s.PathDate(ctx, "r", "p", blob.Digest{}, t0); return err },
		"no time":   func() error { _, err := s.PathDate(ctx, "r", "p", d, time.Time{}); return err },
		"NUL path":  func() error { _, err := s.PathDate(ctx, "r", "p\x00", d, t0); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	// A path whose seconds after the candidate are all taken is refused,
	// not dated far from its time.
	for i := range 64 {
		if _, err := s.PathDate(ctx, "full", "p", blob.Sum([]byte{byte(i)}), t0); err != nil {
			t.Fatalf("content %d: %v", i, err)
		}
	}
	if _, err := s.PathDate(ctx, "full", "p", blob.Sum([]byte("one more")), t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("65th content in one second: err = %v, want ErrInvalid", err)
	}
}

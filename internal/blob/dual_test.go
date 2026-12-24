package blob_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// recorded is an FS that counts its listings and can fail its reads.
type recorded struct {
	*blob.FS
	lists  int
	err    error
	delErr error
}

func (r *recorded) List(ctx context.Context, after blob.Digest, limit int) ([]blob.Info, error) {
	r.lists++
	return r.FS.List(ctx, after, min(limit, 3)) // Pages may be short.
}

func (r *recorded) Stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	if r.err != nil {
		return blob.Info{}, r.err
	}
	return r.FS.Stat(ctx, d)
}

func (r *recorded) Delete(ctx context.Context, d blob.Digest) error {
	if r.delErr != nil {
		return r.delErr
	}
	return r.FS.Delete(ctx, d)
}

func newDual(t *testing.T) (d *blob.Dual, first, second *recorded) {
	t.Helper()
	open := func() *recorded {
		s, err := blob.NewFS(t.Context(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return &recorded{FS: s}
	}
	first, second = open(), open()
	d = blob.NewDual(first, second)
	t.Cleanup(func() { _ = d.Close() })
	return d, first, second
}

func put(t *testing.T, s blob.Store, content string) blob.Digest {
	t.Helper()
	i, err := s.Put(t.Context(), strings.NewReader(content), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	return i.Digest
}

func TestDualReads(t *testing.T) {
	d, first, second := newDual(t)
	var fallbacks []bool
	d.SetFallbackHook(func(found bool) { fallbacks = append(fallbacks, found) })
	inFirst, inSecond, nowhere := put(t, first, "in first"), put(t, second, "in second"), blob.Sum([]byte("nowhere"))

	for dig, want := range map[blob.Digest]string{inFirst: "in first", inSecond: "in second"} {
		rc, info, err := d.Get(t.Context(), dig)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || string(b) != want || info.Size != int64(len(want)) {
			t.Errorf("Get = %q, %+v, %v; want %q", b, info, err, want)
		}
		rc, _, err = d.GetRange(t.Context(), dig, 3, 2)
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(rc)
		_ = rc.Close()
		if string(b) != want[3:5] {
			t.Errorf("GetRange = %q", b)
		}
		if ok, err := d.Exists(t.Context(), dig); !ok || err != nil {
			t.Errorf("Exists = %t, %v", ok, err)
		}
	}
	if !slices.Equal(fallbacks, []bool{true, true, true}) {
		t.Errorf("fallbacks = %v, want three that found the blob", fallbacks)
	}
	fallbacks = nil
	if _, _, err := d.Get(t.Context(), nowhere); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("Get of a missing blob = %v", err)
	}
	if ok, err := d.Exists(t.Context(), nowhere); ok || err != nil {
		t.Errorf("Exists of a missing blob = %t, %v", ok, err)
	}
	if !slices.Equal(fallbacks, []bool{false, false}) {
		t.Errorf("fallbacks = %v, want two that did not", fallbacks)
	}

	// A store that fails is not a store without the blob, on either side.
	broken := errors.New("bucket gone")
	first.err = broken
	if _, err := d.Stat(t.Context(), inSecond); !errors.Is(err, broken) {
		t.Errorf("Stat with a failing first store = %v", err)
	}
	first.err, second.err = nil, broken
	if _, err := d.Stat(t.Context(), nowhere); !errors.Is(err, broken) || errors.Is(err, blob.ErrNotFound) {
		t.Errorf("Stat with a failing second store = %v", err)
	}
	if ok, err := d.Exists(t.Context(), nowhere); ok || !errors.Is(err, broken) {
		t.Errorf("Exists with a failing second store = %t, %v", ok, err)
	}
}

// TestDualWrites checks a blob only the second store has is stored in the
// first when it is put again, and that a delete is of both.
func TestDualWrites(t *testing.T) {
	d, first, second := newDual(t)
	x := put(t, second, "x")
	put(t, d, "x")
	if ok, _ := first.Exists(t.Context(), x); !ok {
		t.Fatal("Put left the blob in the second store alone")
	}
	second.delErr = errors.New("read only")
	if err := d.Delete(t.Context(), x); !errors.Is(err, second.delErr) {
		t.Fatalf("Delete = %v", err)
	}
	if ok, _ := d.Exists(t.Context(), x); !ok {
		t.Error("a delete that failed reports the blob gone")
	}
	second.delErr = nil
	if err := d.Delete(t.Context(), x); err != nil {
		t.Fatal(err)
	}
	for _, s := range []blob.Store{first, second} {
		if ok, _ := s.Exists(t.Context(), x); ok {
			t.Error("a store still has the deleted blob")
		}
	}
}

func TestDualList(t *testing.T) {
	d, first, second := newDual(t)
	var want []blob.Digest
	for i := range 40 {
		s := fmt.Sprint("blob ", i)
		if i%3 != 0 {
			put(t, first, s)
		}
		if i%3 != 1 {
			put(t, second, s)
		}
		want = append(want, blob.Sum([]byte(s)))
	}
	slices.SortFunc(want, blob.Digest.Compare)
	for _, limit := range []int{1, 7, 1000} {
		first.lists, second.lists = 0, 0
		var got []blob.Digest
		var after blob.Digest
		for {
			page, err := d.List(t.Context(), after, limit)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) == 0 {
				break
			}
			for _, i := range page {
				got = append(got, i.Digest)
			}
			after = page[len(page)-1].Digest
		}
		if !slices.Equal(got, want) {
			t.Errorf("limit %d: %d digests, want the %d of both stores in order", limit, len(got), len(want))
		}
		// 27 blobs each, three to a page, and the ends: a listing goes on where it was.
		if first.lists > 11 || second.lists > 11 {
			t.Errorf("limit %d: %d and %d listings of the stores", limit, first.lists, second.lists)
		}
	}
	// A page asked for again, from a place nobody stopped at.
	page, err := d.List(t.Context(), want[10], 5)
	if err != nil || len(page) != 5 || page[0].Digest != want[11] {
		t.Errorf("List from the middle = %v, %v", page, err)
	}
	if _, err := d.List(t.Context(), blob.Digest{}, 0); !errors.Is(err, blob.ErrInvalidLimit) {
		t.Errorf("List with limit 0 = %v", err)
	}
}

// aged is an FS whose listing has one modification time.
type aged struct {
	*recorded
	at time.Time
}

func (a aged) List(ctx context.Context, after blob.Digest, limit int) ([]blob.Info, error) {
	page, err := a.recorded.List(ctx, after, limit)
	for i := range page {
		page[i].ModTime = a.at
	}
	return page, err
}

func (a aged) Stat(ctx context.Context, d blob.Digest) (blob.Info, error) {
	i, err := a.recorded.Stat(ctx, d)
	i.ModTime = a.at
	return i, err
}

// TestDualListTime checks the time of a blob in both stores: garbage
// collection must see the newer, or that one is not known.
func TestDualListTime(t *testing.T) {
	_, a, b := newDual(t)
	put(t, a, "x")
	put(t, b, "x")
	older, newer := time.Unix(1000, 0), time.Unix(2000, 0)
	for _, tt := range []struct{ a, b, want time.Time }{
		{older, newer, newer}, {newer, older, newer}, {older, time.Time{}, time.Time{}}, {time.Time{}, older, time.Time{}},
	} {
		dual := blob.NewDual(aged{a, tt.a}, aged{b, tt.b})
		if i, err := dual.StatBoth(t.Context(), blob.Sum([]byte("x"))); err != nil || !i.ModTime.Equal(tt.want) {
			t.Errorf("StatBoth of times %v and %v: %v, %v", tt.a, tt.b, i, err)
		}
		page, err := dual.List(t.Context(), blob.Digest{}, 10)
		if err != nil || len(page) != 1 || !page[0].ModTime.Equal(tt.want) {
			t.Errorf("times %v and %v: %v, %v", tt.a, tt.b, page, err)
		}
	}
}

func TestDualMarker(t *testing.T) {
	d, first, second := newDual(t)
	if _, err := d.ReadMarker(t.Context()); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("ReadMarker of empty stores = %v", err)
	}
	if err := second.WriteMarker(t.Context(), []byte("old")); err != nil {
		t.Fatal(err)
	}
	if b, err := d.ReadMarker(t.Context()); err != nil || string(b) != "old" {
		t.Errorf("ReadMarker = %q, %v", b, err)
	}
	if err := d.WriteMarker(t.Context(), []byte("new")); err != nil {
		t.Fatal(err)
	}
	for _, s := range []blob.FullStore{first, second} {
		if b, err := s.ReadMarker(t.Context()); err != nil || string(b) != "new" {
			t.Errorf("a store's marker = %q, %v", b, err)
		}
	}
}

package format

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

func TestIfUnmodifiedSince(t *testing.T) {
	mod := time.Date(2026, 12, 18, 10, 0, 0, 500e6, time.UTC)
	at := func(d time.Duration) string { return mod.Add(d).Format(http.TimeFormat) }
	for name, tt := range map[string]struct {
		value string
		mod   time.Time
		want  bool
	}{
		"no header":                 {"", mod, true},
		"no header, no date":        {"", time.Time{}, true},
		"the date itself":           {at(0), mod, true},
		"a later date":              {at(time.Hour), mod, true},
		"an earlier date":           {at(-time.Second), mod, false},
		"not a date is ignored":     {"yesterday", mod, true},
		"an ETag is ignored":        {`"abc"`, mod, true},
		"content of no known date":  {at(time.Hour), time.Time{}, false},
		"an obsolete RFC 850 date":  {mod.Format(time.RFC850), mod, true},
		"an asctime date, too old":  {mod.Add(-time.Hour).Format(time.ANSIC), mod, false},
		"fraction of the same sec.": {at(0), mod.Add(400 * time.Millisecond), true},
	} {
		if got := IfUnmodifiedSince(tt.value, tt.mod); got != tt.want {
			t.Errorf("%s: IfUnmodifiedSince(%q) = %v, want %v", name, tt.value, got, tt.want)
		}
	}
}

// wholeOnly hides a store's ranged read.
type wholeOnly struct{ blob.Store }

// countingStore counts a store's whole and ranged reads, and can fail the
// ranged ones.
type countingStore struct {
	*blob.FS
	gets, ranges int
	rangeErr     error
}

func (c *countingStore) Get(ctx context.Context, d blob.Digest) (io.ReadCloser, blob.Info, error) {
	c.gets++
	return c.FS.Get(ctx, d)
}

func (c *countingStore) GetRange(ctx context.Context, d blob.Digest, off, n int64) (io.ReadCloser, blob.Info, error) {
	c.ranges++
	if c.rangeErr != nil {
		return nil, blob.Info{}, c.rangeErr
	}
	return c.FS.GetRange(ctx, d, off, n)
}

// closed records that it was closed.
type closed struct{ n int }

func (c *closed) Close() error { c.n++; return nil }

func TestBlobRanges(t *testing.T) {
	ctx := t.Context()
	fs, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const content = "0123456789ab"
	info, err := fs.Put(ctx, strings.NewReader(content), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	d := info.Digest
	br := ByteRange{Start: 6, End: 7, Size: 12}
	read := func(rc io.ReadCloser, err error) (string, error) {
		if err != nil {
			return "", err
		}
		if rc == nil {
			return "", errors.New("no reader")
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		return string(b), err
	}
	st := &countingStore{FS: fs}

	if got, err := read(StoreRange(ctx, st, d, br)); got != "67" || err != nil || st.ranges != 1 || st.gets != 0 {
		t.Errorf("StoreRange = %q, %v (%d ranged, %d whole)", got, err, st.ranges, st.gets)
	}
	if _, err := read(StoreRange(ctx, st, d, ByteRange{Start: 6, End: 7, Size: 99})); !errors.Is(err, ErrBlobSize) {
		t.Errorf("StoreRange of a blob of another size = %v, want ErrBlobSize", err)
	}
	if rc, err := StoreRange(ctx, wholeOnly{st}, d, br); rc != nil || err != nil {
		t.Errorf("StoreRange of a store without ranged reads = %v, %v; want nil, nil", rc, err)
	}
	if got, err := read(WholeRange(ctx, st, d, br)); got != "67" || err != nil || st.gets != 1 {
		t.Errorf("WholeRange = %q, %v (%d whole)", got, err, st.gets)
	}
	if _, err := read(WholeRange(ctx, st, d, ByteRange{Start: 6, End: 7, Size: 99})); !errors.Is(err, ErrBlobSize) {
		t.Errorf("WholeRange of a blob of another size = %v, want ErrBlobSize", err)
	}
	if _, err := read(WholeRange(ctx, st, blob.Sum([]byte("absent")), br)); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("WholeRange of a missing blob = %v", err)
	}

	// RangeOfOpen closes the whole read first and asks for the range.
	st.gets, st.ranges = 0, 0
	var c closed
	if got, err := read(RangeOfOpen(ctx, st, d, br, &c, nil)); got != "67" || err != nil || c.n != 1 || st.ranges != 1 || st.gets != 0 {
		t.Errorf("RangeOfOpen = %q, %v (closed %d, %d ranged, %d whole)", got, err, c.n, st.ranges, st.gets)
	}
	// A failed ranged read falls back to the whole blob, and says so.
	st.rangeErr = errors.New("s3 is having a moment")
	var told error
	if got, err := read(RangeOfOpen(ctx, st, d, br, &c, func(err error) { told = err })); got != "67" || err != nil || !errors.Is(told, st.rangeErr) || st.gets != 1 {
		t.Errorf("RangeOfOpen after a failed ranged read = %q, %v (told %v, %d whole)", got, err, told, st.gets)
	}
	// A size or range error is final: nothing of the blob is sent.
	for _, final := range []error{blob.ErrInvalidRange, ErrBlobSize} {
		st.rangeErr, st.gets = final, 0
		if _, err := read(RangeOfOpen(ctx, st, d, br, &c, nil)); !errors.Is(err, final) || st.gets != 0 {
			t.Errorf("RangeOfOpen with %v = %v (%d whole reads)", final, err, st.gets)
		}
	}
	// A store without ranged reads serves the range from the whole blob.
	st.rangeErr, st.gets = nil, 0
	if got, err := read(RangeOfOpen(ctx, wholeOnly{st}, d, br, &c, nil)); got != "67" || err != nil || st.gets != 1 {
		t.Errorf("RangeOfOpen, whole reads only = %q, %v (%d whole)", got, err, st.gets)
	}
}

// A client that has gone stops the read of a range from the store, ranged
// or whole.
func TestBlobRangesCancelled(t *testing.T) {
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := fs.Put(t.Context(), strings.NewReader(strings.Repeat("x", 1<<20)), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	br := ByteRange{Start: 1, End: 1<<20 - 1, Size: 1 << 20}
	for name, open := range map[string]func(context.Context) (io.ReadCloser, error){
		"ranged": func(ctx context.Context) (io.ReadCloser, error) { return StoreRange(ctx, fs, info.Digest, br) },
		"whole": func(ctx context.Context) (io.ReadCloser, error) {
			return WholeRange(ctx, wholeOnly{fs}, info.Digest, br)
		},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		rc, err := open(ctx)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		one := make([]byte, 1)
		if _, err := io.ReadFull(rc, one); err != nil {
			t.Fatalf("%s: first byte: %v", name, err)
		}
		cancel()
		if _, err := io.ReadAll(rc); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: read after the client went away = %v, want context.Canceled", name, err)
		}
		_ = rc.Close()
	}
}

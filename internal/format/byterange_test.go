package format

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseByteRange(t *testing.T) {
	for header, want := range map[string]struct {
		r            ByteRange
		ok, satisfie bool
	}{
		"bytes=0-":                    {ByteRange{Start: 0, End: 9, Size: 10}, true, true},
		"bytes=3-":                    {ByteRange{Start: 3, End: 9, Size: 10}, true, true},
		"bytes=3-5":                   {ByteRange{Start: 3, End: 5, Size: 10}, true, true},
		"bytes=9-9":                   {ByteRange{Start: 9, End: 9, Size: 10}, true, true},
		"bytes=4-100":                 {ByteRange{Start: 4, End: 9, Size: 10}, true, true},
		"bytes=10-":                   {ByteRange{}, true, false},
		"bytes=10-20":                 {ByteRange{}, true, false},
		"bytes=5-3":                   {ByteRange{}, false, false},
		"bytes=-3":                    {ByteRange{}, false, false},
		"bytes=0-1,3-4":               {ByteRange{}, false, false},
		"items=0-1":                   {ByteRange{}, false, false},
		"bytes=+1-2":                  {ByteRange{}, false, false},
		"bytes=1-x":                   {ByteRange{}, false, false},
		"bytes=1":                     {ByteRange{}, false, false},
		"bytes=99999999999999999999-": {ByteRange{}, false, false},
	} {
		r, ok, sat := ParseByteRange(header, 10)
		if r != want.r || ok != want.ok || sat != want.satisfie {
			t.Errorf("ParseByteRange(%q) = %+v, %v, %v; want %+v, %v, %v", header, r, ok, sat, want.r, want.ok, want.satisfie)
		}
	}
	br := ByteRange{Start: 2, End: 5, Size: 10}
	if br.ContentRange() != "bytes 2-5/10" || br.Len() != 4 || UnsatisfiedContentRange(10) != "bytes */10" {
		t.Errorf("ContentRange %q, Len %d, unsatisfied %q", br.ContentRange(), br.Len(), UnsatisfiedContentRange(10))
	}
}

func TestIfRange(t *testing.T) {
	mod := time.Date(2026, 3, 4, 5, 6, 7, 800, time.UTC)
	date := mod.Format(http.TimeFormat)
	for _, tc := range []struct {
		value string
		mod   time.Time
		want  bool
	}{
		{"", mod, true},
		{`"abc"`, mod, true},
		{`"other"`, mod, false},
		{`W/"abc"`, mod, false},
		{date, mod, true},
		{date, time.Time{}, false},
		{mod.Add(time.Second).Format(http.TimeFormat), mod, false},
		{mod.Add(-time.Hour).Format(http.TimeFormat), mod, false},
		{"yesterday", mod, false},
	} {
		if got := IfRange(tc.value, `"abc"`, tc.mod); got != tc.want {
			t.Errorf("IfRange(%q, mod %v) = %v, want %v", tc.value, tc.mod, got, tc.want)
		}
	}
	if IfRange(`""`, "", mod) {
		t.Error("an If-Range tag matched content without an ETag")
	}
}

// failAtEnd yields data, then err in place of io.EOF: a body whose digest
// check fails.
type failAtEnd struct {
	r   io.Reader
	err error
}

func (f *failAtEnd) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if errors.Is(err, io.EOF) {
		err = f.err
	}
	return n, err
}

func TestRangeReader(t *testing.T) {
	const content = "0123456789"
	for _, br := range []ByteRange{{Start: 0, End: 9, Size: 10}, {Start: 3, End: 5, Size: 10}, {Start: 9, End: 9, Size: 10}, {Start: 0, End: 0, Size: 10}} {
		got, err := io.ReadAll(NewRangeReader(t.Context(), strings.NewReader(content), br))
		if err != nil || string(got) != content[br.Start:br.End+1] {
			t.Errorf("%+v: %q, %v", br, got, err)
		}
	}
	// A range past the end of shorter content is an error, not a short read.
	if _, err := io.ReadAll(NewRangeReader(t.Context(), strings.NewReader("0123"), ByteRange{Start: 2, End: 9, Size: 10})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short content: %v", err)
	}
	if _, err := io.ReadAll(NewRangeReader(t.Context(), strings.NewReader("0123"), ByteRange{Start: 6, End: 9, Size: 10})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("content shorter than the skip: %v", err)
	}
	// The content's end-of-stream check still runs for a range that ends
	// before it, and CopyHoldingLast then withholds the last chunk.
	bad := errors.New("digest mismatch")
	var out bytes.Buffer
	n, err := CopyHoldingLast(&out, NewRangeReader(t.Context(), &failAtEnd{r: strings.NewReader(content), err: bad}, ByteRange{Start: 2, End: 4, Size: 10}))
	if !errors.Is(err, bad) || n != 0 || out.Len() != 0 {
		t.Errorf("corrupt content: wrote %d (%q), err %v", n, out.String(), err)
	}
}

// countingReader yields zeros for ever, counting the bytes read, and
// calls at once it has yielded at bytes.
type countingReader struct {
	n, at int64
	call  func()
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.n += int64(len(p))
	if c.call != nil && c.n >= c.at {
		c.call()
		c.call = nil
	}
	return len(p), nil
}

// A client that has gone stops the read of the content: in the skip, and
// in the drain after the range.
func TestRangeReaderCancelled(t *testing.T) {
	const size = 1 << 30
	for name, br := range map[string]ByteRange{
		"skip":  {Start: size - 1, End: size - 1, Size: size},
		"drain": {Start: 0, End: 0, Size: size},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		src := &countingReader{at: 1 << 20, call: cancel}
		_, err := io.ReadAll(NewRangeReader(ctx, io.LimitReader(src, size), br))
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err %v, want context.Canceled", name, err)
		}
		if src.n > 2<<20 {
			t.Errorf("%s: %d bytes read after the client went away at %d", name, src.n, src.at)
		}
	}
}

func TestIfMatch(t *testing.T) {
	for value, want := range map[string]bool{
		"":             true,
		"*":            true,
		`"abc"`:        true,
		`"x", "abc"`:   true,
		`"x"`:          false,
		`W/"abc"`:      false,
		`"x", W/"abc"`: false,
		`abc`:          false,
	} {
		if got := IfMatch(value, `"abc"`); got != want {
			t.Errorf("IfMatch(%q) = %v, want %v", value, got, want)
		}
	}
	if IfMatch(`""`, "") {
		t.Error("an If-Match tag matched content without an ETag")
	}
}

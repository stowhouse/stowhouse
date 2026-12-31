package oci

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestParseRange(t *testing.T) {
	for header, want := range map[string]struct {
		r            format.ByteRange
		ok, satisfie bool
	}{
		"bytes=0-":                    {format.ByteRange{Start: 0, End: 9, Size: 10}, true, true},
		"bytes=3-":                    {format.ByteRange{Start: 3, End: 9, Size: 10}, true, true},
		"bytes=3-5":                   {format.ByteRange{Start: 3, End: 5, Size: 10}, true, true},
		"bytes=9-9":                   {format.ByteRange{Start: 9, End: 9, Size: 10}, true, true},
		"bytes=4-100":                 {format.ByteRange{Start: 4, End: 9, Size: 10}, true, true},
		"bytes=10-":                   {format.ByteRange{}, true, false},
		"bytes=10-20":                 {format.ByteRange{}, true, false},
		"bytes=5-3":                   {format.ByteRange{}, false, false},
		"bytes=-3":                    {format.ByteRange{}, false, false},
		"bytes=0-1,3-4":               {format.ByteRange{}, false, false},
		"items=0-1":                   {format.ByteRange{}, false, false},
		"bytes=+1-2":                  {format.ByteRange{}, false, false},
		"bytes=1-x":                   {format.ByteRange{}, false, false},
		"bytes=1":                     {format.ByteRange{}, false, false},
		"bytes=99999999999999999999-": {format.ByteRange{}, false, false},
	} {
		r, ok, sat := format.ParseByteRange(header, 10)
		if r != want.r || ok != want.ok || sat != want.satisfie {
			t.Errorf("ParseByteRange(%q) = %+v, %v, %v; want %+v, %v, %v", header, r, ok, sat, want.r, want.ok, want.satisfie)
		}
	}
	if got := (format.ByteRange{Start: 2, End: 5, Size: 10}).ContentRange(); got != "bytes 2-5/10" {
		t.Errorf("contentRange = %q", got)
	}
}

func TestRangeReader(t *testing.T) {
	read := func(r io.Reader) (string, error) {
		b, err := io.ReadAll(iotest.OneByteReader(r))
		return string(b), err
	}
	if got, err := read(format.NewRangeReader(t.Context(), strings.NewReader("0123456789"), format.ByteRange{Start: 2, End: 4, Size: 10})); got != "234" || err != nil {
		t.Errorf("middle = %q, %v", got, err)
	}
	if got, err := read(format.NewRangeReader(t.Context(), strings.NewReader("0123456789"), format.ByteRange{Start: 7, End: 9, Size: 10})); got != "789" || err != nil {
		t.Errorf("tail = %q, %v", got, err)
	}
	// The rest is read, so an error at the content's end is still returned.
	bad := errors.New("digest mismatch")
	if got, err := read(format.NewRangeReader(t.Context(), io.MultiReader(strings.NewReader("0123456789"), iotest.ErrReader(bad)), format.ByteRange{Start: 0, End: 1, Size: 10})); !errors.Is(err, bad) || got != "01" {
		t.Errorf("corrupt after the range = %q, %v", got, err)
	}
	if _, err := read(format.NewRangeReader(t.Context(), io.MultiReader(strings.NewReader("01"), iotest.ErrReader(bad)), format.ByteRange{Start: 5, End: 5, Size: 10})); !errors.Is(err, bad) {
		t.Errorf("corrupt while skipping = %v", err)
	}
	// Content shorter than the range is an unexpected end.
	if _, err := read(format.NewRangeReader(t.Context(), strings.NewReader("01"), format.ByteRange{Start: 5, End: 5, Size: 10})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short while skipping = %v", err)
	}
	if _, err := read(format.NewRangeReader(t.Context(), strings.NewReader("0123"), format.ByteRange{Start: 2, End: 6, Size: 10})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short in the range = %v", err)
	}
}

func TestBlobRange(t *testing.T) {
	e := newEnv(t, true)
	e.pushImage(repoImages, "app", "1.0", time.Now())
	const content = "layer of app" // 12 bytes
	path := "app/blobs/" + e.putBlob(repoImages, "app", content).String()
	etag := `"` + e.putBlob(repoImages, "app", content).String() + `"`

	rec := e.get(repoImages, path, "", "Range", "bytes=6-")
	want(t, "open range", rec, http.StatusPartialContent)
	if rec.Body.String() != "of app" || rec.Header().Get("Content-Range") != "bytes 6-11/12" || rec.Header().Get("Content-Length") != "6" {
		t.Errorf("open range: %v %q", rec.Header(), rec.Body.String())
	}
	rec = e.get(repoImages, path, "", "Range", "bytes=0-4", "If-Range", etag)
	want(t, "bounded range", rec, http.StatusPartialContent)
	if rec.Body.String() != "layer" || rec.Header().Get("Content-Range") != "bytes 0-4/12" {
		t.Errorf("bounded range: %v %q", rec.Header(), rec.Body.String())
	}
	rec = e.get(repoImages, path, "", "Range", "bytes=12-")
	wantError(t, "past the end", rec, http.StatusRequestedRangeNotSatisfiable, CodeSizeInvalid)
	if rec.Header().Get("Content-Range") != "bytes */12" {
		t.Errorf("416 Content-Range = %q", rec.Header().Get("Content-Range"))
	}
	for _, hdr := range [][]string{{"Range", "bytes=-3"}, {"Range", "bytes=0-1,4-5"}, {"Range", "bytes=0-1", "If-Range", `"other"`}} {
		rec = e.get(repoImages, path, "", hdr...)
		want(t, "ignored range "+strings.Join(hdr, " "), rec, http.StatusOK)
		if rec.Body.String() != content || rec.Header().Get("Accept-Ranges") != "bytes" {
			t.Errorf("ignored range %v: %q", hdr, rec.Body.String())
		}
	}
	rec = e.do(http.MethodHead, repoImages, path, "", "Range", "bytes=2-")
	want(t, "HEAD with a range", rec, http.StatusOK)

	// Each range was read from the store as a range, not as the whole blob.
	if gets, ranges := e.blobs.gets.Load(), e.blobs.ranges.Load(); gets != 3 || ranges != 2 {
		t.Errorf("store reads: %d whole, %d ranged; want 3 whole (the ignored ranges) and 2 ranged", gets, ranges)
	}

	// A ranged read has no digest to check (ADR 0021): the range of a
	// blob that would fail its check is served, where the whole blob is
	// cut off.
	e.blobs.corrupt = true
	rec = e.get(repoImages, path, "", "Range", "bytes=0-4")
	want(t, "range of a corrupt blob", rec, http.StatusPartialContent)
	if rec.Body.String() != "layer" {
		t.Errorf("range of a corrupt blob: %q", rec.Body.String())
	}
	defer func() {
		if err, _ := recover().(error); !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("corrupt blob: recovered %v, want http.ErrAbortHandler", err)
		}
	}()
	e.get(repoImages, path, "")
	t.Error("a corrupt blob did not abort")
}

// A blob whose size in the store is not the one the response promises is
// refused before any of it is sent.
func TestBlobRangeOfResizedBlob(t *testing.T) {
	e := newEnv(t, true)
	e.pushImage(repoImages, "app", "1.0", time.Now())
	d := e.putBlob(repoImages, "app", "layer of app")
	if _, err := format.StoreRange(t.Context(), e.blobs, d, format.ByteRange{Start: 0, End: 4, Size: 99}); err == nil || !strings.Contains(err.Error(), "is 12 bytes in the store, expected 99") {
		t.Errorf("storeRange of a resized blob = %v", err)
	}
	// The store's ranged read failing is a failed request, not a short body.
	e.blobs.broken = true
	rec := e.get(repoImages, "app/blobs/"+d.String(), "", "Range", "bytes=0-1")
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Range") != "" {
		t.Errorf("failing ranged read = %d, Content-Range %q", rec.Code, rec.Header().Get("Content-Range"))
	}
}

// A range is not checked against the digest, so a hosted blob whose size
// in the store is not the size its link was stored with is refused: the
// store's own size cannot tell a truncated blob from a sound one.
func TestBlobRangeAgainstLinkedSize(t *testing.T) {
	e := newEnv(t, true)
	e.pushImage(repoImages, "app", "1.0", time.Now())
	const content = "truncated" // 9 bytes, linked as 12
	ctx := t.Context()
	d := blob.Sum([]byte(content))
	info, err := e.blobs.Put(ctx, strings.NewReader(content), d)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: repoImages, Name: "app", Digest: d, CreatedAt: time.Now(), CreatedBy: "seed", Size: 12, Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
	path := "app/blobs/" + d.String()
	rec := e.get(repoImages, path, "", "Range", "bytes=0-1")
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Range") != "" || strings.Contains(rec.Body.String(), "tr") {
		t.Errorf("range of a blob of another size = %d, Content-Range %q, body %q", rec.Code, rec.Header().Get("Content-Range"), rec.Body.String())
	}
	if n := e.blobs.ranges.Load(); n != 0 {
		t.Errorf("%d ranged store reads of a blob of another size", n)
	}
	// The whole read is checked against the digest as before.
	want(t, "whole blob", e.get(repoImages, path, ""), http.StatusOK)

	if l, err := e.store.GetOCIBlobLink(ctx, repoImages, "app", d); err != nil || l.Size != 12 {
		t.Fatalf("mismatching link = size %d, %v; want 12", l.Size, err)
	}

	// A link with the store's size, and one not measured yet, serve a range.
	const sound = "sound layer!" // 12 bytes, linked as 12
	sized := blob.Sum([]byte(sound))
	info, err = e.blobs.Put(ctx, strings.NewReader(sound), sized)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.LinkOCIBlob(ctx, meta.OCIBlobLink{Repo: repoImages, Name: "app", Digest: sized, CreatedAt: time.Now(), CreatedBy: "seed", Size: 12, Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
	if l, err := e.store.GetOCIBlobLink(ctx, repoImages, "app", sized); err != nil || l.Size != 12 {
		t.Fatalf("matching link = size %d, %v; want 12", l.Size, err)
	}
	rec = e.get(repoImages, "app/blobs/"+sized.String(), "", "Range", "bytes=0-4")
	want(t, "range of a sized link", rec, http.StatusPartialContent)
	if rec.Body.String() != "sound" {
		t.Errorf("range of a sized link: %q", rec.Body.String())
	}
	unsized := e.linkBlob(repoImages, "app", "unmeasured", 0)
	if l, err := e.store.GetOCIBlobLink(ctx, repoImages, "app", unsized); err != nil || l.Size != 0 {
		t.Fatalf("unmeasured link = size %d, %v; want 0", l.Size, err)
	}
	rec = e.get(repoImages, "app/blobs/"+unsized.String(), "", "Range", "bytes=0-1")
	want(t, "range of an unmeasured link", rec, http.StatusPartialContent)
}

// A link not measured yet (size 0) has no size to tell a damaged blob
// from a sound one, so its range is served from a read of the whole blob,
// which checks the digest: a damaged blob's range is cut off, where the
// range of a measured link is served from the store unchecked.
func TestBlobRangeOfUnmeasuredLink(t *testing.T) {
	e := newEnv(t, true)
	e.pushImage(repoImages, "app", "1.0", time.Now())
	const content = "unmeasured layer" // 16 bytes
	d := e.linkBlob(repoImages, "app", content, 0)
	path := "app/blobs/" + d.String()

	rec := e.get(repoImages, path, "", "Range", "bytes=11-")
	want(t, "range of an unmeasured link", rec, http.StatusPartialContent)
	if rec.Body.String() != "layer" || rec.Header().Get("Content-Range") != "bytes 11-15/16" || rec.Header().Get("Content-Length") != "5" {
		t.Errorf("range of an unmeasured link: %v %q", rec.Header(), rec.Body.String())
	}
	if gets, ranges := e.blobs.gets.Load(), e.blobs.ranges.Load(); gets != 1 || ranges != 0 {
		t.Errorf("store reads: %d whole, %d ranged; want 1 whole, checked read", gets, ranges)
	}
	rec = e.get(repoImages, path, "", "Range", "bytes=16-")
	wantError(t, "past the end", rec, http.StatusRequestedRangeNotSatisfiable, CodeSizeInvalid)

	// Once the link has its size, the range is read from the store as a
	// range.
	if err := e.store.SetBlobLinkSize(t.Context(), meta.UnsizedBlobLink{Repo: repoImages, Name: "app", Digest: d}, 16); err != nil {
		t.Fatal(err)
	}
	rec = e.get(repoImages, path, "", "Range", "bytes=0-9")
	want(t, "range of the measured link", rec, http.StatusPartialContent)
	if rec.Body.String() != "unmeasured" || e.blobs.gets.Load() != 1 || e.blobs.ranges.Load() != 1 {
		t.Errorf("range of the measured link: %q (%d whole reads, %d ranged)", rec.Body.String(), e.blobs.gets.Load(), e.blobs.ranges.Load())
	}

	// Damaged without a change of size: the unmeasured link's range is
	// cut off by the digest check.
	other := e.linkBlob(repoImages, "app", "another unmeasured layer", 0)
	e.blobs.corrupt = true
	defer func() {
		if err, _ := recover().(error); !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("damaged blob: recovered %v, want http.ErrAbortHandler", err)
		}
		if n := e.blobs.ranges.Load(); n != 1 {
			t.Errorf("%d ranged store reads, want none for the unmeasured link", n-1)
		}
	}()
	e.get(repoImages, "app/blobs/"+other.String(), "", "Range", "bytes=0-6")
	t.Error("the range of a damaged blob behind an unmeasured link did not abort")
}

func TestOpenBlob(t *testing.T) {
	e := newEnv(t, true)
	e.pushImage(repoImages, "app", "1.0", time.Now())
	const content = "layer of app"
	d := e.putBlob(repoImages, "app", content)
	ctx := t.Context()
	read := func(blobs blob.Store, rng *format.ByteRange) (string, error) {
		rc, err := openBlob(ctx, blobs, d, rng)
		if err != nil {
			return "", err
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		return string(b), err
	}
	rng := &format.ByteRange{Start: 6, End: 7, Size: 12}

	if got, err := read(e.blobs, nil); got != content || err != nil {
		t.Errorf("whole = %q, %v", got, err)
	}
	if got, err := read(e.blobs, rng); got != "of" || err != nil || e.blobs.ranges.Load() != 1 || e.blobs.gets.Load() != 1 {
		t.Errorf("ranged = %q, %v (%d ranged reads, %d whole)", got, err, e.blobs.ranges.Load(), e.blobs.gets.Load())
	}
	if _, err := read(e.blobs, &format.ByteRange{Start: 6, End: 20, Size: 21}); !errors.Is(err, blob.ErrInvalidRange) {
		t.Errorf("range past the blob = %v", err)
	}
	if _, err := openBlob(ctx, e.blobs, blob.Sum([]byte("absent")), rng); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("range of a missing blob = %v", err)
	}

	// A store without ranged reads serves the range from the whole blob,
	// and so still checks its digest.
	whole := wholeBlobs{e.blobs}
	if got, err := read(whole, rng); got != "of" || err != nil || e.blobs.gets.Load() != 2 {
		t.Errorf("range of a whole read = %q, %v (%d whole reads)", got, err, e.blobs.gets.Load())
	}
	if _, err := read(whole, &format.ByteRange{Start: 6, End: 7, Size: 99}); !errors.Is(err, errBlobSize) {
		t.Errorf("range of a whole read of another size = %v", err)
	}
	e.blobs.corrupt = true
	if _, err := read(whole, rng); !errors.Is(err, blob.ErrDigestMismatch) {
		t.Errorf("range of a corrupt whole read = %v", err)
	}
	if _, err := openBlob(ctx, whole, blob.Sum([]byte("absent")), rng); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("range of a missing blob, whole read = %v", err)
	}
}

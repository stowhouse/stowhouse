package blob

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func TestExactReader(t *testing.T) {
	read := func(src io.Reader, n int64) (string, error) {
		b, err := io.ReadAll(iotest.OneByteReader(&exactReader{r: src, c: io.NopCloser(src), n: n}))
		return string(b), err
	}
	if got, err := read(strings.NewReader("0123456789"), 4); got != "0123" || err != nil {
		t.Errorf("prefix = %q, %v", got, err)
	}
	if got, err := read(strings.NewReader("0123"), 4); got != "0123" || err != nil {
		t.Errorf("all = %q, %v", got, err)
	}
	// The last byte arriving together with the source's EOF is not short.
	if got, err := read(iotest.DataErrReader(strings.NewReader("0123")), 4); got != "0123" || err != nil {
		t.Errorf("data with EOF = %q, %v", got, err)
	}
	if got, err := read(strings.NewReader("01"), 4); got != "01" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short = %q, %v", got, err)
	}
	boom := errors.New("boom")
	if _, err := read(io.MultiReader(strings.NewReader("01"), iotest.ErrReader(boom)), 4); !errors.Is(err, boom) {
		t.Errorf("failing source = %v", err)
	}
	// Bytes past the range are never asked for.
	if got, err := read(io.MultiReader(strings.NewReader("01"), iotest.ErrReader(boom)), 2); got != "01" || err != nil {
		t.Errorf("source failing after the range = %q, %v", got, err)
	}
}

func TestParseContentRange(t *testing.T) {
	if first, last, size, ok := parseContentRange("bytes 2-5/10"); !ok || first != 2 || last != 5 || size != 10 {
		t.Errorf("parseContentRange = %d, %d, %d, %v", first, last, size, ok)
	}
	if first, last, size, ok := parseContentRange("Bytes 0-0/1"); !ok || first != 0 || last != 0 || size != 1 {
		t.Errorf("parseContentRange with another case = %d, %d, %d, %v", first, last, size, ok)
	}
	for _, v := range []string{"", "bytes", "bytes2-5/10", "bytes 2-5", "bytes 2-5/*", "bytes */10", "items 2-5/10", "bytes 5-2/10", "bytes 2-10/10", "bytes -2-5/10", "bytes 2-5/1x", "bytes 2-+5/10", "bytes 2-5/99999999999999999999"} {
		if _, _, _, ok := parseContentRange(v); ok {
			t.Errorf("parseContentRange(%q) was accepted", v)
		}
	}
}

// A range is not checked against the digest (it cannot be), but a blob
// that is shorter than the store said is never passed off as complete.
func TestFSGetRangeOfDamagedBlob(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	s, err := NewFS(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info, err := s.Put(ctx, strings.NewReader("original"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, filepath.FromSlash(blobPath(info.Digest)))
	if err := os.WriteFile(p, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetRange(ctx, info.Digest, 2, 4); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("range past a truncated blob error = %v", err)
	}
	rc, gi, err := s.GetRange(ctx, info.Digest, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	// The file shrinks while it is being read.
	if err := os.Truncate(p, 2); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if gi.Size != 4 || string(got) != "r" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read = %q, %v (size %d)", got, err, gi.Size)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetRange(ctx, info.Digest, 0, 1); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("range of a directory error = %v", err)
	}
}

func TestS3GetRangeAsksOnlyForTheRange(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := context.Background()
	info, err := s.Put(ctx, strings.NewReader("0123456789"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	var ranges []string
	var sent int
	f.intercept = func(w http.ResponseWriter, r *http.Request, key string) bool {
		if r.Method != http.MethodGet {
			return false
		}
		ranges = append(ranges, r.Header.Get("Range"))
		if !strings.Contains(r.Header.Get("Authorization"), ";range;") {
			t.Errorf("Range is not a signed header: %q", r.Header.Get("Authorization"))
		}
		obj, _ := f.object(key)
		w.Header().Set("Content-Range", "bytes 3-6/10")
		w.WriteHeader(http.StatusPartialContent)
		n, _ := w.Write(obj[3:7])
		sent += n
		return true
	}
	rc, gi, err := s.GetRange(ctx, info.Digest, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(got) != "3456" || gi != info {
		t.Fatalf("GetRange = %q, %+v, %v", got, gi, err)
	}
	if len(ranges) != 1 || ranges[0] != "bytes=3-6" || sent != 4 {
		t.Errorf("requests %q sent %d bytes, want one for bytes=3-6 sending 4", ranges, sent)
	}
}

func TestS3GetRangeResponses(t *testing.T) {
	const content = "0123456789"
	for name, tc := range map[string]struct {
		answer func(w http.ResponseWriter)
		want   string // read content, when no error is wanted
		is     error
		text   string
	}{
		"store ignores Range": {
			answer: func(w http.ResponseWriter) { _, _ = io.WriteString(w, content) },
			want:   "3456",
		},
		"store ignores Range, chunked": {
			answer: func(w http.ResponseWriter) {
				w.(http.Flusher).Flush()
				_, _ = io.WriteString(w, content)
			},
			want: "3456",
		},
		"whole object shorter than the range": {
			answer: func(w http.ResponseWriter) { _, _ = io.WriteString(w, "01234") },
			is:     ErrInvalidRange,
		},
		"range cut short at the object's end": {
			answer: func(w http.ResponseWriter) {
				w.Header().Set("Content-Range", "bytes 3-4/5")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, "34")
			},
			is: ErrInvalidRange,
		},
		"another offset": {
			answer: func(w http.ResponseWriter) {
				w.Header().Set("Content-Range", "bytes 0-3/10")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, "0123")
			},
			text: "response starts at 0",
		},
		"shorter range of a long enough object": {
			answer: func(w http.ResponseWriter) {
				w.Header().Set("Content-Range", "bytes 3-4/10")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, "34")
			},
			text: "response ends at 4",
		},
		"no Content-Range": {
			answer: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, "3456")
			},
			text: "unusable Content-Range",
		},
		"body shorter than Content-Range": {
			answer: func(w http.ResponseWriter) {
				w.Header().Set("Content-Range", "bytes 3-6/10")
				w.WriteHeader(http.StatusPartialContent)
				w.(http.Flusher).Flush()
				_, _ = io.WriteString(w, "34")
			},
			is: io.ErrUnexpectedEOF,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, f := newTestS3(t, true, nil)
			ctx := context.Background()
			info, err := s.Put(ctx, strings.NewReader(content), Digest{})
			if err != nil {
				t.Fatal(err)
			}
			f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
				if r.Method != http.MethodGet {
					return false
				}
				tc.answer(w)
				return true
			}
			rc, gi, err := s.GetRange(ctx, info.Digest, 3, 4)
			var got []byte
			if err == nil {
				got, err = io.ReadAll(rc)
				_ = rc.Close()
			}
			switch {
			case tc.is != nil:
				if !errors.Is(err, tc.is) {
					t.Fatalf("error = %v, want %v", err, tc.is)
				}
			case tc.text != "":
				if err == nil || !strings.Contains(err.Error(), tc.text) {
					t.Fatalf("error = %v, want one containing %q", err, tc.text)
				}
			default:
				if err != nil || string(got) != tc.want || gi != info {
					t.Fatalf("GetRange = %q, %+v, %v", got, gi, err)
				}
			}
		})
	}
}

func TestS3GetRangeRetries(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	ctx := context.Background()
	info, err := s.Put(ctx, strings.NewReader("0123456789"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f.intercept = failFirst(2, method(http.MethodGet), func(w http.ResponseWriter) {
		f.fail(w, http.StatusServiceUnavailable, "SlowDown", "")
	})
	rc, _, err := s.GetRange(ctx, info.Digest, 8, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(got) != "89" {
		t.Fatalf("GetRange after two 503s = %q, %v", got, err)
	}
}

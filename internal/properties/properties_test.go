package properties

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/latest"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestDecodePatch(t *testing.T) {
	c, err := decodePatch([]byte(` {"build": "7", "note": "a\"b \u00e9", "old": null, "empty": ""} ` + "\n"))
	if err != nil || !maps.Equal(c.Set, meta.Properties{"build": "7", "note": `a"b é`, "empty": ""}) || !slices.Equal(c.Remove, []string{"old"}) || c.Replace {
		t.Errorf("decodePatch = %+v, %v", c, err)
	}
	if c, err := decodePatch([]byte(`{}`)); err != nil || len(c.Set)+len(c.Remove) != 0 {
		t.Errorf("{} = %+v, %v", c, err)
	}
	for _, b := range []string{``, `null`, `[]`, `"a"`, `{`, `{"a"`, `{"a":`, `{"a":"b"`, `{"a":"b",}`, `{"a":"b"} x`, `{"a":"b"}{}`, `{"a":1}`, `{"a":true}`,
		`{"a":{}}`, `{"a":["s3cret"]}`, `{"a":"b","a":"c"}`, `{"a":"b","a":null}`, `{"a b":"c"}`, `{"":"c"}`, `{"a b":null}`, "{\"a\":\"\xff\"}"} {
		if _, err := decodePatch([]byte(b)); !errors.Is(err, meta.ErrInvalid) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: %v, want ErrInvalid without the value", b, err)
		}
	}
}

func FuzzDecodePatch(f *testing.F) {
	f.Add([]byte(`{"a":"b","c":null}`))
	f.Add([]byte(`{"a":"b"`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := decodePatch(b)
		if err != nil && !errors.Is(err, meta.ErrInvalid) {
			t.Fatal(err)
		}
		if err != nil {
			return
		}
		for _, k := range append(c.Remove, c.Set.Keys()...) {
			if meta.CheckPropertyKey(k) != nil {
				t.Fatalf("%q was taken as a key", k)
			}
		}
	})
}

// TestDecodePatchOrderAndShape: what the one-line table above does not
// tell apart.
func TestDecodePatchOrderAndShape(t *testing.T) {
	t.Parallel()
	// Removals are in the order of the body, and a key is either set or
	// removed.
	c, err := decodePatch([]byte(`{"z": null, "a": "1", "m": null, "b": null}`))
	if err != nil || !slices.Equal(c.Remove, []string{"z", "m", "b"}) || !maps.Equal(c.Set, meta.Properties{"a": "1"}) {
		t.Errorf("decodePatch = %+v, %v", c, err)
	}
	// A patch changes what it names and never replaces the rest.
	if c.Replace {
		t.Error("a merge patch replaces all properties")
	}
	// The value "null" is a value.
	if c, err := decodePatch([]byte(`{"a": "null"}`)); err != nil || c.Set["a"] != "null" || len(c.Remove) != 0 {
		t.Errorf(`{"a": "null"} = %+v, %v; want it set`, c, err)
	}
	// Keys are compared as decoded: an escape does not get a second value in.
	if _, err := decodePatch([]byte(`{"a": "1", "\u0061": "2"}`)); !errors.Is(err, meta.ErrInvalid) || !strings.Contains(err.Error(), "twice") {
		t.Errorf("a key given twice, once escaped: %v", err)
	}
	// Keys differ by case.
	if c, err := decodePatch([]byte(`{"a": "1", "A": "2"}`)); err != nil || len(c.Set) != 2 {
		t.Errorf("keys that differ by case = %+v, %v", c, err)
	}
	// The error for a value of another type names the key, which is not
	// secret, and says what to send.
	_, err = decodePatch([]byte(`{"build": 7}`))
	if !errors.Is(err, meta.ErrInvalid) || !strings.Contains(err.Error(), "build") || !strings.Contains(err.Error(), "string") {
		t.Errorf("a number: %v", err)
	}
	// A nested value's content is not walked into as if it were the
	// patch's own.
	for _, b := range []string{`{"a": {"b": "c"}, "d": "e"}`, `{"a": [null], "d": "e"}`} {
		if c, err := decodePatch([]byte(b)); !errors.Is(err, meta.ErrInvalid) {
			t.Errorf("%s = %+v, %v; want ErrInvalid", b, c, err)
		}
	}
}

// failingReader fails with err after its text.
type failingReader struct {
	r   io.Reader
	err error
}

func (f *failingReader) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if errors.Is(err, io.EOF) {
		return n, f.err
	}
	return n, err
}

func TestReadPatch(t *testing.T) {
	t.Parallel()
	const body = `{"build": "7", "old": null}`
	// pad is a patch of exactly n bytes.
	pad := func(n int) string {
		const head, tail = `{"k": "`, `"}`
		return head + strings.Repeat("a", n-len(head)-len(tail)) + tail
	}
	for _, tc := range []struct {
		name        string
		contentType string
		body        io.Reader
		// want is nil, or what the error wraps.
		want error
	}{
		{"a merge patch", "application/merge-patch+json", strings.NewReader(body), nil},
		{"JSON", "application/json", strings.NewReader(body), nil},
		{"with a charset", "application/json; charset=utf-8", strings.NewReader(body), nil},
		{"in another case", "Application/Merge-Patch+JSON", strings.NewReader(body), nil},
		{"no content type", "", strings.NewReader(body), errMediaType},
		{"a form, which a page of another site can send", "application/x-www-form-urlencoded", strings.NewReader(body), errMediaType},
		{"text, which a page of another site can send", "text/plain", strings.NewReader(body), errMediaType},
		{"a JSON patch", "application/json-patch+json", strings.NewReader(body), errMediaType},
		{"a content type that does not parse", "application/json; charset", strings.NewReader(body), errMediaType},
		{"two content types in one", "text/plain, application/json", strings.NewReader(body), errMediaType},
		{"as large as a body may be", "application/json", strings.NewReader(pad(MaxBodyBytes)), nil},
		{"one byte more", "application/json", strings.NewReader(pad(MaxBodyBytes + 1)), errTooLarge},
		{"much more", "application/json", strings.NewReader(pad(4 * MaxBodyBytes)), errTooLarge},
		{"a body that breaks off", "application/json", &failingReader{strings.NewReader(body), io.ErrUnexpectedEOF}, meta.ErrInvalid},
		{"not JSON", "application/json", strings.NewReader("build=7"), meta.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/", tc.body)
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			c, err := readPatch(httptest.NewRecorder(), r)
			if tc.want == nil {
				if err != nil || len(c.Set) == 0 {
					t.Errorf("readPatch = %+v, %v; want the patch", c, err)
				}
				return
			}
			if !errors.Is(err, tc.want) || len(c.Set)+len(c.Remove) != 0 {
				t.Errorf("readPatch = %+v, %v; want %v and no change", c, err, tc.want)
			}
		})
	}
}

// TestReadPatchRefusesTheTypeUnread: a body of the wrong type is not read,
// however large.
func TestReadPatchRefusesTheTypeUnread(t *testing.T) {
	t.Parallel()
	read := 0
	body := readerFunc(func(p []byte) (int, error) { read += len(p); return len(p), nil })
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/", body)
	r.Header.Set("Content-Type", "text/plain")
	if _, err := readPatch(httptest.NewRecorder(), r); !errors.Is(err, errMediaType) || read != 0 {
		t.Errorf("readPatch: %v after reading %d bytes; want errMediaType and nothing read", err, read)
	}
	// And one of the right type is read no further than the bound allows.
	r = httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/", body)
	r.Header.Set("Content-Type", "application/json")
	if _, err := readPatch(httptest.NewRecorder(), r); !errors.Is(err, errTooLarge) || read > 2*MaxBodyBytes {
		t.Errorf("readPatch: %v after reading %d bytes of a body without end; want errTooLarge near %d", err, read, MaxBodyBytes)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// TestFail: each error has its status, and none says more than its kind.
func TestFail(t *testing.T) {
	t.Parallel()
	var logged strings.Builder
	h := NewHandler(HandlerOptions{Logger: slog.New(slog.NewTextHandler(&logged, nil))})
	for _, tc := range []struct {
		name   string
		err    error
		status int
		// header is one the answer has, "" for none.
		header string
		// msg is the whole error, or with a "~" before it a part of it.
		msg string
	}{
		{"forbidden says nothing of the repository", fmt.Errorf("%w: npm repository lib, package @scope/x", auth.ErrForbidden), http.StatusForbidden, "",
			"forbidden: the token may not do this to the package"},
		{"no credentials", auth.ErrUnauthenticated, http.StatusUnauthorized, "WWW-Authenticate", "~send a token"},
		{"a token that is none", fmt.Errorf("%w: revoked", auth.ErrInvalidToken), http.StatusUnauthorized, "WWW-Authenticate", "~send a token"},
		{"a bad patch is told as it is", fmt.Errorf("%w: property a is given twice", meta.ErrInvalid), http.StatusBadRequest, "", "property a is given twice"},
		{"another media type", errMediaType, http.StatusUnsupportedMediaType, "", errMediaType.Error()},
		{"too large", errTooLarge, http.StatusRequestEntityTooLarge, "", errTooLarge.Error()},
		{"a read-only repository", fmt.Errorf("lib: %w", admin.ErrContentReadOnly), http.StatusMethodNotAllowed, "Allow", admin.ErrContentReadOnly.Error()},
		// One answer, whatever is missing.
		{"no repository", fmt.Errorf("%w: no hosted repository secret-name", errNotFound), http.StatusNotFound, "", errNotFound.Error()},
		{"no version", fmt.Errorf("version 1.0.0: %w", meta.ErrNotFound), http.StatusNotFound, "", errNotFound.Error()},
		{"no package", fmt.Errorf("left-pad: %w", latest.ErrNotFound), http.StatusNotFound, "", errNotFound.Error()},
		{"nothing to change", fmt.Errorf("left-pad: %w", admin.ErrNotFound), http.StatusNotFound, "", errNotFound.Error()},
		{"anything else is the log's", errors.New("pq: connection refused to 10.0.0.7"), http.StatusInternalServerError, "", "internal error; the server log has the details"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.fail(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), tc.err)
			var body struct{ Error, Code string }
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("%d %q is not JSON: %v", w.Code, w.Body, err)
			}
			if w.Code != tc.status || body.Code != format.ErrorCode(tc.status) {
				t.Errorf("status %d with code %q, want %d with %q", w.Code, body.Code, tc.status, format.ErrorCode(tc.status))
			}
			if part, ok := strings.CutPrefix(tc.msg, "~"); ok && !strings.Contains(body.Error, part) || !ok && body.Error != tc.msg {
				t.Errorf("error %q, want %q", body.Error, tc.msg)
			}
			if tc.header != "" && w.Header().Get(tc.header) == "" {
				t.Errorf("no %s header: %v", tc.header, w.Header())
			}
			for _, k := range []string{"WWW-Authenticate", "Allow", "Retry-After"} {
				if k != tc.header && w.Header().Get(k) != "" {
					t.Errorf("header %s: %q on a %d", k, w.Header().Get(k), w.Code)
				}
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("headers %v, want no-store and nosniff", w.Header())
			}
		})
	}
	if got := logged.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "connection refused") {
		t.Errorf("logged %q, want only the error nobody was told", got)
	}

	t.Run("a client that is gone is not answered", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		w := httptest.NewRecorder()
		before := logged.Len()
		h.fail(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), ctx.Err())
		if w.Body.Len() != 0 || logged.Len() != before {
			t.Errorf("answered %q and logged %q for a request that was canceled", w.Body, logged.String()[before:])
		}
	})
}

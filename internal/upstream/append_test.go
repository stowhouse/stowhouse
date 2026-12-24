package upstream

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // What the upstream uses for its ETag.
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// growing serves a document as rubygems.org serves its /versions.
type growing struct {
	body   string
	digest func(sum string) (name, value string)
	seen   []string // "<Range> <status>"
}

func (g *growing) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sum := sha256.Sum256([]byte(g.body))
	w.Header().Set("ETag", fmt.Sprintf(`"%x"`, md5.Sum([]byte(g.body)))) //nolint:gosec // As above.
	if g.digest != nil {
		name, value := g.digest(base64.StdEncoding.EncodeToString(sum[:]))
		w.Header().Set(name, value)
	}
	rec := &statusWriter{ResponseWriter: w}
	http.ServeContent(rec, r, "", time.Time{}, strings.NewReader(g.body))
	g.seen = append(g.seen, strings.TrimSpace(r.Header.Get("Range")+" "+fmt.Sprint(rec.status)))
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(s int) { w.status = s; w.ResponseWriter.WriteHeader(s) }

func (w *statusWriter) Write(b []byte) (int, error) { return w.ResponseWriter.Write(b) }

// TestAppend: a document that grows is fetched whole once, and then by
// what was added to it, and whole again whenever the upstream does not
// prove that the two parts make its document.
func TestAppend(t *testing.T) {
	repr := func(sum string) (string, string) { return "Repr-Digest", `sha-256="` + sum + `"` }
	for _, tc := range []struct {
		name          string
		digest        func(string) (string, string)
		first, second string
		seen          string
	}{
		{"grown", repr, "a 1\n", "a 1\nb 2\n", " 200|bytes=3- 206"},
		{"grown, RFC 9530", func(s string) (string, string) { return "Repr-Digest", "md5=:AAAA:, sha-256=:" + s + ":" }, "a 1\n", "a 1\nb 2\n", " 200|bytes=3- 206"},
		{"grown, RFC 3230", func(s string) (string, string) { return "Digest", "SHA-256=" + s }, "a 1\n", "a 1\nb 2\n", " 200|bytes=3- 206"},
		{"unchanged", repr, "a 1\n", "a 1\n", " 200|bytes=3- 304"},
		{"rewritten", repr, "a 1\n", "a 2\nb 2\n", " 200|bytes=3- 206| 200"},
		{"shorter", repr, "a 1\nb 2\n", "b 1\n", " 200|bytes=7- 416| 200"},
		{"no digest", nil, "a 1\n", "a 1\nb 2\n", " 200|bytes=3- 206| 200"},
		{"emptied", repr, "a 1\n", "", " 200|bytes=3- 200"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			up := &growing{body: tc.first, digest: tc.digest}
			f.handle(up.ServeHTTP)
			req := DocumentRequest{Key: "versions", URL: "versions", Append: true}
			read := func() (string, CacheResult) {
				t.Helper()
				d, err := f.client.Document(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Body.Close()
				b, err := io.ReadAll(d.Body)
				if err != nil || int64(len(b)) != d.Size {
					t.Fatalf("%d bytes of %d, %v", len(b), d.Size, err)
				}
				return string(b), d.Result
			}
			if got, _ := read(); got != tc.first {
				t.Fatalf("first %q", got)
			}
			up.body = tc.second
			f.clock.Advance(6 * time.Minute)
			if got, _ := read(); got != tc.second {
				t.Errorf("second %q, want %q", got, tc.second)
			}
			if got := strings.Join(trimmed(up.seen), "|"); got != strings.Join(trimmed(strings.Split(tc.seen, "|")), "|") {
				t.Errorf("requests %q, want %q", got, tc.seen)
			}
			// What was stored is fresh, with the validators of the answer.
			if got, res := read(); got != tc.second || res != CacheHit {
				t.Errorf("third %q, %s", got, res)
			}
			f.clock.Advance(6 * time.Minute)
			if _, res := read(); res != CacheRevalidated && tc.second != "" {
				t.Errorf("unchanged since: %s", res)
			}
		})
	}
}

func trimmed(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.TrimSpace(s)
	}
	return out
}

// TestAppendLimitAndOutage: the size limit is of the whole document, and
// an upstream that fails during the tail leaves the copy to be served
// stale.
func TestAppendLimitAndOutage(t *testing.T) {
	f := newFixture(t, func(u *config.Upstream) { u.MaxMetadataBytes = 10 })
	repr := func(sum string) (string, string) { return "Repr-Digest", `sha-256="` + sum + `"` }
	up := &growing{body: "12345678", digest: repr}
	f.handle(up.ServeHTTP)
	req := DocumentRequest{Key: "versions", URL: "versions", Append: true}
	get := func() (*Document, error) {
		f.clock.Advance(6 * time.Minute)
		d, err := f.client.Document(context.Background(), req)
		if err == nil {
			_ = d.Body.Close()
		}
		return d, err
	}
	if _, err := get(); err != nil {
		t.Fatal(err)
	}
	up.body = "12345678901"
	if _, err := get(); err == nil || !strings.Contains(err.Error(), ErrTooLarge.Error()) {
		t.Errorf("a document over the limit: %v", err)
	}
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Repr-Digest", `sha-256="`+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))+`"`)
		w.Header().Set("Content-Range", "bytes 7-9/10")
		w.Header().Set("Content-Length", "3")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(w, "8") // and the connection breaks
	})
	if d, err := get(); err != nil || !d.Stale {
		t.Errorf("an upstream that breaks off: %+v, %v", d, err)
	}
}

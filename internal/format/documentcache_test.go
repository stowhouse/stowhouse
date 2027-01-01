package format

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

func bodyOf(t *testing.T, c *DocumentCache, key string) (string, bool) {
	t.Helper()
	b, ok := c.Body(key)
	if !ok {
		return "", false
	}
	var out strings.Builder
	n, err := b.WriteTo(&out)
	if err != nil || n != b.Size() || n != int64(out.Len()) {
		t.Fatalf("WriteTo = %d, %v; size %d, wrote %d", n, err, b.Size(), out.Len())
	}
	return out.String(), true
}

func TestDocumentCacheEvicts(t *testing.T) {
	c := NewDocumentCache(1000)
	c.Put("a", 1, 299)
	c.Put("b", 2, 299)
	c.Put("c", 3, 299)
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("a = %v, %v", v, ok)
	}
	c.Put("d", 4, 299) // b is now the least recently used.
	for key, want := range map[string]bool{"a": true, "b": false, "c": true, "d": true} {
		if _, ok := c.Get(key); ok != want {
			t.Errorf("%s kept: %v, want %v", key, ok, want)
		}
	}
	c.Put("big", 5, 501)
	if _, ok := c.Get("big"); ok || c.Used() != 900 {
		t.Errorf("an entry over half of the cache was kept (used %d)", c.Used())
	}
	c.Put("a", 6, 299)
	if v, _ := c.Get("a"); v != 1 || c.Used() != 900 {
		t.Errorf("putting a key again: %v, used %d", v, c.Used())
	}
}

func TestDocumentCacheNil(t *testing.T) {
	c := NewDocumentCache(0)
	if c != nil {
		t.Fatal("a cache of 0 bytes is not nil")
	}
	c.Put("a", 1, 1)
	p := c.Capture("b")
	defer p.Close()
	if n, err := p.Write([]byte("x")); n != 1 || err != nil {
		t.Errorf("Write = %d, %v", n, err)
	}
	p.Keep()
	if _, ok := c.Get("a"); ok || c.Used() != 0 {
		t.Error("a nil cache keeps entries")
	}
	if _, ok := c.Body("b"); ok {
		t.Error("a nil cache keeps bodies")
	}
}

func TestCapture(t *testing.T) {
	c := NewDocumentCache(8 * captureChunk)
	want := strings.Repeat("0123456789", captureChunk/5) // Two chunks.
	p := c.Capture("k")
	second := c.Capture("k")
	for _, w := range []io.Writer{p, second} {
		if _, err := io.Copy(w, iotestReader{strings.NewReader(want)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := c.Body("k"); ok {
		t.Error("a document is served before it is whole")
	}
	second.Keep()
	if _, ok := c.Body("k"); ok {
		t.Error("the second capture of a document kept it")
	}
	p.Keep()
	p.Close()
	if got, ok := bodyOf(t, c, "k"); !ok || got != want {
		t.Errorf("kept %d bytes, %v; want %d", len(got), ok, len(want))
	}
	if c.Used() != int64(len(want)+1) {
		t.Errorf("used %d, want %d", c.Used(), len(want)+1)
	}

	// One that is given up leaves nothing, and can be begun again.
	p = c.Capture("gone")
	_, _ = p.Write([]byte("half"))
	p.Close()
	if _, ok := c.Body("gone"); ok || c.Used() != int64(len(want)+1) {
		t.Errorf("a closed capture was kept, or holds memory (used %d)", c.Used())
	}
	p = c.Capture("gone")
	p.Keep()
	if got, ok := bodyOf(t, c, "gone"); !ok || got != "" {
		t.Errorf("an empty document: %q, %v", got, ok)
	}
}

// iotestReader hides strings.Reader's WriteTo, so that io.Copy writes in
// pieces that do not line up with chunks.
type iotestReader struct{ r *strings.Reader }

func (r iotestReader) Read(p []byte) (int, error) { return r.r.Read(p[:min(len(p), 1000)]) }

func TestCaptureGivesUp(t *testing.T) {
	c := NewDocumentCache(8 * captureChunk)
	c.Put("small", 1, 100)
	p := c.Capture("huge")
	defer p.Close()
	b := make([]byte, 5*captureChunk)
	if n, err := p.Write(b); n != len(b) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	p.Keep()
	if _, ok := c.Body("huge"); ok {
		t.Error("a document over half of the cache was kept")
	}
	if _, ok := c.Get("small"); !ok || c.Used() != 105 {
		t.Errorf("small kept: %v, used %d", ok, c.Used())
	}
}

func TestDocumentCacheConcurrent(t *testing.T) {
	const size = 16 * captureChunk
	c := NewDocumentCache(size)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 300 {
				key := fmt.Sprint((g + i) % 20)
				want := bytes.Repeat([]byte(key+","), 30_000)
				if b, ok := c.Body(key); ok {
					var got bytes.Buffer
					_, _ = b.WriteTo(&got)
					if !bytes.Equal(got.Bytes(), want) {
						t.Errorf("key %s holds another document", key)
						return
					}
					continue
				}
				p := c.Capture(key)
				_, _ = p.Write(want)
				if i%3 == 0 {
					p.Close()
				} else {
					p.Keep()
				}
				if used := c.Used(); used > size {
					t.Errorf("used %d of %d", used, size)
				}
			}
		})
	}
	wg.Wait()
	if c.captured != 0 || len(c.capturing) != 0 {
		t.Errorf("captures left %d bytes, %d keys", c.captured, len(c.capturing))
	}
	var sum int64
	for el := c.lru.Front(); el != nil; el = el.Next() {
		sum += el.Value.(*documentEntry).size
	}
	if sum != c.used || c.lru.Len() != len(c.byKey) {
		t.Errorf("entries take %d bytes, used is %d; %d in the list, %d in the map", sum, c.used, c.lru.Len(), len(c.byKey))
	}
}

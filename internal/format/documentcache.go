package format

import (
	"container/list"
	"io"
	"sync"
)

// captureChunk is how much a Capture reserves of its cache at a time.
const captureChunk = 64 << 10

// DocumentCache keeps what handlers derive from upstream metadata documents
// (config server.metadata_cache_memory): what a pass over a document read,
// and the document as written for clients. All repositories of a server
// share one.
//
// A key names everything the value depends on, the document by its digest,
// so an entry is never out of date and is only dropped to make room, least
// recently used first. Nothing that policy decides is kept: a handler judges
// every request, and its verdicts are part of the key of what it writes.
//
// It is safe for concurrent use. Values are shared between requests and must
// not be changed. A nil *DocumentCache keeps nothing.
type DocumentCache struct {
	mu   sync.Mutex
	size int64
	// used counts the entries and what captures hold; captured only the
	// latter, at most half of size, so that slow clients cannot take the
	// whole cache.
	used, captured int64
	lru            *list.List // of *documentEntry, most recently used first
	byKey          map[string]*list.Element
	// capturing are the keys being captured: one request at a time keeps
	// what it writes.
	capturing map[string]struct{}
}

type documentEntry struct {
	key   string
	value any
	size  int64
}

// NewDocumentCache returns a cache of size bytes, or nil for 0.
func NewDocumentCache(size int64) *DocumentCache {
	if size <= 0 {
		return nil
	}
	return &DocumentCache{size: size, lru: list.New(), byKey: map[string]*list.Element{}, capturing: map[string]struct{}{}}
}

// Get returns the value kept under key.
func (c *DocumentCache) Get(key string) (any, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.byKey[key]
	if !ok {
		return nil, false
	}
	c.lru.MoveToFront(el)
	return el.Value.(*documentEntry).value, true
}

// Put keeps value, of about size bytes, under key. A value larger than half
// of the cache is not kept.
func (c *DocumentCache) Put(key string, value any, size int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.put(key, value, size+int64(len(key)))
}

func (c *DocumentCache) put(key string, value any, size int64) {
	if _, ok := c.byKey[key]; ok || size > c.size/2 {
		return
	}
	c.used += size
	c.evict()
	c.byKey[key] = c.lru.PushFront(&documentEntry{key: key, value: value, size: size})
}

// evict drops entries until what is used fits. It always does: captures and
// one new entry take at most half of the cache each.
func (c *DocumentCache) evict() {
	for c.used > c.size {
		el := c.lru.Back()
		if el == nil {
			return
		}
		e := c.lru.Remove(el).(*documentEntry)
		delete(c.byKey, e.key)
		c.used -= e.size
	}
}

// Used returns the bytes the cache holds now.
func (c *DocumentCache) Used() int64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

// Body is a document kept by a Capture.
type Body struct {
	chunks [][]byte
	size   int64
}

// Size returns the document's length in bytes.
func (b *Body) Size() int64 { return b.size }

// WriteTo implements io.WriterTo.
func (b *Body) WriteTo(w io.Writer) (int64, error) {
	var n int64
	for _, c := range b.chunks {
		m, err := w.Write(c)
		n += int64(m)
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// Body returns the document kept under key by a Capture.
func (c *DocumentCache) Body(key string) (*Body, bool) {
	v, _ := c.Get(key)
	b, ok := v.(*Body)
	return b, ok
}

// Capture collects a document while it is written to a client, to keep it
// once it is whole. Its memory counts towards the cache from the start; when
// there is no room it stops collecting, which the client does not notice.
type Capture struct {
	c    *DocumentCache // nil once the capture is over, or keeps nothing
	key  string
	body Body
	held int64
}

// Capture begins to collect the document of key. The caller must Close it.
// It collects nothing when another request is collecting the same document.
func (c *DocumentCache) Capture(key string) *Capture {
	if c == nil {
		return &Capture{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, busy := c.capturing[key]; busy {
		return &Capture{}
	}
	c.capturing[key] = struct{}{}
	return &Capture{c: c, key: key}
}

// Write implements io.Writer. It never fails.
func (p *Capture) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 && p.c != nil {
		last := len(p.body.chunks) - 1
		if last < 0 || len(p.body.chunks[last]) == captureChunk {
			if !p.reserve() {
				p.Close()
				break
			}
			p.body.chunks = append(p.body.chunks, make([]byte, 0, captureChunk))
			last++
		}
		chunk := p.body.chunks[last]
		m := min(len(b), captureChunk-len(chunk))
		p.body.chunks[last] = append(chunk, b[:m]...)
		p.body.size += int64(m)
		b = b[m:]
	}
	return n, nil
}

func (p *Capture) reserve() bool {
	c := p.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.captured+captureChunk > c.size/2 {
		return false
	}
	p.held += captureChunk
	c.captured += captureChunk
	c.used += captureChunk
	c.evict()
	return true
}

// Keep puts the collected document, which must be whole, in the cache.
func (p *Capture) Keep() {
	if p.c == nil {
		return
	}
	// Most documents are far smaller than a chunk: do not hold, or count,
	// the rest of the last one.
	if last := len(p.body.chunks) - 1; last >= 0 {
		p.body.chunks[last] = append(make([]byte, 0, len(p.body.chunks[last])), p.body.chunks[last]...)
	}
	p.end(true)
}

// Close drops what was collected, unless Keep was called.
func (p *Capture) Close() {
	if p.c != nil {
		p.end(false)
	}
}

func (p *Capture) end(keep bool) {
	c := p.c
	c.mu.Lock()
	defer c.mu.Unlock()
	c.captured -= p.held
	c.used -= p.held
	delete(c.capturing, p.key)
	if keep {
		body := p.body
		c.put(p.key, &body, body.size+int64(len(p.key)))
	}
	p.c, p.body = nil, Body{}
}

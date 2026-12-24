// Package fakecloud holds in-memory subsets of Azure Blob Storage, Google
// Cloud Storage and S3 for tests, with the token endpoints that go with them. They
// check every request as the services do: signatures and tokens, checksums,
// the encoding of names. They are written from the services' documentation
// and share no code with the clients they test.
package fakecloud

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// ModTime is the modification time every object gets unless a test sets
// another.
var ModTime = time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)

// TB is what the fakes use of a testing.TB: they report requests that no
// correct client sends.
type TB interface {
	Errorf(format string, args ...any)
}

type object struct {
	data    []byte
	modTime time.Time
	// blocks are the committed blocks of an Azure blob.
	blocks map[string][]byte
}

// Intercept may answer a request, for the object key, instead of the fake;
// it returns false to let the fake handle it. The request's credentials
// were checked and its body can be read again.
type Intercept func(w http.ResponseWriter, r *http.Request, key string) bool

// objects is what the services have in common.
type objects struct {
	tb TB

	mu        sync.Mutex
	objects   map[string]*object
	requests  []string
	refused   []string // Signed URLs that were not accepted.
	intercept Intercept
	modTime   time.Time
	pageCap   int
	// ghosts are sizes that metadata requests report for missing objects.
	ghosts map[string]int
}

func newObjects(tb TB) objects {
	return objects{tb: tb, objects: map[string]*object{}, ghosts: map[string]int{}, modTime: ModTime, pageCap: 1000}
}

// Object returns the content stored under key.
func (o *objects) Object(key string) ([]byte, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	obj, ok := o.objects[key]
	if !ok {
		return nil, false
	}
	return obj.data, true
}

// Keys returns the keys of all objects, sorted.
func (o *objects) Keys() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Sorted(maps.Keys(o.objects))
}

// SetObject stores b under key.
func (o *objects) SetObject(key string, b []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.objects[key] = &object{data: b, modTime: o.modTime}
}

// SetModTime changes the modification time of the object key.
func (o *objects) SetModTime(key string, t time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.objects[key].modTime = t
}

// SetClock has objects stored from now on carry the modification time t.
func (o *objects) SetClock(t time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.modTime = t
}

// Vanish deletes the object key but has metadata requests still report it,
// as a stale cache in front of the service might.
func (o *objects) Vanish(key string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ghosts[key] = len(o.objects[key].data)
	delete(o.objects, key)
}

// SetIntercept sets the function that sees every request first. Nil
// removes it. It returns the one set before.
func (o *objects) SetIntercept(f Intercept) Intercept {
	o.mu.Lock()
	defer o.mu.Unlock()
	old := o.intercept
	o.intercept = f
	return old
}

// SetPageCap bounds the pages of listings below what a client asks for.
func (o *objects) SetPageCap(n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.pageCap = n
}

// Requests returns the requests seen so far whose credentials were good,
// each as "METHOD key?query".
func (o *objects) Requests() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.requests)
}

// Count returns how many requests start with prefix and contain every one
// of parts.
func (o *objects) Count(prefix string, parts ...string) int {
	n := 0
	for _, r := range o.Requests() {
		if strings.HasPrefix(r, prefix) && !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(r, p) }) {
			n++
		}
	}
	return n
}

// intercepted records r and reports whether a test answered it.
func (o *objects) intercepted(w http.ResponseWriter, r *http.Request, key string) bool {
	o.mu.Lock()
	o.requests = append(o.requests, r.Method+" "+key+"?"+r.URL.RawQuery)
	f := o.intercept
	o.mu.Unlock()
	return f != nil && f(w, r, key)
}

// page returns the keys under prefix from start on, at most limit of them,
// and whether more follow. The caller holds o.mu.
func (o *objects) page(prefix, start string, limit int) (keys []string, next string) {
	for _, k := range slices.Sorted(maps.Keys(o.objects)) {
		if !strings.HasPrefix(k, prefix) || k < start {
			continue
		}
		if len(keys) == min(limit, o.pageCap) {
			return keys, k
		}
		keys = append(keys, k)
	}
	return keys, ""
}

// span is the part of size bytes a Range header asks for. status is 200
// without one, 206, or 416.
func span(header string, size int) (first, last, status int) {
	if header == "" {
		return 0, size - 1, http.StatusOK
	}
	if open, ok := strings.CutSuffix(header, "-"); ok {
		header = fmt.Sprintf("%s-%d", open, size-1)
		if _, err := fmt.Sscanf(header, "bytes=%d-", &first); err == nil && first >= size {
			return 0, 0, http.StatusRequestedRangeNotSatisfiable
		}
	}
	if _, err := fmt.Sscanf(header, "bytes=%d-%d", &first, &last); err != nil || first > last {
		return 0, size - 1, http.StatusOK // An unusable Range is ignored.
	}
	if first >= size {
		return 0, 0, http.StatusRequestedRangeNotSatisfiable
	}
	return first, min(last, size-1), http.StatusPartialContent
}

// Tokens issues bearer tokens, of which only the last is valid.
type Tokens struct {
	mu      sync.Mutex
	issued  int
	revoked bool
}

// Issue returns a new token.
func (t *Tokens) Issue() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.issued++
	t.revoked = false
	return t.current()
}

func (t *Tokens) current() string { return fmt.Sprintf("ACCESS-TOKEN-do-not-print-%d", t.issued) }

// Revoke makes the last token invalid.
func (t *Tokens) Revoke() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revoked = true
}

// Issued returns how many tokens were issued.
func (t *Tokens) Issued() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.issued
}

func (t *Tokens) valid(authorization string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.issued > 0 && !t.revoked && authorization == "Bearer "+t.current()
}

package testutil

import (
	"net/http"
	"sync"
)

// Inflight counts requests a handler is still serving. A handler can finish
// writing a response, so the client returns, and only then record its audit
// event; a test that reads the audit log right after a request must first
// Wait for the handler to return.
type Inflight struct {
	mu   sync.Mutex
	cond *sync.Cond
	n    int
}

// Wrap returns h counted by f.
func (f *Inflight) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.n++
		f.mu.Unlock()
		defer func() {
			f.mu.Lock()
			f.n--
			if f.n == 0 && f.cond != nil {
				f.cond.Broadcast()
			}
			f.mu.Unlock()
		}()
		h.ServeHTTP(w, r)
	})
}

// Wait blocks until no request is being served.
func (f *Inflight) Wait() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cond == nil {
		f.cond = sync.NewCond(&f.mu)
	}
	for f.n > 0 {
		f.cond.Wait()
	}
}

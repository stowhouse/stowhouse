package fakeupstream

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Files is a fake web server of plain files, the upstream of a generic
// proxy: each file with an ETag and a Last-Modified, and redirects.
type Files struct {
	requestLog
	// URL is the server's base URL, without a trailing slash.
	URL string

	mu        sync.Mutex
	files     map[string]string // by path below the root
	redirects map[string]string // Location by path below the root
	down      bool
}

// NewFiles starts a fake file server.
func NewFiles(t testing.TB) *Files {
	t.Helper()
	f := &Files{files: map[string]string{}, redirects: map[string]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// Set serves body at path ("dir/file"), replacing what was there.
func (f *Files) Set(path, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = body
}

// Redirect answers path with a 302 to location.
func (f *Files) Redirect(path, location string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.redirects[path] = location
}

// SetDown makes every request fail with 503, or ends that.
func (f *Files) SetDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

// ServeHTTP implements http.Handler, so that a test can serve the files
// from a server of its own.
func (f *Files) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.add(r.URL.RequestURI())
	path := strings.TrimPrefix(r.URL.Path, "/")
	f.mu.Lock()
	body, ok := f.files[path]
	to, down := f.redirects[path], f.down
	f.mu.Unlock()
	switch {
	case down:
		http.Error(w, "down", http.StatusServiceUnavailable)
	case to != "":
		http.Redirect(w, r, to, http.StatusFound)
	case !ok:
		http.NotFound(w, r)
	default:
		sum := sha256.Sum256([]byte(body))
		w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "", time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC), bytes.NewReader([]byte(body)))
	}
}

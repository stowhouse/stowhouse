package blob

import (
	"net/http"
	"testing"
)

// FakeS3 is the fake object store of this package's tests, for the tests of
// other packages' code against S3 (scrub_external_test.go).
type FakeS3 struct{ f *fakeS3 }

// NewFakeS3Store returns an S3 store over a fake.
func NewFakeS3Store(t *testing.T) (*S3, FakeS3) {
	s, f := newTestS3(t, true, nil)
	return s, FakeS3{f}
}

// SetBlob replaces the stored object of d, and DeleteBlob removes it.
func (f FakeS3) SetBlob(s *S3, d Digest, b []byte) { f.f.setObject(s.key(d), b) }

// DeleteBlob removes the stored object of d.
func (f FakeS3) DeleteBlob(s *S3, d Digest) { f.f.deleteObject(s.key(d)) }

// Requests returns the requests so far as "METHOD key?query" and forgets
// them.
func (f FakeS3) Requests() []string {
	f.f.mu.Lock()
	defer f.f.mu.Unlock()
	r := f.f.requests
	f.f.requests = nil
	return r
}

// Intercept answers the GETs of d with h.
func (f FakeS3) Intercept(s *S3, d Digest, h http.HandlerFunc) {
	key := s.key(d)
	f.f.mu.Lock()
	defer f.f.mu.Unlock()
	f.f.intercept = func(w http.ResponseWriter, r *http.Request, k string) bool {
		if k != key || r.Method != http.MethodGet {
			return false
		}
		h(w, r)
		return true
	}
}

package apt

import (
	"net/http/httptest"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// This file lets the external tests (package apt_test) use the hosted test
// environment. They need it for tests that import internal/bundle, which
// imports this package: such a test cannot be in package apt itself.

// TokWrite is the token of the writer of the hosted test environment.
const TokWrite = tokWrite

// HostedTestEnv is a hosted apt test environment.
type HostedTestEnv struct{ e *hostedEnv }

// NewHostedTestEnv returns a fresh hosted test environment.
func NewHostedTestEnv(t *testing.T) *HostedTestEnv { return &HostedTestEnv{e: newHostedEnv(t)} }

// Do sends one request to a repository of the environment.
func (x *HostedTestEnv) Do(method, repo, path, token string, body []byte) *httptest.ResponseRecorder {
	return x.e.do(method, repo, path, token, body)
}

// Get returns the body of a 200 answer for a path of a repository.
func (x *HostedTestEnv) Get(repo, path string) []byte { return x.e.get(repo, path) }

// Release reads and verifies the Release of a distribution.
func (x *HostedTestEnv) Release(repo, dist string) { x.e.release(repo, dist) }

// Config is the environment's configuration.
func (x *HostedTestEnv) Config() *config.Config { return x.e.cfg }

// Store is the environment's metadata store.
func (x *HostedTestEnv) Store() *testutil.Store { return x.e.store }

// Blobs is the environment's blob store.
func (x *HostedTestEnv) Blobs() blob.Store { return x.e.blobs }

// Audit is the environment's audit output.
func (x *HostedTestEnv) Audit() *testutil.SyncBuffer { return x.e.audit }

// HelloDeb is the test package "hello" 1.0 carrying a note.
func HelloDeb(t testing.TB, note string) []byte { return helloDeb(t, note) }

// PackagesOf lists the "name path" pairs of a Packages index.
func PackagesOf(b []byte) []string { return packagesOf(b) }

// WantCode fails the test unless the recorder holds the status.
func WantCode(t *testing.T, what string, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	wantCode(t, what, rec, code)
}

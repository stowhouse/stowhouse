package apt

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const testRepo = "debian"

// uses counts what a handler records: downloads, and uses that are none.
type uses struct{ downloads, touches atomic.Int64 }

func (u *uses) Touch(string, coord.Coordinates)    { u.touches.Add(1) }
func (u *uses) Download(string, coord.Coordinates) { u.downloads.Add(1) }

// env is a running apt repository in front of a fakeupstream.Apt
// archive.
type env struct {
	uses     uses
	up       *fakeupstream.Apt
	store    *testutil.MemStore
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	handler  *Handler
	srv      *httptest.Server
	repoURL  string
	inflight testutil.Inflight
}

type envOptions struct {
	archive fakeupstream.AptOptions
	// dists are apt.distributions; default [bookworm].
	dists []string
	// flat are apt.flat, instead of dists.
	flat []string
	// archs are apt.architectures; default [amd64].
	archs []string
	// noCheckValidUntil turns apt.check_valid_until off.
	noCheckValidUntil bool
	// otherKey configures a key the archive does not sign with.
	otherKey bool
	rules    []config.Rule
	dryRun   bool
	// clock is the policy clock; nil means time.Now.
	clock func() time.Time
	// upstreamURL replaces the archive's URL (an unreachable upstream).
	upstreamURL string
	// populate adds packages to the archive before it is published; nil
	// adds the default set (see defaultPackages).
	populate func(t *testing.T, a *fakeupstream.Apt)
}

// defaultPackages: hello 2.10-3 (amd64, arm64), an epoch version, an
// architecture-independent package, and a package in bookworm-updates.
func defaultPackages(t *testing.T, a *fakeupstream.Apt) {
	a.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	a.Add(t, "bookworm", "main", "hello", "2.10-3", "arm64", nil)
	a.Add(t, "bookworm", "main", "libfoo", "1:2.3-1", "amd64", nil)
	a.Add(t, "bookworm", "contrib", "docs", "1.0", "all", nil)
	a.Add(t, "bookworm-updates", "main", "hello", "2.10-4", "amd64", nil)
}

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{up: fakeupstream.NewApt(t, o.archive), store: testutil.NewMemStore(), audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry()}
	if o.populate == nil {
		o.populate = defaultPackages
	}
	o.populate(t, e.up)
	e.up.Publish(t)
	blobs, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	upURL := e.up.URL
	if o.upstreamURL != "" {
		upURL = o.upstreamURL
	}
	upCfg := config.Upstream{
		URL:         upURL,
		Timeout:     config.Duration(10 * time.Second),
		MetadataTTL: config.Duration(time.Hour),
		MaxStale:    config.Duration(24 * time.Hour),
		NegativeTTL: config.Duration(time.Minute),
		Breaker:     config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
	}
	up, err := upstream.New(upstream.Options{Repo: testRepo, Config: upCfg, Blobs: blobs, Meta: e.store})
	if err != nil {
		t.Fatal(err)
	}
	for i := range o.rules {
		if o.rules[i].OnError == "" {
			o.rules[i].OnError = config.FailClosed
		}
	}
	eng, err := policy.New(policy.Options{Repo: testRepo, Rules: o.rules, DecisionCacheTTL: time.Hour, Store: e.store, DryRun: o.dryRun, Now: o.clock})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	if o.dists == nil && o.flat == nil {
		o.dists = []string{"bookworm"}
	}
	if o.archs == nil {
		o.archs = []string{"amd64"}
	}
	key := e.up.Key
	if o.otherKey {
		key = testutil.NewPGPKey(t)
	}
	keyring := filepath.Join(t.TempDir(), "archive.gpg")
	if err := os.WriteFile(keyring, key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	repo := config.Repository{Name: testRepo, Format: config.FormatApt, Type: config.TypeProxy, Upstream: upCfg,
		Apt: &config.AptSettings{KeyringFiles: []string{keyring}, Distributions: o.dists, Flat: o.flat, Architectures: o.archs, CheckValidUntil: !o.noCheckValidUntil}}
	e.handler, err = New(repo, format.Deps{Access: &e.uses, Upstream: up, Blobs: blobs, Policy: eng, Audit: rec, Metrics: metrics.New(e.registry)})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath(testRepo), e.inflight.Wrap(e.handler))
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	e.repoURL = e.srv.URL + "/repository/" + testRepo
	return e
}

type response struct {
	StatusCode int
	Header     http.Header
}

func (e *env) do(t *testing.T, method, p string, hdr http.Header) (response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, e.repoURL+p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	e.inflight.Wait()
	return response{StatusCode: resp.StatusCode, Header: resp.Header}, body
}

func (e *env) get(t *testing.T, p string) (response, []byte) {
	t.Helper()
	return e.do(t, http.MethodGet, p, nil)
}

// mustGet fetches p and fails the test unless it is 200.
func (e *env) mustGet(t *testing.T, p string) []byte {
	t.Helper()
	resp, body := e.get(t, p)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d: %s", p, resp.StatusCode, body)
	}
	return body
}

func auditHas(t *testing.T, e *env, action, coords, decision, want string) bool {
	t.Helper()
	e.inflight.Wait()
	for _, l := range e.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		rule, _ := l["rule"].(string)
		if l["action"] == action && l["coords"] == coords && (decision == "" || l["decision"] == decision) &&
			(want == "" || strings.Contains(reason, want) || strings.Contains(rule, want)) {
			return true
		}
	}
	return false
}

func (e *env) metric(name string) string {
	var b bytes.Buffer
	e.registry.WriteTo(&b)
	for l := range strings.SplitSeq(b.String(), "\n") {
		if strings.HasPrefix(l, name+`{repo="`+testRepo+`"}`) {
			return l
		}
	}
	return ""
}

func (e *env) upstreamRequests(sub string) []string {
	var out []string
	for _, r := range e.up.Requests() {
		if strings.Contains(r, sub) {
			out = append(out, r)
		}
	}
	return out
}

func parseHTTPTime(s string) (time.Time, error) { return http.ParseTime(s) }

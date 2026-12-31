package rpm

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"maps"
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

// parsePrimary reads decompressed primary metadata into a primaryIndex.
// An entry listed with a SHA-1 checksum only is unusable.
func parsePrimary(r io.Reader) (*primaryIndex, error) { return parsePrimaryWith(r, false) }

const testRepo = "fedora"

// uses counts what a handler records: downloads, and uses that are none.
type uses struct{ downloads, touches atomic.Int64 }

func (u *uses) Touch(string, coord.Coordinates)    { u.touches.Add(1) }
func (u *uses) Download(string, coord.Coordinates) { u.downloads.Add(1) }

// env is a running rpm repository in front of a fakeupstream.RPM.
type env struct {
	uses     uses
	up       *fakeupstream.RPM
	store    *testutil.MemStore
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	handler  *Handler
	repoURL  string
	inflight testutil.Inflight
}

type envOptions struct {
	repo fakeupstream.RPMOptions
	// noKeyring configures no keyring; otherKey one the repository does
	// not sign with.
	noKeyring, otherKey bool
	// passthrough turns rpm.filter_metadata off.
	passthrough bool
	// revalidate asks upstream for metadata on every request.
	revalidate bool
	rules      []config.Rule
	dryRun     bool
	// paths is rpm.paths; allowSHA1 rpm.allow_sha1.
	paths     []string
	allowSHA1 bool
	// upstreamURL replaces the fake repository's URL as upstream.url (a
	// server holding several repositories).
	upstreamURL string
	// moreKeys are further keys repomd.xml may be signed by.
	moreKeys []*testutil.PGPKey
	// populate adds packages before the repository is published; nil adds
	// defaultPackages.
	populate func(*fakeupstream.RPM)
	// approvals is the engine's approval source (ADR 0052).
	approvals policy.ApprovalSource
}

// defaultPackages: hello (x86_64 and noarch), an epoch version, and evil,
// published an hour ago (refused by a min-age rule of a day).
func defaultPackages(f *fakeupstream.RPM) {
	f.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "x86_64", License: "GPL-3.0-or-later"})
	f.Add(fakeupstream.RPMPackage{Name: "hello-doc", Version: "2.12", Release: "1.fc40", Arch: "noarch"})
	f.Add(fakeupstream.RPMPackage{Name: "openssl", Epoch: "1", Version: "3.2.2", Release: "3.fc40", Arch: "x86_64"})
	f.Add(fakeupstream.RPMPackage{Name: "evil", Version: "1.0", Release: "1", Arch: "x86_64", Published: time.Now().Add(-time.Hour)})
}

func minAge() config.Rule {
	return config.Rule{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(24 * time.Hour)}
}

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{up: fakeupstream.NewRPM(t, o.repo), store: testutil.NewMemStore(), audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry()}
	if o.populate == nil {
		o.populate = defaultPackages
	}
	o.populate(e.up)
	e.up.Publish(t)
	blobs, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	if o.upstreamURL == "" {
		o.upstreamURL = e.up.URL
	}
	upCfg := config.Upstream{
		URL:         o.upstreamURL,
		Timeout:     config.Duration(10 * time.Second),
		MetadataTTL: config.Duration(time.Hour),
		MaxStale:    config.Duration(24 * time.Hour),
		NegativeTTL: config.Duration(time.Minute),
		Breaker:     config.Breaker{FailureThreshold: 100, OpenFor: config.Duration(time.Second)},
	}
	if o.revalidate {
		upCfg.MetadataTTL = config.Duration(time.Nanosecond)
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
	eng, err := policy.New(policy.Options{Repo: testRepo, Rules: o.rules, DecisionCacheTTL: time.Hour, Store: e.store, DryRun: o.dryRun, Approvals: o.approvals})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	settings := &config.RPMSettings{FilterMetadata: !o.passthrough, VerifyRepomd: !o.noKeyring, Paths: o.paths, AllowSHA1: o.allowSHA1}
	if !o.noKeyring {
		key := e.up.Key
		if o.otherKey {
			key = testutil.NewPGPKey(t)
		}
		keyring := filepath.Join(t.TempDir(), "repo.gpg")
		if err := os.WriteFile(keyring, key.PublicKey(t), 0o600); err != nil {
			t.Fatal(err)
		}
		settings.KeyringFiles = []string{keyring}
		for _, k := range o.moreKeys {
			f := filepath.Join(t.TempDir(), "more.gpg")
			if err := os.WriteFile(f, k.PublicKey(t), 0o600); err != nil {
				t.Fatal(err)
			}
			settings.KeyringFiles = append(settings.KeyringFiles, f)
		}
	}
	repo := config.Repository{Name: testRepo, Format: config.FormatRPM, Type: config.TypeProxy, Upstream: upCfg, RPM: settings}
	e.handler, err = New(repo, format.Deps{Access: &e.uses, Upstream: up, Blobs: blobs, Policy: eng, Audit: rec, Metrics: metrics.New(e.registry)})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(format.MountPath(testRepo), e.inflight.Wrap(e.handler))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	e.repoURL = srv.URL + "/repository/" + testRepo
	return e
}

// response is what a test reads of an HTTP response besides its body.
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
	maps.Copy(req.Header, hdr)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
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

// expect fetches p and fails the test unless the status is want and the
// body contains sub.
func (e *env) expect(t *testing.T, p string, want int, sub string) []byte {
	t.Helper()
	resp, body := e.get(t, p)
	if resp.StatusCode != want || !strings.Contains(string(body), sub) {
		t.Fatalf("GET %s = %d %q, want %d containing %q", p, resp.StatusCode, body, want, sub)
	}
	return body
}

// servedPrimary returns the decompressed primary the served repomd.xml
// lists, after checking it against the listed checksums.
func (e *env) servedPrimary(t *testing.T) (string, *repomd) {
	t.Helper()
	body := e.mustGet(t, "/"+repomdFile)
	m, err := parseRepomd(body)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := m.primary()
	if err != nil {
		t.Fatal(err)
	}
	gz := e.mustGet(t, "/"+ref.href)
	if blob.Sum(gz) != ref.digest || int64(len(gz)) != ref.size {
		t.Fatalf("served primary does not match the served repomd.xml")
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	xml, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if blob.Sum(xml) != ref.openDigest || int64(len(xml)) != ref.openSize {
		t.Fatalf("served primary's content does not match its open-checksum")
	}
	return string(xml), m
}

func auditHas(t *testing.T, e *env, action, coords, want string) bool {
	t.Helper()
	e.inflight.Wait()
	for _, l := range e.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		rule, _ := l["rule"].(string)
		if l["action"] == action && l["coords"] == coords && (want == "" || strings.Contains(reason, want) || strings.Contains(rule, want)) {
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

// primary returns the primary entry, verified and readable.
func (m *repomd) primary() (dataRef, error) { return m.primaryRef(false) }

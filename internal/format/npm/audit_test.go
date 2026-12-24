package npm

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// storeClaims is the policy.ClaimSource of a hosted store.
type storeClaims struct{ s *hostedStore }

func (c storeClaims) HostedClaims(ctx context.Context, _ string) ([]meta.HostedClaim, error) {
	if err := c.s.err("HostedClaims"); err != nil {
		return nil, err
	}
	return c.s.ListHostedClaimsIn(ctx, []string{"internal", "internal2"})
}

func (storeClaims) ClaimGeneration() uint64 { return 0 }

func gz(t *testing.T, s string) io.Reader {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = io.WriteString(zw, s)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return &b
}

const isNumberAdvisory = `{"is-number":[{"id":1001,"url":"https://github.com/advisories/GHSA-x","title":"bad","severity":"high","vulnerable_versions":"<7.0.1"}],
  "not-asked":[{"id":1,"title":"x","severity":"low","vulnerable_versions":"*"}]}`

// asked returns the names of the last audit the upstream got.
func asked(t *testing.T, f *fixtureRegistry) []string {
	t.Helper()
	p := f.posts()
	if len(p) == 0 {
		return nil
	}
	var q map[string][]string
	if err := json.Unmarshal(p[len(p)-1], &q); err != nil {
		t.Fatalf("upstream got %s: %v", p[len(p)-1], err)
	}
	return slices.Sorted(maps.Keys(q))
}

func (e *groupEnv) audit(repo, token, path, body string) (int, http.Header, string) {
	e.t.Helper()
	rec := e.do(http.MethodPost, repo, path, token, gz(e.t, body), "Content-Encoding", "gzip", "Content-Type", "application/json")
	return rec.Code, rec.Result().Header, rec.Body.String()
}

// TestProxyAudit: a proxy asks its upstream, but not about names that are
// claimed, excluded or malformed, and says how many it held back.
func TestProxyAudit(t *testing.T) {
	e := newGroupEnv(t)
	e.proxy.reg.set(auditBulkPath, []byte(isNumberAdvisory))
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "@acme/secret", "1.0.0", "x"), http.StatusCreated)
	e.proxy.handler.patterns = format.NewUpstreamFilter(config.Repository{Format: config.FormatNPM, Upstream: config.Upstream{Exclude: []string{"@hidden/*"}}})

	body := `{"is-number":["7.0.0","7.0.0"],"@acme/secret":["1.0.0"],"@hidden/x":["1.0.0"],"../up":["1.0.0"],"local":["file:../local"]}`
	code, hdr, got := e.audit("npm-proxy", tokGroupAdmin, auditBulkPath, body)
	if code != http.StatusOK || !strings.Contains(got, `"id":1001`) || strings.Contains(got, "not-asked") {
		t.Fatalf("audit = %d %s", code, got)
	}
	if a := asked(t, e.proxy.reg); !slices.Equal(a, []string{"is-number"}) {
		t.Errorf("the upstream was asked about %q", a)
	}
	if n := hdr.Get("npm-notice"); !strings.HasPrefix(n, "3 packages were not audited") {
		t.Errorf("npm-notice = %q", n)
	}
	if hdr.Get(format.HeaderAuditWithheld) != "" {
		t.Error("the internal header reached a client")
	}

	// Nothing left to ask: no request.
	n := len(e.proxy.reg.posts())
	if code, _, got := e.audit("npm-proxy", tokGroupAdmin, auditBulkPath, `{"@acme/secret":["1.0.0"]}`); code != http.StatusOK || strings.TrimSpace(got) != "{}" {
		t.Errorf("only internal names = %d %s", code, got)
	}
	if len(e.proxy.reg.posts()) != n {
		t.Error("the upstream was asked about nothing")
	}
	// Without a token there is no audit of a closed proxy.
	if code, _, _ := e.audit("npm-proxy", "", auditBulkPath, body); code != http.StatusUnauthorized {
		t.Errorf("anonymous audit = %d", code)
	}
	if code, _, _ := e.audit("npm-proxy", tokGroupReader, auditBulkPath, body); code != http.StatusForbidden {
		t.Errorf("audit without read = %d", code)
	}
}

// TestAuditClaimsUnreadable: when which names are internal is not known,
// none leaves.
func TestAuditClaimsUnreadable(t *testing.T) {
	e := newGroupEnv(t)
	e.proxy.reg.set(auditBulkPath, []byte("{}"))
	e.store.fail["HostedClaims"] = errors.New("database down")
	for _, repo := range []string{"npm-proxy", "all"} {
		if code, _, got := e.audit(repo, tokGroupAdmin, auditBulkPath, `{"is-number":["7.0.0"]}`); code != http.StatusServiceUnavailable {
			t.Errorf("%s: audit = %d %s", repo, code, got)
		}
	}
	if len(e.proxy.reg.posts()) != 0 {
		t.Error("names were sent")
	}
}

func TestAuditBadRequests(t *testing.T) {
	e := newGroupEnv(t)
	e.proxy.reg.set(auditBulkPath, []byte("{}"))
	for name, tc := range map[string]struct {
		body io.Reader
		enc  string
		want int
	}{
		"not gzip":   {strings.NewReader("{}"), "gzip", http.StatusBadRequest},
		"not JSON":   {strings.NewReader("nope"), "", http.StatusBadRequest},
		"an array":   {strings.NewReader("[]"), "", http.StatusBadRequest},
		"brotli":     {strings.NewReader("{}"), "br", http.StatusUnsupportedMediaType},
		"a bomb":     {gz(t, `{"a":["`+strings.Repeat("1", maxAuditBody)+`"]}`), "gzip", http.StatusRequestEntityTooLarge},
		"too long":   {strings.NewReader(strings.Repeat(" ", maxAuditBody+1)), "", http.StatusRequestEntityTooLarge},
		"cut gzip":   {io.LimitReader(gz(t, `{"is-number":["7.0.0"]}`), 20), "gzip", http.StatusBadRequest},
		"plain JSON": {strings.NewReader(`{"is-number":["7.0.0"]}`), "", http.StatusOK},
	} {
		if rec := e.do(http.MethodPost, "npm-proxy", auditBulkPath, tokGroupAdmin, tc.body, "Content-Encoding", tc.enc); rec.Code != tc.want {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, tc.want)
		}
	}
	if rec := e.do(http.MethodGet, "npm-proxy", auditBulkPath, tokGroupAdmin, nil); rec.Code != http.StatusNotFound {
		t.Errorf("GET = %d", rec.Code)
	}
	// A deep tree is bounded by its nodes, not by the stack.
	deep := strings.Repeat(`{"dependencies":{"a":`, 5000) + `{}` + strings.Repeat(`}}`, 5000)
	if code, _, _ := e.audit("npm-proxy", tokGroupAdmin, auditQuickPath, deep); code != http.StatusOK && code != http.StatusBadRequest {
		t.Errorf("deep tree = %d", code)
	}
}

func TestAuditUpstreamFailures(t *testing.T) {
	e := newGroupEnv(t)
	const body = `{"is-number":["7.0.0"]}`
	// The fixture has no audit: 404.
	for _, repo := range []string{"npm-proxy", "all", "ro"} {
		if code, _, got := e.audit(repo, tokGroupAdmin, auditBulkPath, body); code != http.StatusNotFound || !strings.Contains(got, "offer") {
			t.Errorf("%s without an audit upstream = %d %s", repo, code, got)
		}
	}
	if code, _, got := e.audit("internal", tokGroupAdmin, auditBulkPath, body); code != http.StatusNotFound || !strings.Contains(got, "hosted repository offers no audit") {
		t.Errorf("hosted = %d %s", code, got)
	}
	e.proxy.reg.set(auditBulkPath, []byte("<html>"))
	if code, _, _ := e.audit("npm-proxy", tokGroupAdmin, auditBulkPath, body); code < 500 {
		t.Errorf("malformed upstream answer = %d", code)
	}
	e.proxy.reg.setStatus(http.StatusBadGateway)
	for _, repo := range []string{"npm-proxy", "all"} {
		if code, _, _ := e.audit(repo, tokGroupAdmin, auditBulkPath, body); code < 500 {
			t.Errorf("%s with a failing upstream = %d: must not pass for clean", repo, code)
		}
	}
}

// legacyTree is what npm 6 and pnpm send, trimmed.
const legacyTree = `{"name":"private-project","version":"1.0.0","requires":{"is-number":"^7.0.0"},"dependencies":{
  "is-number":{"version":"7.0.0","integrity":"sha512-x","requires":{},"dependencies":{}},
  "@acme/secret":{"version":"1.0.0","dependencies":{"is-number":{"version":"6.0.0"}}},
  "aliased":{"version":"npm:is-number@8.0.0"},
  "from-git":{"version":"git+ssh://git@git.example/x.git#abc"}}}`

func TestAuditLegacy(t *testing.T) {
	e := newGroupEnv(t)
	e.proxy.reg.set(auditBulkPath, []byte(isNumberAdvisory))
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "@acme/secret", "1.0.0", "x"), http.StatusCreated)
	for _, repo := range []string{"npm-proxy", "all"} {
		for _, path := range []string{auditFullPath, auditQuickPath} {
			code, _, got := e.audit(repo, tokGroupAdmin, path, legacyTree)
			if code != http.StatusOK {
				t.Fatalf("%s %s = %d %s", repo, path, code, got)
			}
			sent := e.proxy.reg.posts()
			for _, private := range []string{"private-project", "acme", "git", "aliased"} {
				if strings.Contains(string(sent[len(sent)-1]), private) {
					t.Errorf("%s %s: %q left: %s", repo, path, private, sent[len(sent)-1])
				}
			}
			var r auditReport
			if err := json.Unmarshal([]byte(got), &r); err != nil {
				t.Fatal(err)
			}
			a := r.Advisories["1001"]
			if a.Module != "is-number" || a.Patched != ">=7.0.1" || len(a.Findings) != 2 ||
				a.Findings[0].Version != "6.0.0" || !slices.Equal(a.Findings[0].Paths, []string{"@acme/secret>is-number"}) ||
				!slices.Equal(a.Findings[1].Paths, []string{"is-number"}) {
				t.Errorf("%s %s: advisory %+v", repo, path, a)
			}
			if r.Metadata.Vulnerabilities["high"] != 2 || r.Metadata.Total != 5 || len(r.Actions) != 1 || len(r.Actions[0].Resolves) != 2 {
				t.Errorf("%s %s: %+v", repo, path, r)
			}
		}
	}
}

// TestGroupAudit: a group asks its proxies, needs only read, keeps its
// exclusive names, and counts what nobody audited.
func TestGroupAudit(t *testing.T) {
	e := newGroupEnv(t)
	e.proxy.reg.set(auditBulkPath, []byte(isNumberAdvisory))
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "@acme/secret", "1.0.0", "x"), http.StatusCreated)
	body := `{"is-number":["7.0.0"],"is-odd":["1.0.0"],"@acme/secret":["1.0.0"],"@acme/unclaimed":["1.0.0"]}`

	code, hdr, got := e.audit("all", tokGroupReader, auditBulkPath, body)
	if code != http.StatusOK || !strings.Contains(got, `"id":1001`) {
		t.Fatalf("audit = %d %s", code, got)
	}
	if a := asked(t, e.proxy.reg); !slices.Equal(a, []string{"@acme/unclaimed", "is-number", "is-odd"}) {
		t.Errorf("the upstream was asked about %q", a)
	}
	if n := hdr.Get("npm-notice"); !strings.HasPrefix(n, "1 package was not audited") {
		t.Errorf("npm-notice = %q", n)
	}
	if hdr.Get(format.HeaderAuditWithheld) != "" {
		t.Error("the internal header reached a client")
	}
	// Exclusive names never go to a proxy, so nor do they in an audit.
	_, hdr, _ = e.audit("excl", tokGroupReader, auditBulkPath, body+" ")
	if n := hdr.Get("npm-notice"); !strings.HasPrefix(n, "4 packages were not audited") {
		t.Errorf("excl: npm-notice = %q", n)
	}
	if code, _, _ := e.audit("all", "", auditBulkPath, body); code != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", code)
	}
	if code, _, _ := e.audit("excl", tokGroupWriter, auditBulkPath, body); code != http.StatusForbidden {
		t.Errorf("no read on the group = %d", code)
	}

	// A member that is not served may be a hosted one whose names would
	// then leave.
	n := len(e.proxy.reg.posts())
	delete(e.members, "internal")
	if code, _, _ := e.audit("all", tokGroupReader, auditBulkPath, body); code != http.StatusServiceUnavailable || len(e.proxy.reg.posts()) != n {
		t.Errorf("a member missing = %d, %d requests", code, len(e.proxy.reg.posts())-n)
	}
}

// TestAuditTreePathsBounded: the places of a deep tree's packages add up to
// far more than its body, so they are bounded on their own.
func TestAuditTreePathsBounded(t *testing.T) {
	root := auditNode{Version: "1.0.0"}
	for range 1000 {
		root = auditNode{Version: "1.0.0", Dependencies: map[string]auditNode{strings.Repeat("a", 1000): root}}
	}
	q := &auditRequest{packages: map[string][]string{}, tree: &auditTree{paths: map[[2]string][]string{}, count: map[[2]string]int{}}}
	if err := q.walk(root, ""); !errors.Is(err, errAuditTree) {
		t.Errorf("a 1 MB tree with 500 MB of paths: walk = %v, want %v", err, errAuditTree)
	}
	if q.tree.pathBytes > maxAuditPathBytes+1<<20 {
		t.Errorf("built %d bytes of paths", q.tree.pathBytes)
	}
}

func TestInVulnerable(t *testing.T) {
	for _, tc := range []struct {
		rng, v  string
		want    bool
		patched string
	}{
		{"<1.2.3", "1.2.2", true, ">=1.2.3"},
		{"<1.2.3", "1.2.3", false, ">=1.2.3"},
		{">=2.0.0 <2.1.4", "2.1.0", true, ">=2.1.4"},
		{">=2.0.0 <2.1.4", "1.9.0", false, ">=2.1.4"},
		{"<1.0.0 || >=2.0.0 <2.1.4", "2.0.1", true, ">=2.1.4"},
		{"<1.0.0||>=2.0.0 <2.1.4", "1.5.0", false, ">=2.1.4"},
		{"<= 1.0.0", "1.0.0", true, "<0.0.0"},
		{">= 1.0.0 < 2.0.0", "2.0.0", false, ">=2.0.0"},
		{"1.0.1", "1.0.1", true, "<0.0.0"},
		{"1.0.1", "1.0.2", false, "<0.0.0"},
		{"*", "9.0.0", true, "<0.0.0"},
		{"", "9.0.0", true, "<0.0.0"},
		{"some future syntax", "1.0.0", true, "<0.0.0"},
	} {
		if got := inVulnerable(tc.rng, tc.v); got != tc.want {
			t.Errorf("inVulnerable(%q, %q) = %v", tc.rng, tc.v, got)
		}
		if got := patchedVersions(tc.rng); got != tc.patched {
			t.Errorf("patchedVersions(%q) = %q, want %q", tc.rng, got, tc.patched)
		}
	}
}

func TestAdvisoriesMerge(t *testing.T) {
	a := advisories{"x": {json.RawMessage(`{"id":1,"title":"one"}`)}}
	a.merge(advisories{"x": {json.RawMessage(`{"id":1,"title":"again"}`), json.RawMessage(`{"id":2}`)}, "y": {json.RawMessage(`{"id":3}`)}})
	if len(a["x"]) != 2 || len(a["y"]) != 1 || !strings.Contains(string(a["x"][0]), "one") {
		t.Errorf("merged %s", a)
	}
}

func FuzzPatchedVersions(f *testing.F) {
	f.Add(">=1.0.0 <2.0.0 || <0.1")
	f.Add("< || <")
	f.Fuzz(func(_ *testing.T, rng string) {
		patchedVersions(rng)
		inVulnerable(rng, "1.0.0")
	})
}

// TestProxyWhoamiAndSearch: both answer whoever has a token, search from
// what the proxy has served and would serve now.
func TestProxyWhoamiAndSearch(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "is-claimed", "1.0.0", "x"), http.StatusCreated)
	for _, n := range []string{"is-number", "is-claimed", "is-excluded"} {
		if err := e.store.PutSearchEntry(t.Context(), meta.SearchEntry{Repo: testRepo, Ecosystem: "npm", Name: n, Version: "1.0.0", UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	filter := format.NewUpstreamFilter(config.Repository{Format: config.FormatNPM, Upstream: config.Upstream{Exclude: []string{"is-excluded"}}})
	e.proxy.handler.patterns = filter
	m := e.members[testRepo]
	m.Patterns = filter
	e.members[testRepo] = m

	rec := e.do(http.MethodGet, testRepo, "/-/whoami", tokGroupAdmin, nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"username":"admin"}` {
		t.Errorf("whoami = %d %s", rec.Code, rec.Body)
	}
	got := decodeSearch(t, e.do(http.MethodGet, testRepo, "/-/v1/search?text=is", tokGroupAdmin, nil)).names()
	if !slices.Equal(got, []string{"is-number"}) {
		t.Errorf("proxy search = %q", got)
	}
	got = decodeSearch(t, e.do(http.MethodGet, "ro", "/-/v1/search?text=is", tokGroupReader, nil)).names()
	slices.Sort(got)
	if slices.Contains(got, "is-excluded") {
		t.Errorf("group search shows an excluded name: %q", got)
	}
	for _, p := range []string{"/-/whoami", "/-/v1/search?text=is"} {
		if rec := e.do(http.MethodGet, testRepo, p, "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s = %d", p, rec.Code)
		}
	}
	if len(e.proxy.reg.requested()) != 0 {
		t.Errorf("search asked the upstream: %q", e.proxy.reg.requested())
	}
}

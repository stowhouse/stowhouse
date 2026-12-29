package hex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// versionsOf reads the versions of a package of Versions.
func versionsOf(raw []byte) []string {
	var out []string
	_ = fields(raw, func(f protowire.Number, t protowire.Type, v []byte, _ uint64) error {
		if f == 2 && t == protowire.BytesType {
			out = append(out, string(v))
		}
		return nil
	})
	return out
}

// Tokens of the test configuration.
const (
	tokWriter  = "stw_hex_writer"  // read, write on every repository
	tokReader  = "stw_hex_reader"  // read
	tokDeleter = "stw_hex_deleter" // read, delete
	tokScoped  = "stw_hex_scoped"  // read, write on corp*
)

const testRepos = `
  - {name: one, format: hex, type: proxy, upstream: {url: "%[1]s"}, policy: [no-old], hex: {signing_key_env: HEX_TEST_KEY, keys: [%[3]q]}}
  - {name: two, format: hex, type: proxy, upstream: {url: "%[2]s", exclude: ["evil*"]}, hex: {signing_key_env: HEX_TEST_KEY, keys: [%[4]q]}}
  - {name: aged, format: hex, type: proxy, upstream: {url: "%[1]s"}, policy: [age], hex: {signing_key_env: HEX_TEST_KEY, keys: [%[3]q]}}
  - {name: lic, format: hex, type: proxy, upstream: {url: "%[1]s"}, policy: [mit-only], hex: {signing_key_env: HEX_TEST_KEY, keys: [%[3]q]}}
  - {name: int, format: hex, type: hosted, policy: [no-old], hex: {signing_key_env: HEX_TEST_KEY}}
  - {name: free, format: hex, type: hosted, hosted: {deployment: allow_redeploy, max_upload_bytes: 65536}, hex: {signing_key_env: HEX_TEST_KEY}}
  - {name: all, format: hex, type: group, group: {members: [one, int, two], writable_member: int, exclusive: ["corp*"]}, hex: {signing_key_env: HEX_GROUP_KEY}}
`

type env struct {
	t        *testing.T
	up, up2  *fakeupstream.Hex
	store    *testutil.Store
	audit    *testutil.SyncBuffer
	registry *metrics.Registry
	h        map[string]http.Handler
	raw      map[string]http.Handler
	// ahead is how far the clocks of policy and of the handlers are ahead.
	ahead atomic.Int64
}

func (e *env) now() time.Time { return time.Now().Add(time.Duration(e.ahead.Load())) }

// Member implements format.Members.
func (e *env) Member(name string) (format.Member, bool) {
	h, ok := e.h[name]
	if !ok {
		return format.Member{}, false
	}
	typ := config.TypeHosted
	if _, proxy := e.raw[name].(*Handler); proxy {
		typ = config.TypeProxy
	}
	return format.Member{Name: name, Type: typ, Format: config.FormatHex, Handler: h}, true
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, up: fakeupstream.NewHex(t), up2: fakeupstream.NewHex(t), store: testutil.NewStore(),
		audit: &testutil.SyncBuffer{}, registry: metrics.NewRegistry(), h: map[string]http.Handler{}, raw: map[string]http.Handler{}}
	t.Setenv("HEX_TEST_KEY", fakeupstream.HexPrivatePEM(t, fakeupstream.HexKey(t)))
	t.Setenv("HEX_GROUP_KEY", fakeupstream.HexPrivatePEM(t, fakeupstream.HexKey(t)))
	repos := fmt.Sprintf(testRepos, e.up.URL, e.up2.URL, e.up.PublicKey(t), e.up2.PublicKey(t))
	cfgText := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {base_url: "https://stow.example/base"}
osv: {enabled: false}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
%s
policy:
  rules:
    - {name: age, type: min-age, min_age: 72h}
    - name: no-old
      type: package-list
      package_list: {deny: [{ecosystem: hex, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
    - {name: mit-only, type: licence, licence: {allow: [MIT], on_unknown: deny}}
auth:
  tokens:
    - {name: writer, sha256: %s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
    - {name: deleter, sha256: %s, repositories: ["*"], scopes: [read, delete]}
    - {name: scoped, sha256: %s, repositories: ["*"], scopes: [read, write], paths: ["corp*"]}
`, repos, auth.Hash(tokWriter), auth.Hash(tokReader), auth.Hash(tokDeleter), auth.Hash(tokScoped))
	cfg, err := config.Parse(strings.NewReader(cfgText))
	if err != nil {
		t.Fatalf("%v", err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, e.store)
	rec, err := audit.New(audit.Options{Output: e.audit, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	m := metrics.New(e.registry)
	for _, repo := range cfg.Repositories {
		deps := format.Deps{Hosted: e.store, Members: e, Blobs: fs, Audit: rec, Metrics: m, Auth: authn, Usage: e.store,
			Search: e.store, BaseURL: cfg.Server.BaseURL}
		if repo.Type != config.TypeGroup {
			if deps.Policy, err = policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), Store: e.store, Claims: &claims{store: e.store}, DryRun: cfg.DryRunFor(repo), Now: e.now}); err != nil {
				t.Fatal(err)
			}
		}
		var h http.Handler
		switch repo.Type {
		case config.TypeProxy:
			repo.Upstream.MetadataTTL = config.Duration(time.Nanosecond)
			if deps.Upstream, err = upstream.New(upstream.Options{Repo: repo.Name, Config: repo.Upstream, Blobs: fs, Meta: e.store}); err != nil {
				t.Fatal(err)
			}
			h, err = Format{}.NewHandler(repo, deps)
			e.h[repo.Name] = KeyAuth(authn.Middleware(repo.Name, h))
		case config.TypeHosted:
			h, err = Format{}.NewHostedHandler(repo, deps)
			e.h[repo.Name] = KeyAuth(authn.WritableMiddleware(repo.Name, h))
		default:
			h, err = Format{}.NewGroupHandler(repo, deps)
			e.h[repo.Name] = KeyAuth(authn.GroupMiddleware(repo.Name, h))
		}
		if err != nil {
			t.Fatal(err)
		}
		e.raw[repo.Name] = h
		switch h := h.(type) {
		case *Handler:
			h.judge.now = e.now
		case *HostedHandler:
			h.judge.now = e.now
		}
	}
	return e
}

// request sends method for p below repo as mix does: the token is the
// whole Authorization header, and the API is asked for Erlang terms.
func (e *env) request(method, repo, p, token string, body []byte, hdr http.Header) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, format.MountPath(repo)+p, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header[k] = v
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	rec := httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != nil && !errors.Is(p.(error), http.ErrAbortHandler) {
				panic(p)
			}
		}()
		e.h[repo].ServeHTTP(rec, req)
	}()
	return rec
}

func (e *env) do(method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.request(method, repo, p, token, body, nil)
}

func (e *env) want(status int, sub, method, repo, p, token string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do(method, repo, p, token, body)
	if rec.Code != status || !strings.Contains(rec.Body.String(), sub) {
		e.t.Fatalf("%s %s/%s = %d %.400q, want %d containing %q", method, repo, p, rec.Code, rec.Body, status, sub)
	}
	return rec
}

func (e *env) get(repo, p string) []byte {
	e.t.Helper()
	return e.want(http.StatusOK, "", http.MethodGet, repo, p, tokReader, nil).Body.Bytes()
}

// payload reads a registry resource as a client does that knows the
// repository by its name and has its public key: unpacked, the signature
// checked against /public_key, the payload returned.
func (e *env) payload(repo, p, token string) []byte {
	e.t.Helper()
	body := e.want(http.StatusOK, "", http.MethodGet, repo, p, token, nil).Body.Bytes()
	plain, err := gunzip(body, 1<<24)
	if err != nil || bytes.Equal(plain, body) {
		e.t.Fatalf("%s/%s is not gzip: %v", repo, p, err)
	}
	s, err := decodeSigned(plain)
	if err != nil {
		e.t.Fatal(err)
	}
	ring, err := apksign.ParsePublicKeys(e.want(http.StatusOK, "BEGIN PUBLIC KEY", http.MethodGet, repo, "public_key", tokReader, nil).Body.Bytes())
	if err != nil {
		e.t.Fatal(err)
	}
	if err := ring.VerifySHA512(s.payload, s.signature); err != nil {
		e.t.Fatalf("%s/%s is not signed by the repository's key: %v", repo, p, err)
	}
	return s.payload
}

// releases reads /packages/<name> and returns its releases as
// "version", "version(retired reason: message)", joined by ", ".
func (e *env) releases(repo, name string) string {
	e.t.Helper()
	return e.describe(repo, e.pkg(repo, name))
}

func (e *env) pkg(repo, name string) *packageDoc {
	e.t.Helper()
	p, err := decodePackage(e.payload(repo, packagesDir+name, tokReader))
	if err != nil {
		e.t.Fatal(err)
	}
	if p.name != name || p.repository != repo {
		e.t.Fatalf("%s/packages/%s states package %q of repository %q", repo, name, p.name, p.repository)
	}
	return p
}

func (e *env) describe(_ string, p *packageDoc) string {
	out := make([]string, len(p.releases))
	for i, r := range p.releases {
		out[i] = r.version
		if r.retired != nil {
			out[i] += "(retired " + r.retired.reasonName() + ": " + r.retired.message + ")"
		}
	}
	return strings.Join(out, ", ")
}

// listed reads /names and /versions and returns "name: v1 v2" of each
// package of /versions, joined by ", ", after checking that /names has
// the same packages.
func (e *env) listed(repo, token string) string {
	e.t.Helper()
	names, err := decodeIndex(e.payload(repo, namesPath, token))
	if err != nil {
		e.t.Fatal(err)
	}
	versions, err := decodeIndex(e.payload(repo, versionsPath, token))
	if err != nil {
		e.t.Fatal(err)
	}
	if names.repository != repo || versions.repository != repo {
		e.t.Fatalf("%s: the indexes state the repositories %q and %q", repo, names.repository, versions.repository)
	}
	var a, b []string
	for _, n := range names.entries {
		a = append(a, n.name)
	}
	for _, v := range versions.entries {
		b = append(b, v.name)
	}
	if strings.Join(a, ",") != strings.Join(b, ",") {
		e.t.Fatalf("%s: /names has %v, /versions %v", repo, a, b)
	}
	out := make([]string, len(versions.entries))
	for i, v := range versions.entries {
		out[i] = v.name + ": " + strings.Join(versionsOf(v.raw), " ")
		var retired []byte
		_ = fields(v.raw, func(f protowire.Number, _ protowire.Type, val []byte, _ uint64) error {
			if f == 3 {
				retired = val
			}
			return nil
		})
		if len(retired) > 0 {
			out[i] += fmt.Sprintf(" retired%v", retired)
		}
	}
	return strings.Join(out, ", ")
}

// publish sends a tarball as mix hex.publish does and returns the answer.
func (e *env) publish(repo, name, token string, tarball []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.request(http.MethodPost, repo, "api/packages/"+name+"/releases?replace=false", token, tarball,
		http.Header{"Accept": {erlangContentType}, "Content-Type": {"application/octet-stream"}})
}

func (e *env) mustPublish(repo string, p fakeupstream.HexPackage) []byte {
	e.t.Helper()
	b, _, _ := fakeupstream.HexTarball(e.t, p)
	if rec := e.publish(repo, p.Name, tokWriter, b); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		e.t.Fatalf("publish %s %s to %s = %d %q", p.Name, p.Version, repo, rec.Code, rec.Body)
	}
	return b
}

// apiError reads the answer of a refused API request in Erlang's term
// format and fails the test unless it has status and a message with sub.
func (e *env) apiError(rec *httptest.ResponseRecorder, status int, sub string) {
	e.t.Helper()
	v, ok := etfDecode(rec.Body.Bytes())
	m, _ := v.(map[string]any)
	msg, _ := m["message"].(string)
	if rec.Code != status || !ok || !strings.Contains(msg, sub) || !strings.Contains(rec.Header().Get("Content-Type"), erlangContentType) {
		e.t.Fatalf("answer %d %q (%v), want %d with a message containing %q", rec.Code, rec.Body, v, status, sub)
	}
}

// claims are those of the hosted repositories, read anew each time.
type claims struct {
	store *testutil.Store
	n     atomic.Uint64
}

func (c *claims) ClaimGeneration() uint64 { return c.n.Add(1) }

func (c *claims) HostedClaims(ctx context.Context, _ string) ([]meta.HostedClaim, error) {
	return c.store.ListHostedClaimsIn(ctx, []string{"int", "free"})
}

// audited counts the audit events with action and coords, and rule when it
// is not "".
func (e *env) audited(action, coords, rule string) int {
	n := 0
	for _, l := range e.audit.Lines(e.t) {
		if l["action"] == action && l["coords"] == coords && (rule == "" || l["rule"] == rule) {
			n++
		}
	}
	return n
}

func pkgOf(name, vers string, licences ...string) fakeupstream.HexPackage {
	return fakeupstream.HexPackage{Name: name, Version: vers, Licences: licences}
}

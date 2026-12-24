package admin

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const base = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 3d}
runtime_repositories: {enabled: true}
`

type fakeResolver map[string]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ip, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr(ip)}, nil
}

var resolver = fakeResolver{
	"registry.example.com":   "93.184.215.14",
	"files.example.com":      "93.184.215.15",
	"internal.example.com":   "10.1.2.3",
	"cgnat.example.com":      "100.64.3.4",
	"sum.golang.org":         "142.250.0.1",
	"proxy.golang.org":       "142.250.0.2",
	"storage.googleapis.com": "142.250.0.3",
}

type countingApplier struct{ n int }

func (a *countingApplier) ApplyRuntimeRepositories(context.Context) error {
	a.n++
	return nil
}

// newService returns a Service over an empty store for base, with its
// runtime_repositories block replaced by runtime when that is not empty.
func newService(t *testing.T, runtime string) (*Service, *testutil.Store, *countingApplier) {
	t.Helper()
	src := base
	if runtime != "" {
		src = strings.Replace(base, "runtime_repositories: {enabled: true}\n", runtime, 1)
	}
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewStore()
	ap := &countingApplier{}
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	s, err := New(Options{Config: cfg, Store: store, Applier: ap, Resolver: resolver, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return s, store, ap
}

func npmRepo(name, url string) config.Repository {
	up := config.DefaultUpstream()
	up.URL = url
	return config.Repository{Name: name, Format: config.FormatNPM, Type: config.TypeProxy, Upstream: up}
}

func fieldPath(t *testing.T, err error) string {
	t.Helper()
	var fe *config.FieldError
	if !errors.Is(err, config.ErrInvalid) || !errors.As(err, &fe) {
		t.Fatalf("err = %v, want a *config.FieldError", err)
	}
	return fe.Path
}

func TestCreateGetListUpdateDelete(t *testing.T) {
	s, _, ap := newService(t, "")
	ctx := context.Background()

	r, err := s.Create(ctx, "alice", npmRepo("npm2", "https://registry.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != SourceRuntime || r.Version != 1 || r.CreatedBy != "alice" || r.Problem != "" ||
		r.Config.Upstream.Timeout.Std() != time.Minute || r.Config.Policy == nil {
		t.Fatalf("created = %+v", r)
	}
	if ap.n != 1 {
		t.Errorf("applier called %d times, want 1", ap.n)
	}

	list, err := s.List(ctx)
	if err != nil || len(list) != 2 || list[0].Name != "npm" || list[0].Source != SourceFile || list[1].Name != "npm2" {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if got, err := s.Get(ctx, "npm"); err != nil || got.Source != SourceFile || got.Version != 0 {
		t.Errorf("Get(npm) = %+v, %v", got, err)
	}
	if _, err := s.Get(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(nope) = %v, want ErrNotFound", err)
	}

	if _, err := s.Create(ctx, "alice", npmRepo("npm2", "https://registry.example.com")); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate create: %v, want ErrConflict", err)
	}

	upd := npmRepo("", "https://registry.example.com")
	upd.Policy = []string{"min-age"}
	r, err = s.Update(ctx, "bob", "npm2", 1, upd)
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != 2 || r.UpdatedBy != "bob" || r.Config.Name != "npm2" || len(r.Config.Policy) != 1 {
		t.Fatalf("updated = %+v", r)
	}
	other := npmRepo("", "https://registry.example.com")
	other.Policy = nil
	if _, err := s.Update(ctx, "bob", "npm2", 1, other); !errors.Is(err, ErrConflict) {
		t.Errorf("stale update: %v, want ErrConflict", err)
	}
	// A stale update asking for what is stored now was applied already (a
	// retried request): it succeeds and writes nothing.
	if again, err := s.Update(ctx, "carol", "npm2", 1, upd); err != nil || again.Version != 2 || again.UpdatedBy != "bob" {
		t.Errorf("stale update already applied = %+v, %v; want version 2 by bob", again, err)
	}
	if _, err := s.Update(ctx, "bob", "missing", 1, upd); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of a missing repository: %v, want ErrNotFound", err)
	}
	if _, err := s.Update(ctx, "bob", "npm2", 2, npmRepo("renamed", "https://registry.example.com")); fieldPath(t, err) != "name" {
		t.Errorf("rename: %v", err)
	}

	if err := s.Delete(ctx, "carol", "npm2", 1); !errors.Is(err, ErrConflict) {
		t.Errorf("stale delete: %v, want ErrConflict", err)
	}
	if err := s.Delete(ctx, "carol", "npm2", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "npm2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after delete = %v", err)
	}
	if ap.n != 3 {
		t.Errorf("applier called %d times, want 3 (create, update, delete)", ap.n)
	}

	history, err := s.History(ctx, "npm2", 0)
	if err != nil || len(history) != 3 {
		t.Fatalf("history = %+v, %v", history, err)
	}
	if history[0].Action != meta.ChangeDelete || history[0].Actor != "carol" || len(history[0].Config.Policy) != 1 ||
		history[2].Action != meta.ChangeCreate || history[2].Config.Upstream.URL != "https://registry.example.com" {
		t.Errorf("history = %+v", history)
	}
}

// TestCheck: a definition is validated as Create would, with members that
// are only planned, and nothing is stored.
func TestCheck(t *testing.T) {
	s, store, ap := newService(t, "")
	ctx := t.Context()
	proxy, err := s.Check(ctx, npmRepo("planned-npm", "https://registry.example.com"), nil)
	if err != nil || proxy.Name != "planned-npm" {
		t.Fatalf("proxy: %+v, %v", proxy, err)
	}
	group := config.Repository{Name: "planned-group", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"planned-npm"}}}
	if _, err := s.Check(ctx, group, nil); err == nil {
		t.Error("a group of an unknown member was accepted")
	}
	if _, err := s.Check(ctx, group, []config.Repository{proxy}); err != nil {
		t.Errorf("group of a planned member: %v", err)
	}
	if rs, _, err := store.ListRuntimeRepositories(ctx); err != nil || len(rs) != 0 || ap.n != 0 {
		t.Errorf("Check stored %d repositories, %v", len(rs), err)
	}
	off, _, _ := newService(t, "\n")
	if _, err := off.Check(ctx, npmRepo("x", "https://registry.example.com"), nil); !errors.Is(err, ErrDisabled) {
		t.Errorf("runtime repositories off: %v", err)
	}
}

func TestFileRepositoriesReadOnly(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.Create(ctx, "alice", npmRepo("npm", "https://registry.example.com")); fieldPath(t, err) != "name" {
		t.Errorf("create over a file repository: %v", err)
	}
	if _, err := s.Update(ctx, "alice", "npm", 1, npmRepo("npm", "https://registry.example.com")); !errors.Is(err, ErrReadOnly) {
		t.Errorf("update of a file repository: %v, want ErrReadOnly", err)
	}
	if err := s.Delete(ctx, "alice", "npm", 1); !errors.Is(err, ErrReadOnly) {
		t.Errorf("delete of a file repository: %v, want ErrReadOnly", err)
	}
}

func TestValidation(t *testing.T) {
	s, store, ap := newService(t, "")
	ctx := context.Background()
	bad := npmRepo("x", "https://registry.example.com")
	bad.Policy = []string{"no-such-rule"}
	if _, err := s.Create(ctx, "alice", bad); fieldPath(t, err) != "policy[0]" {
		t.Errorf("unknown rule: %v", err)
	}
	if _, err := s.Create(ctx, "", npmRepo("x", "https://registry.example.com")); err == nil {
		t.Error("create without an actor succeeded")
	}
	if g, _ := store.RuntimeGeneration(ctx); g != 0 || ap.n != 0 {
		t.Errorf("refused writes reached the store (generation %d) or the applier (%d)", g, ap.n)
	}
}

// TestPrivateUpstreams checks the write-time address guard on every host a
// repository fetches from, IPv4 and IPv6 literals and names, and that
// allow_private_upstreams lifts it.
func TestPrivateUpstreams(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		repo config.Repository
		path string
	}{
		{"loopback v4", npmRepo("a", "http://127.0.0.1:4873"), "upstream.url"},
		{"loopback v6", npmRepo("a", "http://[::1]:4873"), "upstream.url"},
		{"unique local v6", npmRepo("a", "http://[fd00::5]/"), "upstream.url"},
		{"metadata endpoint", npmRepo("a", "http://169.254.169.254/latest"), "upstream.url"},
		{"private name", npmRepo("a", "https://internal.example.com"), "upstream.url"},
		{"cgnat name", npmRepo("a", "https://cgnat.example.com"), "upstream.url"},
		{"unresolvable", npmRepo("a", "https://nowhere.example.com"), "upstream.url"},
		{"artifact host", func() config.Repository {
			r := npmRepo("a", "https://registry.example.com")
			r.Upstream.ArtifactHosts = []string{"files.example.com", "internal.example.com"}
			return r
		}(), "upstream.artifact_hosts[1]"},
		{"token realm host", func() config.Repository {
			r := npmRepo("a", "https://registry.example.com")
			r.Upstream.TokenRealmHosts = []string{"internal.example.com"}
			return r
		}(), "upstream.token_realm_hosts[0]"},
		{"go sumdb", config.Repository{Name: "go", Format: config.FormatGo, Type: config.TypeProxy,
			Go: &config.GoSettings{SumDB: config.GoSumDB{Name: "sum.golang.org", URL: "http://10.0.0.9"}}}, "go.sumdb.url"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Create(ctx, "alice", tc.repo)
			if got := fieldPath(t, err); got != tc.path {
				t.Errorf("path = %s, want %s (%v)", got, tc.path, err)
			}
			if !strings.Contains(err.Error(), "allow_private_upstreams") && tc.name != "unresolvable" {
				t.Errorf("error does not name the setting: %v", err)
			}
		})
	}
	if _, err := s.Create(ctx, "alice", config.Repository{Name: "go", Format: config.FormatGo, Type: config.TypeProxy}); err != nil {
		t.Errorf("public go repository: %v", err)
	}

	open, _, _ := newService(t, "runtime_repositories: {enabled: true, allow_private_upstreams: true}\n")
	if _, err := open.Create(ctx, "alice", npmRepo("a", "http://127.0.0.1:4873")); err != nil {
		t.Errorf("with allow_private_upstreams: %v", err)
	}
}

func TestExport(t *testing.T) {
	s, _, _ := newService(t, "")
	ctx := context.Background()
	if out, err := s.Export(ctx); err != nil || string(out) != "repositories: []\n" {
		t.Fatalf("empty export = %q, %v", out, err)
	}
	for _, name := range []string{"zeta", "alpha"} {
		if _, err := s.Create(ctx, "alice", npmRepo(name, "https://registry.example.com")); err != nil {
			t.Fatal(err)
		}
	}
	out, err := s.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The export pastes into the file in place of its repositories: list
	// head, and the result is a valid configuration with all three.
	file := strings.Replace(base, "repositories:\n", string(out), 1)
	cfg, err := config.Parse(strings.NewReader(file))
	if err != nil {
		t.Fatalf("file with the export: %v\n%s", err, file)
	}
	if len(cfg.Repositories) != 3 || cfg.Repositories[0].Name != "alpha" || cfg.Repositories[1].Name != "zeta" {
		t.Errorf("repositories after export = %+v", cfg.Repositories)
	}
}

// TestExportUndecodable stores a specification this build cannot decode
// beside a good one: the export still succeeds, lists the good one, and
// names the bad one with its stored JSON in a comment, and the result
// still pastes into a valid file.
func TestExportUndecodable(t *testing.T) {
	s, store, _ := newService(t, "")
	ctx := context.Background()
	if _, err := s.Create(ctx, "alice", npmRepo("good", "https://registry.example.com")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "bad",
		Spec: []byte("{\"name\": \"bad\",\n \"from_the_future\": 1}"), Actor: "db", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	out, err := s.Export(ctx)
	if err != nil {
		t.Fatalf("export with an undecodable row: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, "\n# not exported: runtime repository \"bad\": ") ||
		!strings.Contains(text, `as stored: {"name": "bad",  "from_the_future": 1}`) {
		t.Errorf("export does not name the undecodable repository on one comment line:\n%s", text)
	}
	file := strings.Replace(base, "repositories:\n", text, 1)
	cfg, err := config.Parse(strings.NewReader(file))
	if err != nil {
		t.Fatalf("file with the export: %v\n%s", err, file)
	}
	if len(cfg.Repositories) != 2 || cfg.Repositories[0].Name != "good" {
		t.Errorf("repositories after export = %+v", cfg.Repositories)
	}
}

func TestDisabled(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(strings.Replace(base, "runtime_repositories: {enabled: true}\n", "", 1)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.Create(ctx, "alice", npmRepo("x", "https://registry.example.com")); !errors.Is(err, ErrDisabled) {
		t.Errorf("create: %v, want ErrDisabled", err)
	}
	if err := s.Delete(ctx, "alice", "x", 1); !errors.Is(err, ErrDisabled) {
		t.Errorf("delete: %v, want ErrDisabled", err)
	}
	if list, err := s.List(ctx); err != nil || len(list) != 1 {
		t.Errorf("List = %+v, %v", list, err)
	}
	if _, err := s.Get(ctx, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get = %v, want ErrNotFound", err)
	}
	if out, err := s.Export(ctx); err != nil || string(out) != "repositories: []\n" {
		t.Errorf("Export = %q, %v", out, err)
	}
}

// TestRuntimeCloudCredentials: a runtime repository can never use the
// server's cloud identity (ADR 0079), whatever the operator lists, not even
// aimed at a genuine registry of that cloud.
func TestRuntimeCloudCredentials(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(strings.Replace(base, "runtime_repositories: {enabled: true}\n",
		"runtime_repositories: {enabled: true, credential_env: [ECR_ID, ECR_SECRET]}\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	store := testutil.NewStore()
	s, err := New(Options{Config: cfg, Store: store, Resolver: resolver, Getenv: func(k string) string {
		t.Errorf("%s was read", k)
		return "x"
	}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		url   string
		creds config.UpstreamCredentials
	}{
		"ecr": {"https://123456789012.dkr.ecr.eu-west-1.amazonaws.com", config.UpstreamCredentials{AWSECR: &config.AWSECRCredentials{
			Source: config.S3CredentialsEnv, AccessKeyIDEnv: "ECR_ID", SecretAccessKeyEnv: "ECR_SECRET"}}},
		"google": {"https://europe-docker.pkg.dev", config.UpstreamCredentials{GoogleArtifactRegistry: &config.GoogleArtifactRegistryCredentials{}}},
		"azure":  {"https://acme.azurecr.io", config.UpstreamCredentials{AzureACR: &config.AzureACRCredentials{Source: config.AzureManagedIdentity}}},
	} {
		r := npmRepo(name, tc.url)
		r.Format = config.FormatOCI
		r.Upstream.Credentials = &tc.creds
		_, err := s.Create(context.Background(), "alice", r)
		if got := fieldPath(t, err); got != "upstream.credentials" {
			t.Errorf("%s: path %s, err %v", name, got, err)
		}
		if _, err := store.GetRuntimeRepository(context.Background(), name); err == nil {
			t.Errorf("%s was stored", name)
		}
	}
}

// TestRuntimeCredentials checks a runtime repository's upstream credentials
// against runtime_repositories.credential_env (ADR 0022): only listed
// variables are accepted, a variable outside the list is refused without
// being read, and a listed one must be set on this replica.
func TestRuntimeCredentials(t *testing.T) {
	ctx := context.Background()
	withCreds := func(name string, c config.UpstreamCredentials) config.Repository {
		r := npmRepo(name, "https://registry.example.com")
		r.Upstream.Credentials = &c
		return r
	}

	// The default list is empty: no variable may be named.
	s, _, _ := newService(t, "")
	_, err := s.Create(ctx, "alice", withCreds("a", config.UpstreamCredentials{TokenEnv: "RT_TOKEN"}))
	if got := fieldPath(t, err); got != "upstream.credentials" || !strings.Contains(err.Error(), "runtime_repositories.credential_env") {
		t.Errorf("empty list: path %s, err %v", got, err)
	}

	cfg, err := config.Parse(strings.NewReader(strings.Replace(base, "runtime_repositories: {enabled: true}\n",
		"runtime_repositories: {enabled: true, credential_env: [RT_TOKEN, RT_USER, RT_PASS]}\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"RT_TOKEN": "tok-value", "RT_USER": "user-value", "SECRET": "secret-value"}
	var read []string
	store := testutil.NewStore()
	s, err = New(Options{Config: cfg, Store: store, Resolver: resolver, Getenv: func(k string) string {
		read = append(read, k)
		return env[k]
	}})
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.Create(ctx, "alice", withCreds("ok", config.UpstreamCredentials{TokenEnv: "RT_TOKEN"}))
	if err != nil {
		t.Fatalf("listed variable: %v", err)
	}
	if c := got.Config.Upstream.Credentials; c == nil || c.TokenEnv != "RT_TOKEN" {
		t.Errorf("credentials = %+v", c)
	}
	// What is stored and served back names the variable, never its value.
	m, err := store.GetRuntimeRepository(ctx, "ok")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(m.Spec), `"token_env":"RT_TOKEN"`) || strings.Contains(string(m.Spec), "tok-value") {
		t.Errorf("stored spec = %s", m.Spec)
	}

	read = nil
	_, err = s.Create(ctx, "alice", withCreds("b", config.UpstreamCredentials{TokenEnv: "SECRET"}))
	if got := fieldPath(t, err); got != "upstream.credentials.token_env" || strings.Contains(err.Error(), "secret-value") {
		t.Errorf("unlisted variable: path %s, err %v", got, err)
	}
	if len(read) != 0 {
		t.Errorf("an unlisted variable was read: %v", read)
	}

	// RT_PASS is listed but unset here: refused, naming the variable.
	_, err = s.Create(ctx, "alice", withCreds("c", config.UpstreamCredentials{UsernameEnv: "RT_USER", PasswordEnv: "RT_PASS"}))
	if got := fieldPath(t, err); got != "upstream.credentials.password_env" || !strings.Contains(err.Error(), "RT_PASS is unset or empty") ||
		strings.Contains(err.Error(), "user-value") {
		t.Errorf("unset variable: path %s, err %v", got, err)
	}
	if list, err := s.List(ctx); err != nil || len(list) != 2 {
		t.Errorf("List = %d repositories, %v; want the file's and ok", len(list), err)
	}

	// A value the upstream client would refuse (a token ending in a
	// newline) is refused at the write, naming the variable only.
	env["RT_TOKEN"] = "tok-value\n"
	_, err = s.Create(ctx, "alice", withCreds("d", config.UpstreamCredentials{TokenEnv: "RT_TOKEN"}))
	if got := fieldPath(t, err); got != "upstream.credentials" || !strings.Contains(err.Error(), "RT_TOKEN holds no valid bearer token") ||
		strings.Contains(err.Error(), "tok-value") {
		t.Errorf("malformed token: path %s, err %v", got, err)
	}
	// The repository stored earlier reports the same problem, and is no
	// group member while this replica cannot serve it.
	stored, err := s.Get(ctx, "ok")
	if err != nil || !strings.Contains(stored.Problem, "RT_TOKEN holds no valid bearer token") || strings.Contains(stored.Problem, "tok-value") {
		t.Errorf("Get(ok) = Problem %q, %v", stored.Problem, err)
	}
	group := config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"ok"}}}
	for _, v := range []string{"tok-value\n", ""} {
		env["RT_TOKEN"] = v
		if _, err := s.Create(ctx, "alice", group); err == nil || !strings.Contains(fieldPath(t, err), "group.members") {
			t.Errorf("group over a proxy whose variable is %q: %v, want a refused member", v, err)
		}
		if got, err := s.Get(ctx, "ok"); err != nil || got.Problem == "" || strings.Contains(got.Problem, "tok-value") {
			t.Errorf("Get(ok) with the variable %q = Problem %q, %v", v, got.Problem, err)
		}
	}
	env["RT_TOKEN"] = "tok-value"
	if _, err := s.Create(ctx, "alice", group); err != nil {
		t.Errorf("group over a served proxy: %v", err)
	}
}

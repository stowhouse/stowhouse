package admin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const replicator = "replication:config:https://a.example.com"

const testDigest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

// replicatedBase is base with a mirror and a replication.config.
const replicatedBase = `
version: 1
file_definitions_enabled: true
auth: {tokens: [{name: t, sha256: "` + testDigest + `", repositories: [npm], scopes: [read]}]}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
  - {name: secret, format: npm, type: hosted}
  - {name: mirror, format: npm, type: hosted, replication: {source_url: "https://a.example.com", token_env: STOWHOUSE_T}}
policy:
  rules:
    - {name: min-age, type: min-age, min_age: 3d}
runtime_repositories: {enabled: true}
replication:
  config:
    source_url: https://a.example.com
    token_env: STOWHOUSE_C
    rules: ["*"]
    repositories: ["*"]
    required_policy: [min-age]
    upstream_hosts: [registry.example.com]
`

func replicatedService(t *testing.T, src string) (*Service, *testutil.Store, *countingApplier) {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	store, ap := testutil.NewStore(), &countingApplier{}
	return onStore(t, cfg, store, ap), store, ap
}

func onStore(t *testing.T, cfg *config.Config, store *testutil.Store, ap *countingApplier) *Service {
	t.Helper()
	s, err := New(Options{Config: cfg, Store: store, Applier: ap, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func proxySpec(name, more string) ReplicatedObject {
	return ReplicatedObject{name, []byte(fmt.Sprintf(`{"name": %q, "format": "npm", "type": "proxy", "upstream": {"url": "https://registry.example.com"}%s}`, name, more))}
}

func groupSpec(name string, members ...string) ReplicatedObject {
	return ReplicatedObject{name, []byte(fmt.Sprintf(`{"name": %q, "format": "npm", "type": "group", "group": {"members": ["%s"]}}`, name, strings.Join(members, `","`)))}
}

func ageSpec(name, age string) ReplicatedObject {
	return ReplicatedObject{name, []byte(fmt.Sprintf(`{"name": %q, "type": "min-age", "min_age": %q}`, name, age))}
}

// take applies src and returns the changes and refusals as short texts.
func take(t *testing.T, s *Service, src ReplicatedConfig) (changes, refused []string) {
	t.Helper()
	rep, err := s.ApplyReplicated(t.Context(), replicator, src)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Changes {
		changes = append(changes, c.Action+" "+c.Kind+" "+c.Name)
	}
	for _, r := range rep.Refused {
		if r.Message == "" || r.Since.IsZero() {
			t.Errorf("refusal without a message or time: %+v", r)
		}
		refused = append(refused, r.Kind+" "+r.Name+" "+r.Reason)
	}
	return changes, refused
}

func want(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

// TestReplicatedRedirects: a source cannot have downloads redirected to the
// object store unless the file here says how.
func TestReplicatedRedirects(t *testing.T) {
	images := ReplicatedConfig{Repositories: []ReplicatedObject{{"images", []byte(
		`{"name": "images", "format": "oci", "type": "proxy", "upstream": {"url": "https://registry.example.com"}, "oci": {"redirect_downloads": true}}`)}}}
	s, _, _ := replicatedService(t, replicatedBase)
	changes, refused := take(t, s, images)
	want(t, "changes", changes)
	want(t, "refused", refused, "repository images "+RefusedInvalid)

	s, _, _ = replicatedService(t, strings.Replace(replicatedBase, "blob: {type: fs, fs: {path: /data/blobs}}",
		"blob: {type: s3, s3: {region: eu-west-1, bucket: blobs}, signed_urls: {endpoint: https://s3.eu-west-1.amazonaws.com}}", 1))
	changes, refused = take(t, s, images)
	want(t, "changes with signed_urls", changes, "create repository images")
	want(t, "refused with signed_urls", refused)
}

// TestApplyReplicated goes through the life of what is taken over: created
// in the order references need, whatever order the source lists; not
// written again unchanged; updated; deleted.
func TestApplyReplicated(t *testing.T) {
	s, _, ap := replicatedService(t, replicatedBase)
	src := ReplicatedConfig{
		Rules:        []ReplicatedObject{ageSpec("theirs", "7d")},
		Repositories: []ReplicatedObject{groupSpec("all", "lib", "mirror"), proxySpec("lib", `, "policy": ["theirs"]`)},
	}
	changes, refused := take(t, s, src)
	want(t, "changes", changes, "create rule theirs", "create repository lib", "create repository all")
	want(t, "refused", refused)
	if ap.n != 1 {
		t.Errorf("applied %d times, want once", ap.n)
	}
	r, err := s.Get(t.Context(), "lib")
	if err != nil || !r.Replicated || r.CreatedBy != replicator {
		t.Fatalf("lib = %+v %v", r, err)
	}
	want(t, "policy", r.Config.Policy, "min-age", "theirs")

	changes, refused = take(t, s, src)
	want(t, "changes of a second round", changes)
	want(t, "refused in a second round", refused)
	if ap.n != 1 {
		t.Error("an unchanged round applied something")
	}

	src.Rules[0] = ageSpec("theirs", "9d")
	src.Repositories[1] = proxySpec("lib", "")
	changes, _ = take(t, s, src)
	want(t, "changes", changes, "update rule theirs", "update repository lib")

	changes, refused = take(t, s, ReplicatedConfig{})
	want(t, "changes", changes, "delete repository all", "delete repository lib", "delete rule theirs")
	want(t, "refused", refused)
}

// TestApplyReplicatedRefuses holds what a hostile or careless source sends
// to what replication.config lets in, and checks that a refused object
// leaves the others alone and nothing of itself.
func TestApplyReplicatedRefuses(t *testing.T) {
	bad := func(name, spec string) ReplicatedObject { return ReplicatedObject{name, []byte(spec)} }
	for _, tt := range []struct {
		name   string
		src    ReplicatedConfig
		reason string
	}{
		{"file repository", ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("npm", "")}}, "repository npm file"},
		{"file rule", ReplicatedConfig{Rules: []ReplicatedObject{ageSpec("min-age", "0s")}}, "rule min-age file"},
		{"local repository", ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("mine", "")}}, "repository mine local"},
		{"local rule", ReplicatedConfig{Rules: []ReplicatedObject{ageSpec("own", "1d")}}, "rule own local"},
		{"hosted", ReplicatedConfig{Repositories: []ReplicatedObject{bad("h", `{"name": "h", "format": "npm", "type": "hosted"}`)}}, "repository h hosted"},
		{"other host", ReplicatedConfig{Repositories: []ReplicatedObject{bad("x", `{"name": "x", "format": "npm", "type": "proxy", "upstream": {"url": "https://files.example.com"}}`)}}, "repository x not_allowed"},
		{"anonymous read", ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("x", `, "anonymous_read": true`)}}, "repository x not_allowed"},
		{"dry run", ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("x", `, "dry_run": true`)}}, "repository x not_allowed"},
		{"group over a repository made here", ReplicatedConfig{Repositories: []ReplicatedObject{groupSpec("x", "mine")}}, "repository x member"},
		{"group over a repository of the file", ReplicatedConfig{Repositories: []ReplicatedObject{groupSpec("x", "secret")}}, "repository x member"},
		{"group over nothing", ReplicatedConfig{Repositories: []ReplicatedObject{groupSpec("x", "nope")}}, "repository x member"},
		{"another name inside", ReplicatedConfig{Repositories: []ReplicatedObject{{"x", proxySpec("npm", "").Spec}}}, "repository x invalid"},
		{"another name inside a rule", ReplicatedConfig{Rules: []ReplicatedObject{{"x", ageSpec("min-age", "0s").Spec}}}, "rule x invalid"},
		{"unknown setting", ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("x", `, "from_the_future": 1`)}}, "repository x invalid"},
		{"unknown rule type", ReplicatedConfig{Rules: []ReplicatedObject{bad("x", `{"name": "x", "type": "from-the-future"}`)}}, "rule x invalid"},
		{"no such rule here", ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("x", `, "policy": ["gone"]`)}}, "repository x invalid"},
		{"key from the environment", ReplicatedConfig{Repositories: []ReplicatedObject{bad("x", `{"name": "x", "format": "npm", "type": "proxy", "upstream": {"url": "https://registry.example.com", "proxy_url": "http://evil.example.com"}}`)}}, "repository x invalid"},
		{"not JSON", ReplicatedConfig{Repositories: []ReplicatedObject{bad("x", "\x00\xff{")}}, "repository x invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, store, _ := replicatedService(t, replicatedBase)
			ctx := t.Context()
			if _, err := s.Create(ctx, "alice", npmRepo("mine", "https://registry.example.com")); err != nil {
				t.Fatal(err)
			}
			own, err := config.ParseRuleJSON(ageSpec("own", "5d").Spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.CreateRule(ctx, "alice", own); err != nil {
				t.Fatal(err)
			}
			tt.src.Repositories = append(tt.src.Repositories, proxySpec("fine", ""))
			changes, refused := take(t, s, tt.src)
			want(t, "changes", changes, "create repository fine")
			want(t, "refused", refused, tt.reason)
			st, err := store.RuntimeSnapshot(ctx)
			if err != nil || len(st.Repositories) != 2 || len(st.Rules) != 1 || st.Rules[0].UpdatedBy != "alice" {
				t.Errorf("stored %d repositories, %d rules, %v", len(st.Repositories), len(st.Rules), err)
			}
			// Neither what is refused nor what is made here is deleted.
			changes, _ = take(t, s, ReplicatedConfig{})
			want(t, "changes of an empty source", changes, "delete repository fine")
		})
	}
}

// TestApplyReplicatedKeepsARefusedVersion: a change that is refused leaves
// the version that was let in.
func TestApplyReplicatedKeepsARefusedVersion(t *testing.T) {
	s, _, _ := replicatedService(t, replicatedBase)
	take(t, s, ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("lib", "")}})
	open := ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("lib", `, "anonymous_read": true`)}}
	changes, refused := take(t, s, open)
	want(t, "changes", changes)
	want(t, "refused", refused, "repository lib not_allowed")
	if r, err := s.Get(t.Context(), "lib"); err != nil || r.AnonymousRead {
		t.Errorf("lib = %+v %v", r, err)
	}
}

// TestApplyReplicatedInUse: what something made here relies on is neither
// changed nor deleted by the source.
func TestApplyReplicatedInUse(t *testing.T) {
	s, _, _ := replicatedService(t, replicatedBase)
	ctx := t.Context()
	src := ReplicatedConfig{Rules: []ReplicatedObject{ageSpec("theirs", "7d")}, Repositories: []ReplicatedObject{proxySpec("lib", "")}}
	take(t, s, src)
	mine := npmRepo("mine", "https://registry.example.com")
	mine.Policy = []string{"theirs"}
	if _, err := s.Create(ctx, "alice", mine); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, "alice", config.Repository{Name: "grp", Format: "npm", Type: "group", Group: &config.Group{Members: []string{"lib"}}}); err != nil {
		t.Fatal(err)
	}
	for _, src := range []ReplicatedConfig{
		{Rules: []ReplicatedObject{ageSpec("theirs", "1d")}, Repositories: []ReplicatedObject{proxySpec("lib", `, "policy": ["theirs"]`)}},
		{},
	} {
		changes, refused := take(t, s, src)
		want(t, "changes", changes)
		want(t, "refused", refused, "repository lib in_use", "rule theirs in_use")
	}
}

// TestApplyReplicatedFollows: only the names the target lists are taken, and
// what it lists no more is its own from then on.
func TestApplyReplicatedFollows(t *testing.T) {
	s, store, ap := replicatedService(t, strings.Replace(replicatedBase, `repositories: ["*"]`, `repositories: ["lib-*"]`, 1))
	src := ReplicatedConfig{Repositories: []ReplicatedObject{proxySpec("lib-a", ""), proxySpec("other", "")}}
	changes, refused := take(t, s, src)
	want(t, "changes", changes, "create repository lib-a")
	want(t, "refused", refused)

	cfg, err := config.Parse(strings.NewReader(strings.Replace(replicatedBase, `repositories: ["*"]`, `repositories: ["none"]`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	s = onStore(t, cfg, store, ap)
	changes, _ = take(t, s, ReplicatedConfig{})
	want(t, "changes of names not listed", changes)
	r, err := s.Get(t.Context(), "lib-a")
	if err != nil || r.Replicated {
		t.Fatalf("lib-a = %+v %v", r, err)
	}
	if _, err := s.Update(t.Context(), "alice", "lib-a", r.Version, npmRepo("lib-a", "https://registry.example.com/x")); err != nil {
		t.Errorf("an object not followed any more is not editable: %v", err)
	}
}

// TestApplyReplicatedRequiresPolicy: a rule the target comes to require is
// added also where the source's own change is refused or in use here.
func TestApplyReplicatedRequiresPolicy(t *testing.T) {
	none := strings.Replace(replicatedBase, "required_policy: [min-age]", "required_policy: []", 1)
	s, store, ap := replicatedService(t, none)
	src := ReplicatedConfig{Rules: []ReplicatedObject{ageSpec("theirs", "7d")},
		Repositories: []ReplicatedObject{proxySpec("lib", `, "policy": ["theirs"]`), proxySpec("used", "")}}
	take(t, s, src)
	if _, err := s.Create(t.Context(), "alice", config.Repository{Name: "grp", Format: "npm", Type: "group", Group: &config.Group{Members: []string{"used"}}}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(strings.NewReader(replicatedBase))
	if err != nil {
		t.Fatal(err)
	}
	s = onStore(t, cfg, store, ap)
	src.Repositories = []ReplicatedObject{proxySpec("lib", `, "anonymous_read": true`), proxySpec("used", "")}
	changes, refused := take(t, s, src)
	want(t, "changes", changes, "update repository lib", "update repository used")
	want(t, "refused", refused, "repository lib not_allowed")
	for name, policy := range map[string][]string{"lib": {"min-age", "theirs"}, "used": {"min-age"}} {
		r, err := s.Get(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		want(t, "policy of "+name, r.Config.Policy, policy...)
	}
	changes, _ = take(t, s, src)
	want(t, "changes of a second round", changes)
}

// TestReplicatedReadOnly: nobody here changes what the source owns.
func TestReplicatedReadOnly(t *testing.T) {
	s, _, _ := replicatedService(t, replicatedBase)
	ctx := t.Context()
	take(t, s, ReplicatedConfig{Rules: []ReplicatedObject{ageSpec("theirs", "7d")}, Repositories: []ReplicatedObject{proxySpec("lib", "")}})
	rule, err := config.ParseRuleJSON(ageSpec("theirs", "0s").Spec)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Update(ctx, "alice", "lib", 1, npmRepo("lib", "https://registry.example.com/x"))
	_, rerr := s.UpdateRule(ctx, "alice", "theirs", 1, rule)
	for what, err := range map[string]error{"update": err, "delete": s.Delete(ctx, "alice", "lib", 1)} {
		if !errors.Is(err, ErrReplicated) || !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, err := range map[string]error{"update": rerr, "delete": s.DeleteRule(ctx, "alice", "theirs", 1)} {
		if !errors.Is(err, ErrRuleReplicated) || !errors.Is(err, ErrRuleReadOnly) {
			t.Errorf("%s of a rule: %v", what, err)
		}
	}
	lib, err := s.Get(ctx, "lib")
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Replication.Config = nil
	if err := s.Delete(ctx, "alice", "lib", lib.Version); err != nil {
		t.Errorf("read-only without replication.config: %v", err)
	}
	if _, err := s.ApplyReplicated(context.Background(), replicator, ReplicatedConfig{}); err == nil {
		t.Error("applied without replication.config")
	}
}

// TestApplyReplicatedStoreFails: an error of the store is no refusal, and
// what it stopped the next round does.
func TestApplyReplicatedStoreFails(t *testing.T) {
	s, _, _ := replicatedService(t, replicatedBase)
	inner := s.store
	s.store = failingCreate{inner}
	src := ReplicatedConfig{Rules: []ReplicatedObject{ageSpec("theirs", "7d")}, Repositories: []ReplicatedObject{proxySpec("lib", "")}}
	rep, err := s.ApplyReplicated(t.Context(), replicator, src)
	if !errors.Is(err, errCreate) || len(rep.Changes) != 1 || len(rep.Refused) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	s.store = inner
	changes, _ := take(t, s, src)
	want(t, "changes", changes, "create repository lib")
}

var errCreate = errors.New("disk full")

type failingCreate struct{ meta.RuntimeRepositories }

func (failingCreate) CreateRuntimeRepository(context.Context, meta.RuntimeRepositoryWrite) (meta.RuntimeRepository, error) {
	return meta.RuntimeRepository{}, errCreate
}

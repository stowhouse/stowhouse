package config

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// hostedBase declares a proxy and a hosted repository of each format a
// group may serve, for the group cases to name.
const hostedBase = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 3d}
repositories:
  - {name: npm-proxy, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
  - {name: npm-hosted, format: npm, type: hosted}
  - {name: pypi-proxy, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}}
  - {name: pypi-hosted, format: pypi, type: hosted, hosted: {deployment: allow_redeploy}}
  - {name: files, format: generic, type: hosted, hosted: {deployment: read_only, max_upload_bytes: 1024}}
  - {name: npm-all, format: npm, type: group, group: {members: [npm-hosted, npm-proxy], writable_member: npm-hosted}}
  - {name: go, format: go, type: proxy}
`

func TestParseHostedAndGroup(t *testing.T) {
	cfg := mustParse(t, hostedBase)
	h, _ := cfg.Repository("npm-hosted")
	if h.Hosted == nil || *h.Hosted != DefaultHosted() || !h.Upstream.IsZero() || h.Go != nil || h.Group != nil {
		t.Errorf("npm-hosted = %+v, want default hosted block, no upstream", h)
	}
	if p, _ := cfg.Repository("pypi-hosted"); *p.Hosted != (Hosted{Deployment: DeployAllowRedeploy, MaxUploadBytes: DefaultMaxUploadBytes}) {
		t.Errorf("pypi-hosted hosted = %+v", *p.Hosted)
	}
	if f, _ := cfg.Repository("files"); *f.Hosted != (Hosted{Deployment: DeployReadOnly, MaxUploadBytes: 1024}) {
		t.Errorf("files hosted = %+v", *f.Hosted)
	}
	g, _ := cfg.Repository("npm-all")
	if g.Hosted != nil || !g.Upstream.IsZero() || !slices.Equal(g.Group.Members, []string{"npm-hosted", "npm-proxy"}) || g.Group.WritableMember != "npm-hosted" {
		t.Errorf("npm-all = %+v", g)
	}
	// A hosted npm repository makes OSV sync npm; generic has no ecosystem.
	if !slices.Equal(cfg.OSV.Ecosystems, []string{"Go", "PyPI", "npm"}) {
		t.Errorf("osv ecosystems = %q", cfg.OSV.Ecosystems)
	}

	// The file round-trips: a hosted or group repository encodes without
	// an upstream block, which would decode to a non-zero one.
	out, err := MarshalRepositoriesYAML(cfg.Repositories)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("upstream: {}")) || strings.Count(string(out), "upstream:") != 3 {
		t.Errorf("encoded repositories:\n%s", out)
	}
	head, _, _ := strings.Cut(hostedBase, "repositories:")
	again := mustParse(t, head+string(out))
	if out2, err := MarshalRepositoriesYAML(again.Repositories); err != nil || !bytes.Equal(out, out2) {
		t.Errorf("round trip changed the repositories (%v):\n%s\n---\n%s", err, out, out2)
	}
}

func TestParseHostedErrors(t *testing.T) {
	tests := []struct {
		name, repo, wantErr string
	}{
		{"unknown hosted field", "{name: h, format: npm, type: hosted, hosted: {redeploy: true}}", "field redeploy not found"},
		{"hosted not a mapping", "{name: h, format: npm, type: hosted, hosted: [1]}", "cannot unmarshal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(hostedBase + "  - " + tt.repo + "\n"))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateHostedAndGroup(t *testing.T) {
	tests := []struct {
		name string
		repo string
		want []string // paths below the added repository, repositories[7]
	}{
		{"hosted defaults", "{name: x, format: pypi, type: hosted}", nil},
		{"hosted with rules", "{name: x, format: npm, type: hosted, policy: [mal, age]}", nil},
		{"hosted generic", "{name: x, format: generic, type: hosted}", nil},
		{"hosted max zero", "{name: x, format: npm, type: hosted, hosted: {max_upload_bytes: 0}}", []string{".hosted.max_upload_bytes"}},
		{"hosted max negative", "{name: x, format: npm, type: hosted, hosted: {max_upload_bytes: -1}}", []string{".hosted.max_upload_bytes"}},
		{"hosted bad deployment", "{name: x, format: npm, type: hosted, hosted: {deployment: sometimes}}", []string{".hosted.deployment"}},
		{"hosted empty deployment", "{name: x, format: npm, type: hosted, hosted: {deployment: ''}}", []string{".hosted.deployment"}},
		{"hosted with upstream", "{name: x, format: npm, type: hosted, upstream: {url: 'https://r.example'}}", []string{".upstream"}},
		{"hosted go", "{name: x, format: go, type: hosted}", nil},
		{"hosted go with go block", "{name: x, format: go, type: hosted, go: {private_patterns: [a]}}", []string{".go"}},
		{"hosted cargo", "{name: x, format: cargo, type: hosted, hosted: {deployment: allow_redeploy}}", nil},
		{"hosted cargo with upstream", "{name: x, format: cargo, type: hosted, upstream: {url: 'https://index.crates.io'}}", []string{".upstream"}},
		{"hosted go with namespace quotas", "{name: x, format: go, type: hosted, quota: {namespaces: {example.com: 10}}}", []string{".quota.namespaces"}},
		{"hosted with group block", "{name: x, format: npm, type: hosted, group: {members: [npm-proxy]}}", []string{".group"}},
		{"osv rule on generic", "{name: x, format: generic, type: hosted, policy: [mal, age]}", []string{".policy[0]"}},
		{"proxy generic", "{name: x, format: generic, type: proxy, upstream: {url: 'https://r.example'}}", nil},
		{"proxy generic without upstream", "{name: x, format: generic, type: proxy}", []string{".upstream.url"}},
		{"proxy generic with policy", "{name: x, format: generic, type: proxy, upstream: {url: 'https://r.example'}, policy: [age]}", []string{".policy"}},
		{"generic block on hosted", "{name: x, format: generic, type: hosted, generic: {immutable: ['**']}}", []string{".generic"}},
		{"generic block on npm", "{name: x, format: npm, type: proxy, upstream: {url: 'https://r.example'}, generic: {}}", []string{".generic"}},
		{"proxy with hosted block", "{name: x, format: npm, type: proxy, upstream: {url: 'https://r.example'}, hosted: {}}", []string{".hosted"}},
		{"proxy with group block", "{name: x, format: npm, type: proxy, upstream: {url: 'https://r.example'}, group: {members: [npm-proxy]}}", []string{".group"}},
		{"group pypi", "{name: x, format: pypi, type: group, group: {members: [pypi-hosted, pypi-proxy]}}", nil},
		{"group generic", "{name: x, format: generic, type: group, group: {members: [files], writable_member: files}}", nil},
		{"group no block", "{name: x, format: npm, type: group}", []string{".group"}},
		{"group no members", "{name: x, format: npm, type: group, group: {members: []}}", []string{".group.members"}},
		{"group bad members", "{name: x, format: npm, type: group, group: {members: [npm-proxy, npm-proxy, x, nope, npm-all, pypi-proxy, go]}}", []string{
			".group.members[1]", ".group.members[2]", ".group.members[3]", ".group.members[4]", ".group.members[5]", ".group.members[6]",
		}},
		{"group writable not member", "{name: x, format: npm, type: group, group: {members: [npm-proxy], writable_member: npm-hosted}}", []string{".group.writable_member"}},
		{"group writable proxy", "{name: x, format: npm, type: group, group: {members: [npm-proxy], writable_member: npm-proxy}}", []string{".group.writable_member"}},
		{"group with policy", "{name: x, format: npm, type: group, group: {members: [npm-proxy]}, policy: [nope]}", []string{".policy"}},
		{"group with upstream", "{name: x, format: npm, type: group, group: {members: [npm-proxy]}, upstream: {url: 'https://r.example'}}", []string{".upstream"}},
		{"group with hosted block", "{name: x, format: npm, type: group, group: {members: [npm-proxy]}, hosted: {}}", []string{".hosted"}},
		{"group cargo", "{name: x, format: cargo, type: group, group: {members: [go]}}", []string{".type", ".group.members[0]"}},
		{"group exclusive", "{name: x, format: npm, type: group, group: {members: [npm-hosted, npm-proxy], exclusive: ['@acme/*', '@acme/**', internal]}}", nil},
		{"group exclusive pypi", "{name: x, format: pypi, type: group, group: {members: [pypi-hosted, pypi-proxy], exclusive: ['acme-*', 'a?c']}}", nil},
		{"group exclusive bad", "{name: x, format: npm, type: group, group: {members: [npm-proxy], exclusive: ['', '/x', '@acme/a**', '[', '@acme/*', '@acme/*']}}", []string{
			".group.exclusive[0]", ".group.exclusive[1]", ".group.exclusive[2]", ".group.exclusive[3]", ".group.exclusive[5]",
		}},
		{"group exclusive pypi not normalized", "{name: x, format: pypi, type: group, group: {members: [pypi-proxy], exclusive: ['Acme-*', 'acme_*', 'acme.x', 'acme-ok']}}", []string{
			".group.exclusive[0]", ".group.exclusive[1]", ".group.exclusive[2]",
		}},
		{"group exclusive generic", "{name: x, format: generic, type: group, group: {members: [files], exclusive: ['a', 'tools/**']}}", nil},
		{"group exclusive generic bad", "{name: x, format: generic, type: group, group: {members: [files], exclusive: ['/a', 'b', 'b']}}", []string{
			".group.exclusive[0]", ".group.exclusive[2]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(hostedBase + "  - " + tt.repo + "\n"))
			var want []string
			for _, w := range tt.want {
				want = append(want, "repositories[7]"+w)
			}
			if got := fieldPaths(err); !slices.Equal(got, want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

// A Config built in code with a hosted repository and no hosted block (no
// DefaultHosted) is refused rather than served with zero limits.
func TestValidateHostedNil(t *testing.T) {
	cfg := mustParse(t, hostedBase)
	cfg.Repositories[1].Hosted = nil
	if got := fieldPaths(cfg.Validate()); !slices.Equal(got, []string{"repositories[1].hosted"}) {
		t.Fatalf("paths = %q", got)
	}
}

func TestMergeRuntimeHostedAndGroup(t *testing.T) {
	cfg := mustParse(t, hostedBase+"runtime_repositories: {enabled: true}\n")

	eff, err := cfg.MergeRuntimeRepository(Repository{Name: "rt-hosted", Format: FormatNPM, Type: TypeHosted})
	if err != nil {
		t.Fatal(err)
	}
	if eff.Hosted == nil || *eff.Hosted != DefaultHosted() || !eff.Upstream.IsZero() || eff.Policy == nil {
		t.Fatalf("effective hosted = %+v", eff)
	}
	// Stored as JSON, read back and merged again, it is unchanged.
	b, err := MarshalRepositoryJSON(eff)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("upstream")) {
		t.Errorf("hosted JSON has an upstream: %s", b)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := cfg.MergeRuntimeRepository(back); err != nil || !reflect.DeepEqual(again, eff) {
		t.Fatalf("re-merged = %+v, %v; want %+v", again, err, eff)
	}

	// A runtime group naming a runtime member validates only against the
	// effective set that holds it.
	group := Repository{Name: "rt-all", Format: FormatNPM, Type: TypeGroup,
		Group: &Group{Members: []string{"rt-hosted", "npm-proxy"}, WritableMember: "rt-hosted"}}
	if _, err := cfg.MergeRuntimeRepository(group); !slices.Equal(fieldPaths(err), []string{"group.members[0]"}) {
		t.Fatalf("group without runtime members: %v", err)
	}
	withRT := cfg.WithRuntimeRepositories([]Repository{eff})
	geff, err := withRT.MergeRuntimeRepository(group)
	if err != nil {
		t.Fatal(err)
	}
	if geff.Hosted != nil || !geff.Upstream.IsZero() || !slices.Equal(geff.Group.Members, group.Group.Members) {
		t.Fatalf("effective group = %+v", geff)
	}
	group.Group.Members[0] = "changed"
	if geff.Group.Members[0] != "rt-hosted" {
		t.Error("the effective group shares its members with the input")
	}
	if len(cfg.runtimeRepos) != 0 {
		t.Error("WithRuntimeRepositories modified the file configuration")
	}
	gb, err := MarshalRepositoryJSON(geff)
	if err != nil {
		t.Fatal(err)
	}
	gback, err := ParseRepositoryJSON(gb)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := withRT.MergeRuntimeRepository(gback); err != nil || !reflect.DeepEqual(again, geff) {
		t.Fatalf("re-merged group = %+v, %v; want %+v", again, err, geff)
	}

	// A runtime group naming another runtime group is refused as nested.
	nested := Repository{Name: "rt-nested", Format: FormatNPM, Type: TypeGroup, Group: &Group{Members: []string{"rt-all"}}}
	if _, err := cfg.WithRuntimeRepositories([]Repository{eff, geff}).MergeRuntimeRepository(nested); !slices.Equal(fieldPaths(err), []string{"group.members[0]"}) ||
		!strings.Contains(err.Error(), "groups cannot be members") {
		t.Fatalf("nested group: %v", err)
	}
	// An empty members list stays non-nil, so it encodes as [].
	if e, err := cfg.MergeRuntimeRepository(Repository{Name: "g", Format: FormatNPM, Type: TypeGroup, Group: &Group{}}); err == nil || e.Group.Members == nil {
		t.Fatalf("empty group = %+v, %v", e, err)
	}
	// An empty exclusive list is nil, as it encodes (omitted).
	if e, err := withRT.MergeRuntimeRepository(Repository{Name: "g2", Format: FormatNPM, Type: TypeGroup,
		Group: &Group{Members: []string{"npm-proxy"}, Exclusive: []string{}}}); err != nil || e.Group.Exclusive != nil {
		t.Fatalf("empty exclusive = %+v, %v", e.Group, err)
	}
	// A runtime group's exclusive patterns are validated like the file's.
	if _, err := withRT.MergeRuntimeRepository(Repository{Name: "g3", Format: FormatNPM, Type: TypeGroup,
		Group: &Group{Members: []string{"npm-proxy"}, Exclusive: []string{"a//b"}}}); !slices.Equal(fieldPaths(err), []string{"group.exclusive[0]"}) {
		t.Fatalf("bad runtime exclusive: %v", err)
	}
	// Clone copies the group's lists too.
	gc := geff.Clone()
	gc.Group.Members[0] = "changed"
	if geff.Group.Members[0] == "changed" {
		t.Error("Clone shares the group's members")
	}
	ex := Repository{Group: &Group{Exclusive: []string{"a"}}}
	exc := ex.Clone()
	exc.Group.Exclusive[0] = "b"
	if ex.Group.Exclusive[0] != "a" {
		t.Error("Clone shares the group's exclusive patterns")
	}
	// Clone copies the hosted block too.
	c := eff.Clone()
	c.Hosted.Deployment = DeployReadOnly
	if eff.Hosted.Deployment != DeployDisableRedeploy {
		t.Error("Clone shares the hosted block")
	}
}

func TestValidateRuntimeToken(t *testing.T) {
	cfg := mustParse(t, closedBase+"runtime_repositories: {enabled: true}\nauth:\n  tokens:\n    - {name: ci, sha256: "+digestA+", repositories: [npm]}\n")
	tests := []struct {
		name string
		tok  Token
		want []string
	}{
		{"valid", Token{Name: "robot", SHA256: digestB, Repositories: []string{"npm", "later"}, Scopes: []string{ScopeRead, ScopeWrite, ScopeDelete}, Paths: []string{"@acme/**"}}, nil},
		{"file name", Token{Name: "ci", SHA256: digestB, Repositories: []string{"npm"}, Scopes: []string{ScopeRead}}, []string{"name"}},
		{"everything wrong", Token{Name: "Robot", SHA256: "x", Scopes: []string{"own"}, Paths: []string{"/x"}}, []string{"name", "sha256", "repositories", "scopes[0]", "paths[0]"}},
		{"no scopes", Token{Name: "r", SHA256: digestB, Repositories: []string{"npm"}}, []string{"scopes"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cfg.ValidateRuntimeToken(tt.tok)
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, tt.want, err)
			}
		})
	}
}

func TestMatchPathPattern(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"left-pad", "left-pad", true},
		{"left-pad", "left-pads", false},
		{"@acme/*", "@acme/tool", true},
		{"@acme/*", "@acme/tool/x", false},
		{"@acme/*", "@other/tool", false},
		{"@acme/*", "tool", false},
		{"acme-*", "acme-lib", true},
		{"acme-*", "acme", false},
		{"a?c", "abc", true},
		{"[ab]x", "bx", true},
		{"**", "anything/at/all", true},
		{"**", "x", true},
		{"releases/**", "releases", true},
		{"releases/**", "releases/v1/app.tar.gz", true},
		{"releases/**", "release/v1", false},
		{"**/*.tgz", "a/b/c.tgz", true},
		{"**/*.tgz", "c.tgz", true},
		{"**/*.tgz", "c.zip", false},
		{"a/**/b/**/c", "a/b/c", true},
		{"a/**/b/**/c", "a/x/y/b/z/c", true},
		{"a/**/b/**/c", "a/x/c", false},
		{"*", "a/b", false},
		// Invalid patterns match nothing.
		{"/abs", "/abs", false},
		{"a//b", "a//b", false},
		{"a**", "a**", false},
		{"[", "[", false},
		{"", "", false},
	}
	for _, tt := range tests {
		if got := MatchPathPattern(tt.pattern, tt.name); got != tt.want {
			t.Errorf("MatchPathPattern(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
	long := strings.Repeat("a", MaxPathPatternLen+1)
	if msg := checkPathPattern(long); !strings.Contains(msg, "longer than") {
		t.Errorf("checkPathPattern(long) = %q", msg)
	}
	// Many "**" segments against a long name stay fast (no backtracking).
	pat := strings.Repeat("**/", 200) + "z"
	name := strings.Repeat("a/", 500) + "y"
	if MatchPathPattern(pat, name) {
		t.Error("pattern ending in z matched a name ending in y")
	}
}

// FuzzMatchPathPattern checks the matcher never panics, that a valid
// pattern without wildcards matches exactly itself, and that "**"
// matches every name.
func FuzzMatchPathPattern(f *testing.F) {
	f.Add("@acme/*", "@acme/tool")
	f.Add("releases/**/x", "releases/a/b/x")
	f.Add("[a-", "a")
	f.Add("a/**", "a")
	f.Fuzz(func(t *testing.T, pattern, name string) {
		got := MatchPathPattern(pattern, name)
		valid := checkPathPattern(pattern) == ""
		if got && !valid {
			t.Fatalf("invalid pattern %q matched %q", pattern, name)
		}
		if valid && !strings.ContainsAny(pattern, `*?[\`) && got != (pattern == name) {
			t.Fatalf("literal pattern %q vs %q = %v", pattern, name, got)
		}
		if !MatchPathPattern(AnySegments, name) {
			t.Fatalf("** did not match %q", name)
		}
	})
}

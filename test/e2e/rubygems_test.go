//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// rubygemsConfig is a node with a proxy of a gem server, a hosted
// repository and a group of both. %[1]s is the upstream's URL, %[2]s and
// %[3]s the sha256 of a token that may write and delete and of one that may
// only read. The doubled verbs are boot's.
const rubygemsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: gems-up
    format: rubygems
    type: proxy
    upstream: {url: %[1]q, metadata_ttl: 1s}
    policy: [no-new-web, week]
  - {name: gems-int, format: rubygems, type: hosted}
  - name: gems
    format: rubygems
    type: group
    group: {members: [gems-up, gems-int], writable_member: gems-int}
policy:
  rules:
    - name: no-new-web
      type: package-list
      package_list: {deny: [{ecosystem: rubygems, packages: [web], versions: [">=1.10"], reason: not yet}]}
    - {name: week, type: min-age, min_age: 7d}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// TestRubyGems checks a gem proxy, a hosted repository and a group of both
// over HTTP, and then, when gem and bundle are on PATH, with them: a
// project's gems resolved to the newest versions policy allows, a gem
// pushed, installed, updated and yanked, and one whose name upstream has
// too, which comes from the hosted member.
func TestRubyGems(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewRubyGems(t)
	gem := func(name, version string, requires ...string) fakeupstream.Gem {
		return fakeupstream.Gem{Name: name, Version: version, Requires: requires}
	}
	up.Add(t, gem("web", "1.2", "lib >= 1"))
	web := up.Add(t, gem("web", "1.9", "lib >= 1"))
	up.Add(t, gem("web", "1.10", "lib >= 1")) // refused, and newer than 1.9
	up.Add(t, gem("lib", "2.0"))
	young := gem("lib", "2.1")
	young.Created = time.Now()
	up.Add(t, young)
	up.Add(t, gem("app", "99.0")) // the confusion
	bad := gem("bad", "1.0")
	up.AddFile(bad, fakeupstream.GemFile(t, bad), [32]byte{1})
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(rubygemsConfig, up.URL, pushSum, readSum), 60*time.Second)
	repo := func(name string) string { return n.url + "/repository/" + name }

	// The protocol, which needs no client.
	listed := func(name string) string {
		t.Helper()
		var out []string
		_, text, _ := strings.Cut(string(condaGet(t, repo(name)+"/versions", readTok)), "---\n")
		for line := range strings.Lines(text) {
			f := strings.Fields(line)
			out = append(out, f[0]+" "+f[1])
		}
		return strings.Join(out, "; ")
	}
	if got := listed("gems-up"); got != "web 1.2; web 1.9; lib 2.0; lib 2.1; app 99.0; bad 1.0" {
		t.Errorf("the proxy lists %s", got)
	}
	if got := string(condaGet(t, repo("gems-up")+"/info/lib", readTok)); !strings.Contains(got, "\n2.0 ") || strings.Contains(got, "\n2.1 ") {
		t.Errorf("the proxy says of lib: %s", got)
	}
	if got := condaGet(t, repo("gems-up")+"/gems/web-1.9.gem", readTok); !bytes.Equal(got, web) {
		t.Error("the proxy serves other bytes than the upstream's")
	}
	put := func(name, token string, g fakeupstream.Gem, want int) {
		t.Helper()
		if status, body := aptPut(t, repo(name)+"/gems/"+g.Full()+".gem", token, fakeupstream.GemFile(t, g)); status != want {
			t.Fatalf("PUT %s to %s = %d %s, want %d", g.Full(), name, status, body, want)
		}
	}
	put("gems-int", readTok, gem("app", "1.0", "web >= 1"), http.StatusForbidden)
	put("gems", pushTok, gem("app", "1.0", "web >= 1"), http.StatusCreated)
	put("gems-int", pushTok, gem("app", "1.0", "web >= 1"), http.StatusConflict)
	if got := listed("gems"); got != "app 1.0; web 1.2; web 1.9; lib 2.0; lib 2.1; bad 1.0" {
		t.Errorf("the group lists %s", got)
	}
	for path, want := range map[string]int{
		"gems-up/gems/web-1.10.gem": http.StatusForbidden, "gems-up/gems/lib-2.1.gem": http.StatusForbidden, "gems-up/gems/bad-1.0.gem": http.StatusBadGateway,
		"gems/gems/app-99.0.gem": http.StatusNotFound, "gems-up/api/v1/dependencies": http.StatusNotFound,
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, repo(path), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+readTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}
	testRubyClients(t, n, up, pushTok, readTok)

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "rubygems:web@1.9" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "rubygems:web@1.10" && l.Rule == "no-new-web":
			refused++
		case l.Decision == "deny" && l.Coords == "rubygems:bad@1.0" && l.Rule == "rubygems:checksum":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "rubygems:app@1.0" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d checksum refusals, %d publishes; want each", served, refused, tampered, published)
	}
}

// testRubyClients is TestRubyGems's part with real clients.
func testRubyClients(t *testing.T, n *node, up *fakeupstream.RubyGems, pushTok, readTok string) {
	for _, bin := range []string{"ruby", "gem", "bundle"} {
		if _, err := exec.LookPath(bin); err != nil {
			if os.Getenv("STOWHOUSE_REQUIRE_RUBY") == "1" {
				t.Fatalf("%s is not on PATH", bin)
			}
			t.Logf("%s is not on PATH: only the protocol was tested (STOWHOUSE_REQUIRE_RUBY=1 makes this a failure)", bin)
			return
		}
	}
	host, err := url.Parse(n.url)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	run := func(env []string, dir, bin string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Dir = dir
		cmd.Env = slices.Concat([]string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_SPEC_CACHE=" + filepath.Join(home, "specs")}, testutil.LoaderEnv(), env)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}

	// Bundler: a project of a source with credentials, twice, so that the
	// second time it asks for what is new.
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(gemfile string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(project, "Gemfile"), []byte(gemfile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wantLocked := func(want ...string) {
		t.Helper()
		lock, err := os.ReadFile(filepath.Join(project, "Gemfile.lock")) //nolint:gosec // The test's own directory.
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(string(lock), "\n    "+w+"\n") {
				t.Errorf("the lockfile lacks %s:\n%s", w, lock)
			}
		}
		if strings.Contains(string(lock), readTok) {
			t.Error("the lockfile has the token")
		}
	}
	// As the client setup page says: the group is the mirror of
	// rubygems.org, with its credentials apart.
	bundle := []string{"BUNDLE_PATH=" + filepath.Join(project, "vendor")}
	group := n.url + "/repository/gems"
	must(run(bundle, project, "bundle", "config", "set", "--global", "mirror.https://rubygems.org", group))
	must(run(bundle, project, "bundle", "config", "set", "--global", group, "token:"+readTok))
	write("source \"https://rubygems.org\"\ngem \"app\"\n")
	must(run(bundle, project, "bundle", "install"))
	wantLocked("app (1.0)", "web (1.9)", "lib (2.0)")
	if out := must(run(bundle, project, "bundle", "exec", "ruby", "-e", `%w[app web lib].each { |x| require x }`)); !strings.Contains(out, "app 1.0\nweb 1.9\nlib 2.0\n") {
		t.Errorf("the gems say %q", out)
	}
	up.Add(t, fakeupstream.Gem{Name: "web", Version: "1.9.1", Requires: []string{"lib >= 1"}})
	time.Sleep(1100 * time.Millisecond) // upstream.metadata_ttl
	must(run(bundle, project, "bundle", "update"))
	wantLocked("app (1.0)", "web (1.9.1)", "lib (2.0)")
	write("source \"https://rubygems.org\"\ngem \"web\", \"1.10\"\n")
	if out, err := run(bundle, project, "bundle", "install"); err == nil {
		t.Errorf("bundler installed the refused version:\n%s", out)
	}

	// gem, with the token in the source's URL.
	source := func(name, token string) string {
		return host.Scheme + "://token:" + token + "@" + host.Host + "/repository/" + name + "/"
	}
	install := func(name, token string, args ...string) (string, error) {
		t.Helper()
		return run(nil, home, "gem", append([]string{"install", "--no-document", "--clear-sources", "--source", source(name, token)}, args...)...)
	}
	must(install("gems-up", readTok, "web", "-v", "1.9"))
	for _, args := range [][]string{{"web", "-v", "1.10"}, {"bad"}} {
		if out, err := install("gems-up", readTok, args...); err == nil {
			t.Errorf("gem installed %v:\n%s", args, out)
		}
	}
	if out, err := install("gems-up", "stw_wrong", "lib"); err == nil {
		t.Errorf("gem read the repository with a wrong token:\n%s", out)
	}

	src := filepath.Join(home, "own")
	if err := os.MkdirAll(filepath.Join(src, "lib"), 0o700); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{
		"lib/own.rb": "puts :own\n",
		"own.gemspec": "Gem::Specification.new { |s| s.name = 'own'; s.version = ENV.fetch('V'); s.summary = 'Ours'; s.authors = ['us']; s.licenses = ['MIT']; s.files = ['lib/own.rb']; " +
			"s.homepage = 'https://example.com'; s.required_ruby_version = '>= 2.0'; s.add_dependency 'lib', '~> 2.0' }\n",
	} {
		if err := os.WriteFile(filepath.Join(src, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	push := func(token, version string) (string, error) {
		t.Helper()
		must(run([]string{"V=" + version}, src, "gem", "build", "own.gemspec"))
		return run([]string{"GEM_HOST_API_KEY=" + token}, src, "gem", "push", "own-"+version+".gem", "--host", group)
	}
	if out := must(push(pushTok, "0.1.0")); !strings.Contains(out, "Successfully registered gem: own (0.1.0)") {
		t.Errorf("gem push says %s", out)
	}
	must(push(pushTok, "0.2.0"))
	for _, tc := range [][2]string{{pushTok, "0.1.0"}, {readTok, "0.3.0"}} {
		if out, err := push(tc[0], tc[1]); err == nil {
			t.Errorf("gem pushed %s:\n%s", tc[1], out)
		}
	}
	must(install("gems", readTok, "own", "-v", "0.1.0"))
	// The marshalled indexes, which outdated, list and search read.
	remote := []string{"--clear-sources", "--source", source("gems", readTok)}
	if out := must(run(nil, home, "gem", append([]string{"list", "--remote", "--all"}, remote...)...)); !strings.Contains(out, "own (0.2.0, 0.1.0)") || !strings.Contains(out, "web (1.9.1, 1.9, 1.2)") {
		t.Errorf("gem list says %s", out)
	}
	must(run(nil, home, "gem", append([]string{"update", "own", "--no-document"}, remote...)...))
	if out := must(run(nil, home, "gem", "list", "own")); !strings.Contains(out, "own (0.2.0, 0.1.0)") {
		t.Errorf("installed: %s", out)
	}
	must(run([]string{"GEM_HOST_API_KEY=" + pushTok}, home, "gem", "yank", "own", "-v", "0.2.0", "--host", group))
	if out := must(run(nil, home, "gem", append([]string{"list", "--remote", "--all"}, remote...)...)); !strings.Contains(out, "own (0.1.0)") {
		t.Errorf("after the yank gem list says %s", out)
	}
}

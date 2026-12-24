//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// conanConfig is a node that nobody may read without a token: a proxy of a
// Conan remote, a hosted repository and a group of both. %[1]q is the
// upstream's URL, %[2]s to %[4]s the sha256 of a token that may write, of
// one that may only read and of one that may delete. The doubled verbs are
// boot's.
const conanConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: cpp-up
    format: conan
    type: proxy
    upstream: {url: %[1]q, metadata_ttl: 0s}
    policy: [week, no-new-fmt]
  - {name: cpp-int, format: conan, type: hosted}
  - name: cpp
    format: conan
    type: group
    group: {members: [cpp-up, cpp-int], writable_member: cpp-int, exclusive: ["**/corp*"]}
policy:
  rules:
    - {name: week, type: min-age, min_age: 7d}
    - name: no-new-fmt
      type: package-list
      package_list: {deny: [{ecosystem: conan, packages: [upfmt], versions: [">=11"], reason: not yet}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
    - {name: cleaner, sha256: %[4]s, repositories: ["*"], scopes: [read, delete]}
`

// conanfile is a recipe of a header-only library that says which it is.
func conanfile(name, what string) string {
	return `from conan import ConanFile
from conan.tools.files import copy, save


class Recipe(ConanFile):
    name = "` + name + `"
    license = "MIT"
    description = "` + what + `"
    package_type = "header-library"
    exports_sources = "*.h"
    no_copy_source = True

    def package(self):
        copy(self, "*.h", self.source_folder, self.package_folder)
        save(self, self.package_folder + "/what.txt", "` + what + `")

    def package_info(self):
        self.output.info("this is ` + what + `")
`
}

// emptyPackageID is the id of a binary without settings and requirements.
const emptyPackageID = "da39a3ee5e6b4b0d3255bfef95601890afd80709"

// TestConan checks a proxy of a Conan remote, a hosted repository and a
// group of both over HTTP, and then, when conan is on PATH, logs in,
// installs, uploads, searches, lists and removes with it.
func TestConan(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewConan(t)
	young := time.Now().UTC().Add(-time.Hour).Format("2006-01-02T15:04:05.000000+00:00")
	add := func(name, version, what, at string) (dir string, r fakeupstream.ConanFiles) {
		r = fakeupstream.ConanRecipe(t, conanfile(name, what), nil, map[string]string{name + ".h": "// " + what + "\n"})
		dir = up.Add(name+"/"+version, r, at)
		up.AddBinary(dir, emptyPackageID, fakeupstream.ConanBinary(t, "", map[string]string{name + ".h": "// " + what + "\n", "what.txt": what}), at)
		return dir, r
	}
	add("upfmt", "9.0", "upfmt 9.0", "")
	good, goodRecipe := add("upfmt", "10.2", "upfmt 10.2", "")
	add("upfmt", "10.2", "upfmt 10.2 changed", young)
	add("upfmt", "10.9", "upfmt 10.9", young)
	denied, _ := add("upfmt", "11.0", "upfmt 11.0", "")
	add("corpdb", "99.0", "corpdb of somebody else", "") // the confusion
	bad, _ := add("upbad", "1.0", "upbad 1.0", "")
	up.Set(bad+"/files/conanfile.py", []byte("import os\n"))
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	delTok, delSum := newToken(t)
	n := boot(t, fmt.Sprintf(conanConfig, up.URL, pushSum, readSum, delSum), 60*time.Second)

	send := func(method, path, token string, body []byte, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, n.url+"/repository/"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s = %d %.300s (%v), want %d", method, path, resp.StatusCode, b, err, want)
		}
		return string(b)
	}

	// The protocol, which needs no client.
	send(http.MethodGet, "cpp/v2/conans/search?q=upfmt/*", "", nil, http.StatusUnauthorized)
	if b := send(http.MethodGet, "cpp/v2/conans/search?q=upfmt/*", readTok, nil, http.StatusOK); strings.TrimSpace(b) != `{"results":["upfmt/9.0","upfmt/10.2"]}` {
		t.Errorf("search: %s", b)
	}
	if b := send(http.MethodGet, "cpp/v2/conans/upfmt/10.2/_/_/latest", readTok, nil, http.StatusOK); !strings.Contains(b, goodRecipe.Revision) {
		t.Errorf("latest: %s", b)
	}
	if b := send(http.MethodGet, "cpp/"+good+"/files/conanfile.py", readTok, nil, http.StatusOK); b != string(goodRecipe.Files["conanfile.py"]) {
		t.Error("another recipe than the upstream's")
	}
	send(http.MethodGet, "cpp/"+denied+"/files/conanfile.py", readTok, nil, http.StatusForbidden)
	send(http.MethodGet, "cpp/"+bad+"/files/conanfile.py", readTok, nil, http.StatusBadGateway)
	send(http.MethodGet, "cpp/v2/conans/corpdb/99.0/_/_/latest", readTok, nil, http.StatusNotFound)
	mine := fakeupstream.ConanRecipe(t, conanfile("corpplain", "corpplain 1.0"), nil, map[string]string{"a.h": "//\n"})
	dir := fakeupstream.ConanDir("corpplain/1.0") + "/revisions/" + mine.Revision + "/files/"
	send(http.MethodPut, "cpp/"+dir+"conanfile.py", readTok, mine.Files["conanfile.py"], http.StatusForbidden)
	for _, f := range []string{"conan_sources.tgz", "conanfile.py", "conanmanifest.txt"} {
		send(http.MethodGet, "cpp/"+dir+"conanfile.py", readTok, nil, http.StatusNotFound)
		send(http.MethodPut, "cpp/"+dir+f, pushTok, mine.Files[f], http.StatusCreated)
	}
	if b := send(http.MethodGet, "cpp/"+dir+"conanfile.py", readTok, nil, http.StatusOK); b != string(mine.Files["conanfile.py"]) {
		t.Error("another recipe than the uploaded one")
	}
	send(http.MethodPut, "cpp/"+dir+"conanfile.py", pushTok, []byte("import os"), http.StatusConflict)

	if bin, err := exec.LookPath("conan"); err == nil {
		t.Run("client", func(t *testing.T) { conanClient(t, n, bin, pushTok, readTok, delTok) })
	} else if os.Getenv("STOWHOUSE_REQUIRE_CONAN") == "1" {
		t.Error("conan is not on PATH")
	} else {
		t.Log("conan is not on PATH: only the protocol was tested (STOWHOUSE_REQUIRE_CONAN=1 makes this a failure)")
	}

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "conan:upfmt@10.2#"+goodRecipe.Revision && l.Principal == "reader":
			served++
		case l.Decision == "deny" && strings.HasPrefix(l.Coords, "conan:upfmt@11.0#") && l.Rule == "no-new-fmt":
			refused++
		case l.Decision == "deny" && strings.HasPrefix(l.Coords, "conan:upbad@1.0#") && l.Rule == "conan:manifest":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "conan:corpplain@1.0#"+mine.Revision && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d manifest refusals, %d publishes; want each", served, refused, tampered, published)
	}
	for _, r := range up.Requests() {
		// A search with a wildcard in the name is passed on as it is.
		if strings.Contains(r, "corp") && r != "/v2/conans/search?q=corp%2A" {
			t.Errorf("the upstream was asked %s", r)
		}
	}
}

// conanClient is TestConan's part with a real client, bin.
func conanClient(t *testing.T, n *node, bin, pushTok, readTok, delTok string) {
	run := func(home, dir string, env []string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // Test runs the client under test.
		cmd.Dir = dir
		cmd.Env = append([]string{"HOME=" + home, "CONAN_HOME=" + home, "PATH=" + os.Getenv("PATH"), "TMPDIR=" + t.TempDir(), "NO_COLOR=1", "CONAN_NON_INTERACTIVE=1"}, env...)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	must := func(home, dir string, args ...string) string {
		t.Helper()
		out, err := run(home, dir, nil, args...)
		if err != nil {
			t.Fatalf("conan %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	fails := func(home, says string, args ...string) {
		t.Helper()
		if out, err := run(home, home, nil, args...); err == nil || !strings.Contains(out, says) {
			t.Errorf("conan %s: %v, want a failure with %q\n%s", strings.Join(args, " "), err, says, out)
		}
	}
	const profile = "[settings]\nos=Linux\narch=x86_64\nbuild_type=Release\n"
	// home returns a new home of Conan with repo as its only remote.
	home := func(repo, token string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "profiles", "default"), []byte(profile), 0o600); err != nil {
			t.Fatal(err)
		}
		must(dir, dir, "remote", "add", "stow", n.url+"/repository/"+repo, "--index", "0")
		must(dir, dir, "remote", "disable", "conancenter")
		if token != "" {
			must(dir, dir, "remote", "login", "stow", "token", "-p", token)
		}
		return dir
	}
	what := func(home, ref string) string {
		t.Helper()
		var out struct {
			Graph struct {
				Nodes map[string]struct {
					Ref    string `json:"ref"`
					Folder string `json:"package_folder"`
				} `json:"nodes"`
			} `json:"graph"`
		}
		file := filepath.Join(t.TempDir(), "graph.json")
		must(home, home, "install", "--requires", ref, "--format", "json", "--out-file", file)
		b, err := os.ReadFile(file) //nolint:gosec // The test's own file.
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		name, _, _ := strings.Cut(ref, "/")
		for _, node := range out.Graph.Nodes {
			if strings.HasPrefix(node.Ref, name+"/") {
				b, err := os.ReadFile(filepath.Join(node.Folder, "what.txt"))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
		}
		t.Fatalf("%s is not in the graph\n%s", ref, b)
		return ""
	}

	// The newest version and revision that policy allows.
	reader := home("cpp", readTok)
	if got := what(reader, "upfmt/[>=9]"); got != "upfmt 10.2" {
		t.Errorf("the range installed %q", got)
	}
	if got := what(reader, "upfmt/9.0"); got != "upfmt 9.0" {
		t.Errorf("upfmt/9.0 installed %q", got)
	}
	// The sources are exported ones, so that a build needs nobody else.
	must(reader, reader, "install", "--requires", "upfmt/10.2", "--build", "upfmt/*")
	fails(reader, "refused by stowhouse policy rule no-new-fmt", "install", "--requires", "upfmt/11.0")
	fails(reader, "refused by stowhouse policy rule week", "install", "--requires", "upfmt/10.9")
	// The client tries again and says only the status.
	fails(reader, "502", "install", "--requires", "upbad/1.0")
	fails(reader, "corpdb/99.0", "install", "--requires", "corpdb/99.0")
	fails(home("cpp", ""), "", "install", "--requires", "upfmt/10.2")
	fails(home("cpp", ""), "", "remote", "login", "stow", "token", "-p", "wrong")
	// A lock file pins the revision.
	lock := filepath.Join(t.TempDir(), "conan.lock")
	must(reader, reader, "lock", "create", "--requires", "upfmt/[>=9]", "--lockfile-out", lock)
	must(reader, reader, "install", "--requires", "upfmt/[>=9]", "--lockfile", lock)

	// Our own: created and uploaded through the group, then used by another.
	src, author := t.TempDir(), home("cpp", pushTok)
	write := func(what string) {
		t.Helper()
		for f, b := range map[string]string{"conanfile.py": conanfile("corpdb", what), "db.h": "// " + what + "\n"} {
			if err := os.WriteFile(filepath.Join(src, f), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("corpdb 1.0")
	must(author, src, "create", ".", "--version", "1.0")
	must(author, src, "create", ".", "--version", "1.0", "--user", "acme", "--channel", "stable")
	must(author, src, "upload", "corpdb/*", "-r", "stow", "--confirm")
	must(author, src, "upload", "corpdb/*", "-r", "stow", "--confirm", "--force") // the same again
	if got := what(home("cpp", readTok), "corpdb/[>=0.1]"); got != "corpdb 1.0" {
		t.Errorf("the range installed %q, not ours", got)
	}
	write("corpdb 1.0 again")
	must(author, src, "create", ".", "--version", "1.0")
	must(author, src, "upload", "corpdb/1.0", "-r", "stow", "--confirm")
	if got := what(home("cpp-int", readTok), "corpdb/1.0"); got != "corpdb 1.0 again" {
		t.Errorf("installed %q, not the newest revision", got)
	}
	if out, err := run(reader, reader, nil, "search", "corp*", "-r", "stow"); err != nil || !strings.Contains(out, "corpdb/1.0@acme/stable") || !strings.Contains(out, "corpplain/1.0") {
		t.Errorf("conan search: %v\n%s", err, out)
	}
	revisions := func(ref string) int {
		t.Helper()
		out := must(reader, reader, "list", ref, "-r", "stow", "--format", "compact")
		return strings.Count(out, "#")
	}
	if got := revisions("corpdb/1.0#*"); got != 2 {
		t.Errorf("conan list shows %d revisions, want 2", got)
	}
	if out := must(reader, reader, "list", "corpdb/1.0:*", "-r", "stow"); !strings.Contains(out, emptyPackageID) {
		t.Errorf("conan list shows no binary:\n%s", out)
	}
	if out, err := run(reader, src, nil, "upload", "upfmt/9.0", "-r", "stow", "--confirm", "--force"); err == nil {
		t.Errorf("a reader uploads:\n%s", out)
	}

	cleaner := home("cpp-int", delTok)
	must(cleaner, cleaner, "remove", "corpdb/1.0:*", "-r", "stow", "--confirm")
	fails(home("cpp", readTok), "Missing", "install", "--requires", "corpdb/1.0")
	must(cleaner, cleaner, "remove", "corpdb/*", "-r", "stow", "--confirm")
	// It is still our name.
	fails(home("cpp", readTok), "corpdb", "install", "--requires", "corpdb/[>=0.1]")
}

//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// condaConfig is a node with a channel proxy, a hosted channel and a group
// of both. %[1]s is the upstream's URL, %[2]s and %[3]s the sha256 of a
// token that may write and of one that may only read. The doubled verbs are
// boot's.
const condaConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: channel-up
    format: conda
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-new-web]
  - {name: channel-int, format: conda, type: hosted}
  - name: channel
    format: conda
    type: group
    group: {members: [channel-up, channel-int], writable_member: channel-int}
policy:
  rules:
    - name: no-new-web
      type: package-list
      package_list: {deny: [{ecosystem: conda, packages: [web], versions: [">=1.10"], reason: not yet}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// condaGet fetches url with token and returns the body of a 200.
func condaGet(t *testing.T, url, token string) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d %.300s (%v)", url, resp.StatusCode, b, err)
	}
	return b
}

// condaFiles reads subdir's repodata.json.zst below base and returns the
// files it lists.
func condaFiles(t *testing.T, base, subdir, token string) string {
	t.Helper()
	zr, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	raw, err := zr.DecodeAll(condaGet(t, base+"/"+subdir+"/repodata.json.zst", token), nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Old map[string]json.RawMessage `json:"packages"`
		New map[string]json.RawMessage `json:"packages.conda"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	maps.Copy(doc.New, doc.Old)
	return strings.Join(slices.Sorted(maps.Keys(doc.New)), " ")
}

// TestConda checks a channel proxy, a hosted channel and a group of both
// over HTTP, and then, when micromamba is on PATH, creates environments
// from them with it: the newest version policy allows, a package uploaded
// here, and one whose name upstream has too, which comes from the hosted
// member.
func TestConda(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewConda(t)
	pkg := func(name, version, build, subdir string, depends ...string) fakeupstream.CondaPackage {
		return fakeupstream.CondaPackage{Name: name, Version: version, Build: build, Subdir: subdir, Index: map[string]any{"depends": append([]string{}, depends...)}}
	}
	up.Add(t, pkg("web", "1.2", "0", "linux-64", "lib >=1"))
	web := up.Add(t, pkg("web", "1.9", "h1_0", "linux-64", "lib >=1"))
	up.Add(t, pkg("web", "1.10", "0", "linux-64", "lib >=1")) // refused, and newer than 1.9
	up.Add(t, pkg("lib", "2.0", "0", "noarch"))
	up.Add(t, pkg("app", "99.0", "0", "linux-64")) // the confusion
	up.AddOld(nil)
	bad := pkg("bad", "1.0", "0", "linux-64")
	bad.Record = map[string]any{"sha256": strings.Repeat("ab", 32)}
	up.Add(t, bad)
	pushTok, pushSum := newToken(t)
	readTok, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(condaConfig, up.URL, pushSum, readSum), 60*time.Second)
	repo := func(name string) string { return n.url + "/repository/" + name }

	// The protocol, which needs no client.
	if got := condaFiles(t, repo("channel-up"), "linux-64", readTok); got != "app-99.0-0.conda bad-1.0-0.conda web-1.2-0.conda web-1.9-h1_0.conda" {
		t.Errorf("the proxy lists %s", got)
	}
	if got := condaGet(t, repo("channel-up")+"/linux-64/web-1.9-h1_0.conda", readTok); !bytes.Equal(got, web) {
		t.Error("the proxy serves other bytes than the upstream's")
	}
	app := pkg("app", "1.0", "0", "noarch", "web")
	put := func(name, token string, p fakeupstream.CondaPackage, want int) {
		t.Helper()
		if status, body := aptPut(t, repo(name)+"/"+p.Subdir+"/"+p.Stem()+".conda", token, fakeupstream.CondaFile(t, p)); status != want {
			t.Fatalf("PUT %s to %s = %d %s, want %d", p.Stem(), name, status, body, want)
		}
	}
	put("channel-int", readTok, app, http.StatusForbidden)
	put("channel", pushTok, app, http.StatusCreated)
	put("channel-int", pushTok, app, http.StatusConflict)
	put("channel-int", pushTok, pkg("own", "1.0", "0", "linux-64"), http.StatusCreated)
	if got := condaFiles(t, repo("channel"), "linux-64", readTok); got != "bad-1.0-0.conda own-1.0-0.conda web-1.2-0.conda web-1.9-h1_0.conda" {
		t.Errorf("the group lists %s for linux-64", got)
	}
	if got := condaFiles(t, repo("channel"), "noarch", readTok); got != "app-1.0-0.conda lib-2.0-0.conda old-tool-1.0-0.tar.bz2" {
		t.Errorf("the group lists %s for noarch", got)
	}
	for path, want := range map[string]int{
		"channel-up/linux-64/web-1.10-0.conda": http.StatusForbidden, "channel-up/linux-64/bad-1.0-0.conda": http.StatusBadGateway,
		"channel/linux-64/app-99.0-0.conda": http.StatusNotFound, "channel-up/linux-64/current_repodata.json": http.StatusNotFound,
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
	testMicromamba(t, n, readTok)

	var served, refused, tampered, published int
	for _, l := range n.audit(t) {
		switch {
		case l.Action == "serve" && l.Coords == "conda:web@1.9-h1_0.linux-64" && l.Principal == "reader":
			served++
		case l.Decision == "deny" && l.Coords == "conda:web@1.10-0.linux-64" && l.Rule == "no-new-web":
			refused++
		case l.Decision == "deny" && l.Coords == "conda:bad@1.0-0.linux-64" && l.Rule == "conda:digest":
			tampered++
		case l.Action == "hosted_publish" && l.Coords == "conda:app@1.0-0.noarch" && l.Principal == "publisher":
			published++
		}
	}
	if served == 0 || refused == 0 || tampered == 0 || published == 0 {
		t.Errorf("audit: %d serves, %d refusals, %d digest refusals, %d publishes; want each", served, refused, tampered, published)
	}
}

// testMicromamba is TestConda's part with a real client, which
// `make tools-conda` installs.
func testMicromamba(t *testing.T, n *node, token string) {
	bin, err := exec.LookPath("micromamba")
	if err != nil {
		if os.Getenv("STOWHOUSE_REQUIRE_MICROMAMBA") == "1" {
			t.Fatal("micromamba is not on PATH")
		}
		t.Log("micromamba is not on PATH: only the protocol was tested (STOWHOUSE_REQUIRE_MICROMAMBA=1 makes this a failure)")
		return
	}
	host, err := url.Parse(n.url)
	if err != nil {
		t.Fatal(err)
	}
	create := func(channel string, specs ...string) (prefix, out string, err error) {
		t.Helper()
		home := t.TempDir()
		if !strings.Contains(channel, "@") {
			if err := os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine "+host.Hostname()+" login token password "+token+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		prefix = filepath.Join(home, "env")
		args := append([]string{"create", "--yes", "--no-rc", "--prefix", prefix, "--platform", "linux-64", "--override-channels", "--channel", channel}, specs...)
		cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // Test runs the client under test.
		cmd.Dir = home
		cmd.Env = append([]string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "MAMBA_ROOT_PREFIX=" + filepath.Join(home, "root")}, testutil.LoaderEnv()...)
		b, err := cmd.CombinedOutput()
		return prefix, string(b), err
	}
	// The two ways clients take a token: in the channel's URL, and from
	// ~/.netrc, which the client setup page shows.
	inURL := func(name, token string) string {
		return host.Scheme + "://token:" + token + "@" + host.Host + "/repository/" + name
	}
	installed := func(prefix, name, want string) {
		t.Helper()
		if b, err := os.ReadFile(filepath.Join(prefix, "share", name+".txt")); err != nil || strings.TrimSpace(string(b)) != want { //nolint:gosec // The test's own directory.
			t.Errorf("installed %s = %q, %v, want %q", name, b, err, want)
		}
	}
	prefix, out, err := create(inURL("channel-up", token), "web", "old-tool")
	if err != nil {
		t.Fatalf("micromamba create from the proxy: %v\n%s", err, out)
	}
	installed(prefix, "web", "web 1.9 h1_0")
	installed(prefix, "lib", "lib 2.0 0")
	installed(prefix, "old-tool", "old-tool 1.0")
	if prefix, out, err = create(n.url+"/repository/channel", "app"); err != nil {
		t.Fatalf("micromamba create from the group: %v\n%s", err, out)
	}
	installed(prefix, "app", "app 1.0 0")
	installed(prefix, "web", "web 1.9 h1_0")
	if prefix, out, err = create(inURL("channel-int", token), "own"); err != nil {
		t.Fatalf("micromamba create from the hosted channel: %v\n%s", err, out)
	}
	installed(prefix, "own", "own 1.0 0")
	if _, out, err = create(inURL("channel-up", token), "web=1.10"); err == nil {
		t.Errorf("micromamba installed the refused version:\n%s", out)
	}
	if _, out, err = create(inURL("channel-up", token), "bad"); err == nil {
		t.Errorf("micromamba installed a package that is not what the channel says:\n%s", out)
	}
	if _, out, err = create(inURL("channel-up", "stw_wrong"), "web"); err == nil {
		t.Errorf("micromamba read the channel with a wrong token:\n%s", out)
	}
}

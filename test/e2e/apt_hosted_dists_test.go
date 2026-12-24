//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// aptDistsConfig is a node with a hosted apt repository of two
// distributions and two components, open to anonymous reads, a token that
// may write to it (%[1]s is its sha256) and one that may replicate it
// (%[2]s). %[3]s goes under the repository (a replication block or
// nothing), %[4]s at the top level, and %[5]s names the variable of the
// signing key: every test has its own, since parallel tests share the
// environment. The doubled verbs are the blob directory, the audit log
// and the Postgres schema.
const aptDistsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
%[4]srepositories:
  - name: debs
    format: apt
    type: hosted
    apt:
      distributions: [bookworm, trixie]
      components: [main, contrib]
      architectures: [amd64]
      signing_key_env: %[5]s
%[3]sosv: {enabled: false}
audit: {output: %%[2]q}
auth:
  anonymous_read: true
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [debs], scopes: [read, write, delete]}
    - {name: replica, sha256: %[2]s, repositories: [debs], scopes: [replicate]}
`

// aptDistsUpload publishes the test's packages to repo, the hosted apt
// repository of aptDistsConfig: hello 1.0 in bookworm and 2.0 in trixie,
// tool only in trixie's contrib, and common, one file, in both
// distributions.
func aptDistsUpload(t *testing.T, repo, token string) {
	t.Helper()
	for _, u := range []struct{ place, pkg, version, pool string }{
		{"dists/bookworm/main", "hello", "1.0", "pool/main/h/hello/hello_1.0_amd64.deb"},
		{"dists/trixie/main", "hello", "2.0", "pool/trixie/main/h/hello/hello_2.0_amd64.deb"},
		{"dists/trixie/contrib", "tool", "1.0", "pool/trixie/contrib/t/tool/tool_1.0_amd64.deb"},
		{"dists/bookworm/main", "common", "1.0", "pool/main/c/common/common_1.0_amd64.deb"},
		{"dists/trixie/main", "common", "1.0", "pool/trixie/main/c/common/common_1.0_amd64.deb"},
	} {
		file := u.pkg + "_" + u.version + "_amd64.deb"
		code, body := aptPut(t, repo+"/"+u.place+"/"+file, token, fakeupstream.MinimalDeb(t, u.pkg, u.version, "amd64"))
		if code != http.StatusCreated || !strings.Contains(body, `"path":"`+u.pool+`"`) {
			t.Fatalf("PUT %s/%s = %d, want 201 at %s: %s", u.place, file, code, u.pool, body)
		}
	}
}

// aptMachine is a machine of one distribution: a private apt root whose
// sources.list names dist of repo with both components. It is nil when
// apt-get is not on PATH (aptRunner).
type aptMachine struct {
	t    *testing.T
	run  func(dir string, extra ...string) (string, error)
	root string
}

func newAptMachine(t *testing.T, repo, keyring string, dists ...string) *aptMachine {
	t.Helper()
	sources := ""
	for _, d := range dists {
		sources += fmt.Sprintf("deb [arch=amd64 signed-by=%s] %s %s main contrib\n", keyring, repo, d)
	}
	run, root := aptRunnerRoot(t, sources)
	if run == nil {
		return nil
	}
	return &aptMachine{t: t, run: run, root: root}
}

// update runs apt-get update, which must report no warning or error.
func (m *aptMachine) update() string {
	m.t.Helper()
	out, err := m.run("", "-o", "Acquire::http::Proxy=false", "update")
	if err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
		m.t.Fatalf("apt-get update: %v\n%s", err, out)
	}
	return out
}

// aptNoHostHooks is an apt configuration file that drops the hooks the
// host's own apt configuration adds around an install (apt reads
// /etc/apt/apt.conf.d before its command line moves Dir to the private
// root): debconf's preconfiguration and the like would run against the
// host.
const aptNoHostHooks = `#clear DPkg::Pre-Install-Pkgs;
#clear DPkg::Pre-Invoke;
#clear DPkg::Post-Invoke;
#clear APT::Update::Pre-Invoke;
#clear APT::Update::Post-Invoke;
#clear APT::Update::Post-Invoke-Success;
`

// install installs pkgs with real apt-get and dpkg into the machine's
// private root (dpkg --root, as the test's user: nothing of the host's is
// touched) and returns apt's output and error.
func (m *aptMachine) install(pkgs ...string) (string, error) {
	m.t.Helper()
	for _, d := range []string{"var/lib/dpkg/updates", "var/lib/dpkg/info", "var/log/apt"} {
		if err := os.MkdirAll(filepath.Join(m.root, d), 0o750); err != nil {
			m.t.Fatal(err)
		}
	}
	conf := filepath.Join(m.root, "etc/apt/no-host-hooks.conf")
	if err := os.WriteFile(conf, []byte(aptNoHostHooks), 0o600); err != nil {
		m.t.Fatal(err)
	}
	return m.run("", append([]string{
		"-c", conf,
		"-o", "Acquire::http::Proxy=false",
		"-o", "DPkg::Options::=--root=" + m.root,
		"-o", "DPkg::Options::=--force-not-root",
		"-o", "DPkg::Options::=--force-script-chrootless",
		"-o", "Dpkg::Use-Pty=0",
		"install", "-y", "--no-install-recommends"}, pkgs...)...)
}

// installed returns the versions dpkg's status file of the machine
// records as installed, by package.
func (m *aptMachine) installed() map[string]string {
	m.t.Helper()
	b, err := os.ReadFile(filepath.Join(m.root, "var/lib/dpkg/status"))
	if err != nil {
		m.t.Fatal(err)
	}
	out := map[string]string{}
	for para := range strings.SplitSeq(string(b), "\n\n") {
		var pkg, version string
		ok := false
		for line := range strings.SplitSeq(para, "\n") {
			switch k, v, _ := strings.Cut(line, ": "); k {
			case "Package":
				pkg = v
			case "Version":
				version = v
			case "Status":
				ok = v == "install ok installed"
			}
		}
		if ok {
			out[pkg] = version
		}
	}
	return out
}

// wantInstalled installs pkgs and checks the machine then holds exactly
// want.
func (m *aptMachine) wantInstalled(want map[string]string, pkgs ...string) {
	m.t.Helper()
	out, err := m.install(pkgs...)
	if err != nil || strings.Contains(out, "E: ") {
		m.t.Fatalf("apt-get install %s: %v\n%s", strings.Join(pkgs, " "), err, out)
	}
	got := m.installed()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		m.t.Fatalf("installed %v, want %v; apt-get install said:\n%s", got, want, out)
	}
}

// aptKeyring saves the public key repo serves and returns its path.
func aptKeyring(t *testing.T, repo string) string {
	t.Helper()
	keyring := filepath.Join(t.TempDir(), "stowhouse.asc")
	if err := os.WriteFile(keyring, httpGet(t, repo+"/archive-key.asc", http.StatusOK), 0o600); err != nil {
		t.Fatal(err)
	}
	return keyring
}

// aptDistsInstall is the client half of the distributions tests: a
// machine of each distribution of repo updates and installs with real
// apt-get, and gets that distribution's packages and no other's.
func aptDistsInstall(t *testing.T, repo string) {
	t.Helper()
	keyring := aptKeyring(t, repo)
	bookworm := newAptMachine(t, repo, keyring, "bookworm")
	if bookworm == nil {
		return
	}
	bookworm.update()
	bookworm.wantInstalled(map[string]string{"hello": "1.0", "common": "1.0"}, "hello", "common")
	if out, err := bookworm.install("tool"); err == nil || !strings.Contains(out, "Unable to locate package tool") {
		t.Errorf("a bookworm machine found trixie's tool: %v\n%s", err, out)
	}
	trixie := newAptMachine(t, repo, keyring, "trixie")
	trixie.update()
	trixie.wantInstalled(map[string]string{"hello": "2.0", "common": "1.0", "tool": "1.0"}, "hello", "common", "tool")
	// A machine with both distributions sees both versions and takes
	// the one it asks for.
	both := newAptMachine(t, repo, keyring, "bookworm", "trixie")
	both.update()
	both.wantInstalled(map[string]string{"hello": "1.0"}, "hello=1.0")
	both.wantInstalled(map[string]string{"hello": "2.0", "tool": "1.0"}, "hello", "tool")
	t.Logf("apt-get installed from two distributions of %s", repo)
}

// TestAptHostedDistributions is the exit test of several distributions
// and components in one hosted apt repository (ADR 0054): packages are
// uploaded to two distributions and two components, one of them under one
// file name to both; each distribution serves a signed Release of its own
// listing both components; and real apt-get, on a machine of each
// distribution, installs that distribution's packages with dpkg.
func TestAptHostedDistributions(t *testing.T) {
	t.Parallel()
	key := testutil.NewPGPKey(t)
	const keyEnv = aptSigningKeyEnv + "_DISTS"
	setenv(t, keyEnv, string(key.SecretKey(t)))
	const publisher = "stw_e2e_apt_dists_publisher"
	n := boot(t, fmt.Sprintf(aptDistsConfig, auth.Hash(publisher), auth.Hash("stw_e2e_unused"), "", "", keyEnv), 60*time.Second)
	repo := n.url + "/repository/debs"

	aptDistsUpload(t, repo, publisher)
	// With several distributions an upload must name its own.
	if code, body := aptPut(t, repo+"/stray_1.0_amd64.deb", publisher, fakeupstream.MinimalDeb(t, "stray", "1.0", "amd64")); code != http.StatusBadRequest || !strings.Contains(body, "dists/<distribution>/<component>/") {
		t.Errorf("PUT without a distribution = %d, want 400 naming the upload path: %s", code, body)
	}
	if code, body := aptPut(t, repo+"/dists/sid/main/stray_1.0_amd64.deb", publisher, fakeupstream.MinimalDeb(t, "stray", "1.0", "amd64")); code != http.StatusBadRequest {
		t.Errorf("PUT to an unknown distribution = %d, want 400: %s", code, body)
	}
	for dist, want := range map[string][]string{
		"bookworm": {"Filename: pool/main/h/hello/hello_1.0_amd64.deb", "Filename: pool/main/c/common/common_1.0_amd64.deb"},
		"trixie":   {"Filename: pool/trixie/main/h/hello/hello_2.0_amd64.deb", "Filename: pool/trixie/main/c/common/common_1.0_amd64.deb"},
	} {
		release := string(httpGet(t, repo+"/dists/"+dist+"/Release", http.StatusOK))
		for _, field := range []string{"Suite: " + dist + "\n", "Components: main contrib\n", "Acquire-By-Hash: yes\n", " main/binary-amd64/Packages\n", " contrib/binary-amd64/Packages.gz\n"} {
			if !strings.Contains(release, field) {
				t.Errorf("%s: the Release lacks %q:\n%s", dist, field, release)
			}
		}
		packages := string(httpGet(t, repo+"/dists/"+dist+"/main/binary-amd64/Packages", http.StatusOK))
		for _, w := range want {
			if !strings.Contains(packages, w) {
				t.Errorf("%s main lacks %q:\n%s", dist, w, packages)
			}
		}
		if strings.Count(packages, "Package: ") != len(want) {
			t.Errorf("%s main lists other packages than its own:\n%s", dist, packages)
		}
	}
	if contrib := string(httpGet(t, repo+"/dists/bookworm/contrib/binary-amd64/Packages", http.StatusOK)); contrib != "" {
		t.Errorf("bookworm contrib is not empty:\n%s", contrib)
	}
	aptDistsInstall(t, repo)
}

// bootAptReplicas boots n replicas of one installation: nodes of the
// configuration cfg (its verbs are the blob directory, the audit log and
// the schema) on one Postgres schema, or one in-memory store, and one
// blob directory, each with an audit log of its own.
func bootAptReplicas(t *testing.T, cfg string, n int) []*node {
	t.Helper()
	dir := t.TempDir()
	schema := "e2e_" + randHex(6)
	dsn := os.Getenv(dsnEnv)
	var store *testutil.Store
	if dsn != "" {
		dropSchemaAtCleanup(t, dsn, schema)
	} else {
		store = testutil.NewStore()
	}
	nodes := make([]*node, n)
	for i := range nodes {
		cfgPath := filepath.Join(dir, fmt.Sprintf("replica%d.yaml", i))
		auditPath := filepath.Join(dir, fmt.Sprintf("audit%d.log", i))
		if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(cfg, filepath.Join(dir, "blobs"), auditPath, schema)), 0o600); err != nil {
			t.Fatal(err)
		}
		if store == nil {
			nodes[i] = bootBinary(t, cfgPath, dsn, freeAddr(t))
		} else {
			nodes[i] = bootInProcess(t, cfgPath, store, "127.0.0.1:0")
		}
		nodes[i].auditPath, nodes[i].cfgPath = auditPath, cfgPath
		waitReady(t, nodes[i], 60*time.Second)
	}
	return nodes
}

// TestAptHostedReplicasUpdateRacingPublish is the exit test of the
// indexes shared between replicas (ADR 0054): two replicas of one
// installation serve a hosted apt repository behind a balancer that sends
// every InRelease to the first and everything else to the second. A
// publish to each distribution lands after real apt-get read the
// InRelease files and before its first index request, through the second
// replica, which never built the indexes those InRelease files list. apt
// asks for them by hash, the second replica serves them from the shared
// store, and the update reports no hash mismatch; the next update then
// sees the published packages, which install.
func TestAptHostedReplicasUpdateRacingPublish(t *testing.T) {
	t.Parallel()
	key := testutil.NewPGPKey(t)
	const keyEnv = aptSigningKeyEnv + "_REPLICAS"
	setenv(t, keyEnv, string(key.SecretKey(t)))
	const publisher = "stw_e2e_apt_replicas_publisher"
	nodes := bootAptReplicas(t, fmt.Sprintf(aptDistsConfig, auth.Hash(publisher), auth.Hash("stw_e2e_unused"), "", "", keyEnv), 2)
	first, second := nodes[0], nodes[1]
	aptDistsUpload(t, first.url+"/repository/debs", publisher)

	var mu sync.Mutex
	var reqs []string
	published := false
	// The proxies log under mu, which the balancer's handler holds while
	// it serves a request.
	proxies := map[string]*httputil.ReverseProxy{}
	for name, n := range map[string]*node{"first": first, "second": second} {
		u, err := url.Parse(n.url)
		if err != nil {
			t.Fatal(err)
		}
		p := httputil.NewSingleHostReverseProxy(u)
		p.ModifyResponse = func(resp *http.Response) error {
			reqs = append(reqs, fmt.Sprintf("%s: %s %s -> %d", name, resp.Request.Method, resp.Request.URL.Path, resp.StatusCode))
			return nil
		}
		proxies[name] = p
	}
	lb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		name := "first"
		if !strings.HasSuffix(r.URL.Path, "/InRelease") {
			name = "second"
			if !published && strings.Contains(r.URL.Path, "/dists/") {
				published = true
				for _, dist := range []string{"bookworm", "trixie"} {
					code, body := aptPut(t, second.url+"/repository/debs/dists/"+dist+"/main/late_1.0_amd64.deb", publisher, fakeupstream.MinimalDeb(t, "late", "1.0", "amd64"))
					reqs = append(reqs, fmt.Sprintf("PUBLISH late to %s -> %d %s", dist, code, strings.TrimSpace(body)))
				}
			}
		}
		proxies[name].ServeHTTP(w, r)
	}))
	defer lb.Close()
	repo := lb.URL + "/repository/debs"
	m := newAptMachine(t, repo, aptKeyring(t, first.url+"/repository/debs"), "bookworm", "trixie")
	if m == nil {
		return
	}
	out := m.update()
	mu.Lock()
	log := strings.Join(reqs, "\n")
	mu.Unlock()
	if strings.Count(log, "PUBLISH late") != 2 || strings.Count(log, "-> 201") != 2 {
		t.Fatalf("the publishes racing the update did not both land:\n%s", log)
	}
	for _, dist := range []string{"bookworm", "trixie"} {
		if !strings.Contains(log, "second: GET /repository/debs/dists/"+dist+"/main/binary-amd64/by-hash/SHA256/") {
			t.Errorf("apt-get update did not fetch %s's index by hash from the second replica:\n%s", dist, log)
		}
	}
	if strings.Contains(log, "-> 404") || strings.Contains(log, "-> 5") {
		t.Errorf("a request of the update racing the publishes failed:\n%s\napt-get update said:\n%s", log, out)
	}
	// The update that raced the publishes holds the earlier indexes:
	// the next one sees the published package.
	if out, err := m.install("late"); err == nil {
		t.Errorf("the update that read the earlier InRelease installs the later package:\n%s", out)
	}
	m.update()
	m.wantInstalled(map[string]string{"late": "1.0", "hello": "2.0"}, "late", "hello")
	t.Logf("apt-get update across two replicas, racing a publish to each distribution:\n%s", log)
}

// aptReplTokenEnv holds the target's replicate token.
const aptReplTokenEnv = "STOWHOUSE_E2E_APT_REPLICA_TOKEN" //nolint:gosec // The name of a variable, not a credential.

// TestAptHostedDistributionsReplicated replicates a hosted apt repository
// of two distributions and two components (ADR 0045, ADR 0054): the
// target, configured with the same distributions, pulls the source's
// packages, serves each in the distribution and component it was uploaded
// to, and real apt-get installs from each of the target's distributions.
// A delete on the source leaves the target's distribution too.
func TestAptHostedDistributionsReplicated(t *testing.T) {
	t.Parallel()
	key := testutil.NewPGPKey(t)
	const keyEnv = aptSigningKeyEnv + "_REPL"
	setenv(t, keyEnv, string(key.SecretKey(t)))
	const publisher, replica = "stw_e2e_apt_repl_publisher", "stw_e2e_apt_repl_replica"
	setenv(t, aptReplTokenEnv, replica)
	src := boot(t, fmt.Sprintf(aptDistsConfig, auth.Hash(publisher), auth.Hash(replica), "", "replication: {source: true}\n", keyEnv), 60*time.Second)
	aptDistsUpload(t, src.url+"/repository/debs", publisher)

	pull := fmt.Sprintf("    replication: {source_url: %q, token_env: %s, interval: 200ms}\n", src.url, aptReplTokenEnv)
	tgt := boot(t, fmt.Sprintf(aptDistsConfig, auth.Hash("stw_e2e_unused_a"), auth.Hash("stw_e2e_unused_b"), pull, "", keyEnv), 60*time.Second)
	repo := tgt.url + "/repository/debs"
	packages := func(dist, component string) string {
		code, body, err := get(t.Context(), repo+"/dists/"+dist+"/"+component+"/binary-amd64/Packages")
		if err != nil || code != http.StatusOK {
			return ""
		}
		return body
	}
	eventually(t, "the packages replicated", tgt, func() bool {
		return strings.Count(packages("bookworm", "main"), "Package: ") == 2 && strings.Count(packages("trixie", "main"), "Package: ") == 2 &&
			strings.Count(packages("trixie", "contrib"), "Package: ") == 1
	})
	for place, want := range map[string]string{
		"bookworm main":  "Filename: pool/main/h/hello/hello_1.0_amd64.deb",
		"trixie main":    "Filename: pool/trixie/main/h/hello/hello_2.0_amd64.deb",
		"trixie contrib": "Filename: pool/trixie/contrib/t/tool/tool_1.0_amd64.deb",
	} {
		dist, component, _ := strings.Cut(place, " ")
		if got := packages(dist, component); !strings.Contains(got, want) {
			t.Errorf("the target's %s lacks %q:\n%s", place, want, got)
		}
	}
	if got := packages("bookworm", "contrib"); got != "" {
		t.Errorf("the target's bookworm contrib is not empty:\n%s", got)
	}
	aptDistsInstall(t, repo)

	// A delete on the source removes the package from the target's
	// distribution, and only from that one.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, src.url+"/repository/debs/pool/trixie/main/c/common/common_1.0_amd64.deb", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+publisher)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE on the source = %d", resp.StatusCode)
	}
	eventually(t, "the delete replicated", tgt, func() bool { return strings.Count(packages("trixie", "main"), "Package: ") == 1 })
	if got := packages("bookworm", "main"); !strings.Contains(got, "Package: common") {
		t.Errorf("the delete in trixie removed bookworm's common on the target:\n%s", got)
	}
}

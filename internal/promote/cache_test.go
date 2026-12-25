package promote_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	cacheSigningKeyEnv = "STOWHOUSE_PROMOTE_CACHE_TEST_SIGNING_KEY"
	tokenReader        = "stw_promote_cache_test_reader_0123456789abcdefgh" //nolint:gosec // Test token.
	tokenOwned         = "stw_promote_cache_test_owned_0123456789abcdefghi" //nolint:gosec // Test token.
)

// cacheEnv is a whole server whose proxies have fake upstreams: for each
// format a proxy, a "strict" proxy over the same upstream whose min-age
// rule refuses what is younger than a week, a read-only hosted prod and a
// hosted "aged" repository with the same rule.
type cacheEnv struct {
	url string
	srv *server.Server
	// owner is the user who owns the robot token tokenOwned, ada-laptop.
	owner int64
	store *testutil.Store
	npm   *fakeupstream.NPM
	pypi  *fakeupstream.PyPI
	maven *fakeupstream.Maven
	apt   *fakeupstream.Apt
	rpm   *fakeupstream.RPM
	oci   *fakeupstream.OCI
	helm  *fakeupstream.Helm
	conda *fakeupstream.Conda
	gems  *fakeupstream.RubyGems
	tf    *fakeupstream.Terraform
	php   *fakeupstream.Composer
	ans   *fakeupstream.Galaxy
	cran  *fakeupstream.CRAN
	hex   *fakeupstream.Hex
	cpp   *fakeupstream.Conan
	apk   *fakeupstream.APK
	nuget *fakeupstream.NuGet
	// mavenKey is what rule signed of the hosted repository maven-signed
	// trusts for org.example.
	mavenKey *testutil.PGPKey
}

func newCacheEnv(t *testing.T) *cacheEnv {
	t.Helper()
	key := testutil.NewPGPKey(t)
	t.Setenv(cacheSigningKeyEnv, string(key.SecretKey(t)))
	e := &cacheEnv{store: testutil.NewStore(), npm: fakeupstream.NewNPM(t), pypi: fakeupstream.NewPyPI(t), maven: fakeupstream.NewMaven(t),
		apt: fakeupstream.NewApt(t, fakeupstream.AptOptions{}), rpm: fakeupstream.NewRPM(t, fakeupstream.RPMOptions{}), oci: fakeupstream.NewOCI(t), helm: fakeupstream.NewHelm(t),
		nuget: fakeupstream.NewNuGet(t), conda: fakeupstream.NewConda(t), gems: fakeupstream.NewRubyGems(t), tf: fakeupstream.NewTerraform(t), php: fakeupstream.NewComposer(t), ans: fakeupstream.NewGalaxy(t), cran: fakeupstream.NewCRAN(t), hex: fakeupstream.NewHex(t), cpp: fakeupstream.NewConan(t), apk: fakeupstream.NewAPK(t), mavenKey: key}
	t.Setenv(cacheAPKKeyEnv, fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	ada, err := e.store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: "ada", PasswordHash: "x",
		Role: meta.UserRoleAdmin, CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	e.owner = ada.ID
	if _, err := e.store.CreateRobotToken(t.Context(), meta.RobotToken{Name: "ada-laptop", SHA256: auth.Hash(tokenOwned), Repositories: []string{"*"},
		Scopes: []string{"read", "write", "delete"}, CreatedAt: time.Now(), CreatedBy: "local:ada", OwnerUserID: ada.ID}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyring := func(name string, k *testutil.PGPKey) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, k.PublicKey(t), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	aptKeys, rpmKeys := keyring("apt.gpg", e.apt.Key), keyring("rpm.gpg", e.rpm.Key)
	var repos strings.Builder
	for _, r := range []struct{ format, url, proxy, hosted string }{
		{"npm", e.npm.URL, "", ""},
		{"pypi", e.pypi.URL, "", ""},
		{"maven", e.maven.URL, "", ""},
		{"apt", e.apt.URL, fmt.Sprintf(", apt: {keyring_files: [%q], distributions: [stable]}", aptKeys),
			", apt: {distributions: [stable], architectures: [amd64], signing_key_env: " + cacheSigningKeyEnv + "}"},
		{"rpm", e.rpm.URL, fmt.Sprintf(", rpm: {keyring_files: [%q]}", rpmKeys), ", rpm: {signing_key_env: " + cacheSigningKeyEnv + "}"},
		{"oci", e.oci.URL, "", ""},
		{"helm", e.helm.URL, "", ""},
		{"conda", e.conda.URL, "", ""},
		{"rubygems", e.gems.URL, "", ""},
		{"terraform", e.tf.URL, "", ""},
		{"composer", e.php.URL, "", ""},
		{"ansible", e.ans.URL, "", ""},
		{"cran", e.cran.URL, "", ""},
		{"hex", e.hex.URL, fmt.Sprintf(", hex: {keys: [%q], signing_key_env: %s}", e.hex.PublicKey(t), cacheAPKKeyEnv), ", hex: {signing_key_env: " + cacheAPKKeyEnv + "}"},
		{"conan", e.cpp.URL, "", ""},
		{"apk", e.apk.URL, fmt.Sprintf(", apk: {keys: [%q], signing_key_env: %s}", e.apk.Key.PublicKey(t), cacheAPKKeyEnv), ", apk: {signing_key_env: " + cacheAPKKeyEnv + "}"},
		{"nuget", e.nuget.URL, "", ""},
	} {
		up := fmt.Sprintf("upstream: {url: %q, metadata_ttl: 0s}", r.url)
		fmt.Fprintf(&repos, "  - {name: %[1]s-proxy, format: %[1]s, type: proxy, %[2]s%[3]s}\n", r.format, up, r.proxy)
		fmt.Fprintf(&repos, "  - {name: %[1]s-strict, format: %[1]s, type: proxy, policy: [week], %[2]s%[3]s}\n", r.format, up, r.proxy)
		fmt.Fprintf(&repos, "  - {name: %[1]s-prod, format: %[1]s, type: hosted, hosted: {deployment: read_only}%[2]s}\n", r.format, r.hosted)
		if r.format != "apt" {
			// A hosted apt repository records no publish time to judge.
			fmt.Fprintf(&repos, "  - {name: %[1]s-aged, format: %[1]s, type: hosted, policy: [week]%[2]s}\n", r.format, r.hosted)
		}
	}
	fmt.Fprintf(&repos, "  - {name: maven-mixed, format: maven, type: proxy, upstream: {url: %q, metadata_ttl: 0s}, maven: {version_policy: mixed}}\n", e.maven.URL)
	repos.WriteString("  - {name: maven-signed, format: maven, type: hosted, hosted: {deployment: read_only}, policy: [signed]}\n")
	ts := httptest.NewUnstartedServer(nil)
	e.url = "http://" + ts.Listener.Addr().String()
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %q}
storage:
  blob: {type: fs, fs: {path: %q}}
  metadata:
    type: postgres
    postgres: {dsn_env: STOWHOUSE_PROMOTE_TEST_DSN, schema: public}
audit: {output: stderr}
osv: {enabled: false}
auth:
  tokens:
    - {name: ci, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: reader, sha256: %s, repositories: [npm-prod], scopes: [read, write]}
policy:
  rules:
    - {name: week, type: min-age, min_age: 7d}
    - name: signed
      type: signature
      on_error: fail-closed
      signature: {pgp: {trusted_keys: [{groups: [org.example], keys: [%q]}]}}
repositories:
%s`, e.url, filepath.Join(dir, "blobs"), auth.Hash(tokenCI), auth.Hash(tokenReader), key.ArmoredPublicKey(t), repos.String())
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(t.Context(), server.Options{
		Config: cfg, Version: "test", AuditOutput: io.Discard,
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return e.store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close(context.Background())
	})
	return e
}

// get reads target with the CI token.
func (e *cacheEnv) get(t *testing.T, target string, hdr ...string) (int, []byte) {
	t.Helper()
	if strings.HasPrefix(target, "/") {
		target = e.url + target
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tokenCI)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, b
}

// mustGet is get for a 200.
func (e *cacheEnv) mustGet(t *testing.T, target string, hdr ...string) []byte {
	t.Helper()
	status, b := e.get(t, target, hdr...)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d %s", target, status, b)
	}
	return b
}

// promotion is a promotions API answer.
type promotion struct {
	status int
	body   string
	// The fields of a 201 and of a refusal.
	Files []struct {
		Path, SHA256 string
		Size         int64
	}
	DistTags                   []string `json:"dist_tags"`
	Error, Rule, Reason, Stage string
	PromotedBy                 string `json:"promoted_by"`
}

func (e *cacheEnv) promoteAs(t *testing.T, token, from, to, pkg, version, extra string) promotion {
	t.Helper()
	body := fmt.Sprintf(`{"from":%q,"to":%q,"package":%q,"version":%q%s}`, from, to, pkg, version, extra)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+promote.Path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	p := promotion{status: res.StatusCode, body: string(b)}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("promotion answer %d %s: %v", res.StatusCode, b, err)
	}
	return p
}

func (e *cacheEnv) promote(t *testing.T, from, to, pkg, version string) promotion {
	t.Helper()
	p := e.promoteAs(t, tokenCI, from, to, pkg, version, "")
	if p.status == http.StatusCreated && !strings.HasPrefix(to, "oci-") {
		// What was promoted is found by search in the target.
		left, err := e.store.ListUnindexedHosted(t.Context(), to, "", 0)
		if err != nil || len(left) != 0 {
			t.Errorf("not in the search index of %s: %v, %v", to, left, err)
		}
	}
	return p
}

// promoted fails the test unless p is a 201 of the files at paths.
func promoted(t *testing.T, p promotion, paths ...string) {
	t.Helper()
	var got []string
	for _, f := range p.Files {
		got = append(got, f.Path)
	}
	if p.status != http.StatusCreated || !slices.Equal(got, paths) {
		t.Fatalf("promotion = %d %s, want 201 with the files %v", p.status, p.body, paths)
	}
}

// refusedBy fails the test unless p is the 422 of rule week of repo at
// stage.
func refusedBy(t *testing.T, p promotion, repo, stage string) {
	t.Helper()
	if p.status != http.StatusUnprocessableEntity || p.Rule != "week" || p.Stage != stage || !strings.Contains(p.Error, "repository "+repo) {
		t.Fatalf("promotion = %d %s, want a 422 by rule week of %s at the %s stage", p.status, p.body, repo, stage)
	}
}

// notCached fails the test unless p is the 404 of a version the proxy
// has not cached.
func notCached(t *testing.T, p promotion) {
	t.Helper()
	if p.status != http.StatusNotFound || !strings.Contains(p.Error, "only what was pulled through it can be promoted") {
		t.Fatalf("promotion = %d %s, want the 404 of a version that is not cached", p.status, p.body)
	}
}

// seed copies the artifact index entries of c from repository from to
// repository to: a version to cached before its rules came to refuse it.
func (e *cacheEnv) seed(t *testing.T, from, to string, c coord.Coordinates) {
	t.Helper()
	rows, err := e.store.ListVersionArtifacts(t.Context(), from, c)
	if err != nil || len(rows) == 0 {
		t.Fatalf("artifacts of %s in %s = %v, %v", c, from, rows, err)
	}
	for _, a := range rows {
		a.Repo, a.Pin = to, testutil.PinBlob(t, e.store, a.Digest)
		if err := e.store.PutArtifact(t.Context(), a); err != nil {
			t.Fatal(err)
		}
	}
}

var (
	monthAgo = time.Now().Add(-30 * 24 * time.Hour)
	hourAgo  = time.Now().Add(-time.Hour)
)

// TestPromoteCacheNPM promotes npm versions out of a proxy's cache: only
// what was pulled, with the manifest, the publish time and (on request)
// the dist-tags the proxy serves, and never what the proxy's own rules
// refuse.
func TestPromoteCacheNPM(t *testing.T) {
	e := newCacheEnv(t)
	e.npm.Add(t, "left", "1.0.0", map[string]string{"dep": "^1"}, monthAgo)
	e.npm.Add(t, "left", "2.0.0", nil, hourAgo)

	// Nothing was pulled yet: promotion fetches nothing.
	notCached(t, e.promote(t, "npm-proxy", "npm-prod", "left", "1.0.0"))
	if n := len(e.npm.Requests()); n != 0 {
		t.Errorf("a promotion of a version that is not cached asked the upstream %d times: %v", n, e.npm.Requests())
	}

	tgz := e.mustGet(t, "/repository/npm-proxy/left/-/left-1.0.0.tgz")
	promoted(t, e.promote(t, "npm-proxy", "npm-prod", "left", "1.0.0"), "left/-/left-1.0.0.tgz")
	if got := e.mustGet(t, "/repository/npm-prod/left/-/left-1.0.0.tgz"); string(got) != string(tgz) {
		t.Error("prod serves other bytes than the proxy did")
	}
	var doc struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dependencies map[string]string
			Dist         struct{ Integrity, Shasum, Tarball string }
		}
		Time map[string]time.Time
	}
	packument := func(repo string) {
		t.Helper()
		doc.DistTags, doc.Versions, doc.Time = nil, nil, nil
		if err := json.Unmarshal(e.mustGet(t, "/repository/"+repo+"/left"), &doc); err != nil {
			t.Fatal(err)
		}
	}
	packument("npm-prod")
	v := doc.Versions["1.0.0"]
	if len(doc.Versions) != 1 || v.Dependencies["dep"] != "^1" || !strings.HasPrefix(v.Dist.Integrity, "sha512-") || len(v.Dist.Shasum) != 40 ||
		!strings.Contains(v.Dist.Tarball, "/repository/npm-prod/left/-/left-1.0.0.tgz") {
		t.Errorf("prod's packument = %+v", doc)
	}
	// The version keeps its upstream publish time, not the time it was
	// cached or promoted.
	if got := doc.Time["1.0.0"]; got.Sub(monthAgo).Abs() > time.Second {
		t.Errorf("published = %s, want the upstream's %s", got, monthAgo)
	}

	// Dist-tags are copied on request: latest names 2.0.0 upstream.
	e.mustGet(t, "/repository/npm-proxy/left/-/left-2.0.0.tgz")
	p := e.promoteAs(t, tokenCI, "npm-proxy", "npm-prod", "left", "2.0.0", `,"dist_tags":true`)
	promoted(t, p, "left/-/left-2.0.0.tgz")
	if !slices.Equal(p.DistTags, []string{"latest"}) {
		t.Errorf("dist_tags = %v, want [latest]", p.DistTags)
	}
	packument("npm-prod")
	if doc.DistTags["latest"] != "2.0.0" || len(doc.Versions) != 2 {
		t.Errorf("prod's dist-tags = %v", doc.DistTags)
	}

	// The target's rules judge the upstream's publish time: the month-old
	// version passes a week's min-age though it was cached now.
	promoted(t, e.promote(t, "npm-proxy", "npm-aged", "left", "1.0.0"), "left/-/left-1.0.0.tgz")
	refusedBy(t, e.promote(t, "npm-proxy", "npm-aged", "left", "2.0.0"), "npm-aged", "promote")

	// A version in a proxy's cache that the proxy's own rules refuse now
	// is not promoted: the proxy would not serve it either.
	c := coord.Coordinates{Ecosystem: "npm", Name: "left", Version: "2.0.0"}
	e.seed(t, "npm-proxy", "npm-strict", c)
	if status, _ := e.get(t, "/repository/npm-strict/left/-/left-2.0.0.tgz"); status != http.StatusForbidden {
		t.Fatalf("the strict proxy serves the young version: %d", status)
	}
	refusedBy(t, e.promote(t, "npm-strict", "npm-prod", "left", "2.0.0"), "npm-strict", "artifact")
	// What its rules allow, it hands on.
	e.seed(t, "npm-proxy", "npm-strict", coord.Coordinates{Ecosystem: "npm", Name: "left", Version: "1.0.0"})
	if p := e.promote(t, "npm-strict", "npm-prod", "left", "1.0.0"); p.status != http.StatusConflict || !strings.Contains(p.Error, "already holds") {
		t.Errorf("a second promotion into a repository that does not redeploy = %d %s", p.status, p.body)
	}

	// A cache is never moved out of, and the caller needs read on the
	// proxy.
	if p := e.promoteAs(t, tokenCI, "npm-proxy", "npm-aged", "left", "1.0.0", `,"move":true`); p.status != http.StatusBadRequest || !strings.Contains(p.Error, "cannot be a move") {
		t.Errorf("move out of a proxy = %d %s", p.status, p.body)
	}
	if p := e.promoteAs(t, tokenReader, "npm-proxy", "npm-prod", "left", "1.0.0", ""); p.status != http.StatusForbidden {
		t.Errorf("a token that may not read the proxy = %d %s", p.status, p.body)
	}
	// A version the upstream does not have.
	notCached(t, e.promote(t, "npm-proxy", "npm-prod", "left", "9.9.9"))
}

// strictRefuses seeds the strict proxy's cache with the version c that
// repository proxy cached and checks that a promotion out of it is
// refused by the strict proxy's own rule, as a pull through it is.
func (e *cacheEnv) strictRefuses(t *testing.T, format, pkg, version string, c coord.Coordinates) {
	t.Helper()
	e.seed(t, format+"-proxy", format+"-strict", c)
	refusedBy(t, e.promote(t, format+"-strict", format+"-prod", pkg, version), format+"-strict", "artifact")
}

// TestPromoteCachePyPI promotes a PyPI release out of a proxy's cache:
// the files of it that were pulled.
func TestPromoteCachePyPI(t *testing.T) {
	e := newCacheEnv(t)
	e.pypi.Add(t, "Demo.Pkg", "1.0.0", []string{"requests"}, monthAgo)
	e.pypi.Add(t, "Demo.Pkg", "2.0", nil, hourAgo)
	const old, young = "demo_pkg-1.0.0-py3-none-any.whl", "demo_pkg-2.0-py3-none-any.whl"

	notCached(t, e.promote(t, "pypi-proxy", "pypi-prod", "demo-pkg", "1.0.0"))
	whl := e.mustGet(t, "/repository/pypi-proxy/files/demo-pkg/1.0.0/"+old)
	// The request spells the name and the version as a client may; the
	// release is stored under its canonical key.
	promoted(t, e.promote(t, "pypi-proxy", "pypi-prod", "Demo_Pkg", "1.0"), "demo-pkg/1.0.0/"+old)
	if got := e.mustGet(t, "/repository/pypi-prod/files/demo-pkg/1.0.0/"+old); string(got) != string(whl) {
		t.Error("prod serves other bytes than the proxy did")
	}
	page := string(e.mustGet(t, "/repository/pypi-prod/simple/demo-pkg/", "Accept", "application/vnd.pypi.simple.v1+json"))
	if !strings.Contains(page, old) || strings.Contains(page, young) {
		t.Errorf("prod's project page = %s", page)
	}

	// The young release: the target's min-age judges its upload time, and
	// the strict proxy's rule refuses it out of its cache.
	e.mustGet(t, "/repository/pypi-proxy/files/demo-pkg/2.0/"+young)
	refusedBy(t, e.promote(t, "pypi-proxy", "pypi-aged", "demo-pkg", "2.0"), "pypi-aged", "promote")
	promoted(t, e.promote(t, "pypi-proxy", "pypi-aged", "demo-pkg", "1.0.0"), "demo-pkg/1.0.0/"+old)
	e.strictRefuses(t, "pypi", "demo-pkg", "2.0", coord.Coordinates{Ecosystem: "pypi", Name: "demo-pkg", Version: "2.0"})
}

// TestPromoteCacheMaven promotes a Maven release out of a proxy's cache:
// the files of it that were pulled.
func TestPromoteCacheMaven(t *testing.T) {
	e := newCacheEnv(t)
	e.maven.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "1.0", Published: monthAgo})
	e.maven.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "2.0", Published: hourAgo})
	jar, pom := fakeupstream.MavenFile("org.example", "lib", "1.0", ".jar"), fakeupstream.MavenFile("org.example", "lib", "1.0", ".pom")

	notCached(t, e.promote(t, "maven-proxy", "maven-prod", "org.example:lib", "1.0"))
	body := e.mustGet(t, "/repository/maven-proxy/"+jar)
	e.mustGet(t, "/repository/maven-proxy/"+pom)
	promoted(t, e.promote(t, "maven-proxy", "maven-prod", "org.example:lib", "1.0"), jar, pom)
	if got := e.mustGet(t, "/repository/maven-prod/"+jar); string(got) != string(body) {
		t.Error("prod serves other bytes than the proxy did")
	}
	md := string(e.mustGet(t, "/repository/maven-prod/org/example/lib/maven-metadata.xml"))
	if !strings.Contains(md, "<version>1.0</version>") || strings.Contains(md, "2.0") {
		t.Errorf("prod's maven-metadata.xml = %s", md)
	}

	young := fakeupstream.MavenFile("org.example", "lib", "2.0", ".pom")
	e.mustGet(t, "/repository/maven-proxy/"+young)
	refusedBy(t, e.promote(t, "maven-proxy", "maven-aged", "org.example:lib", "2.0"), "maven-aged", "promote")
	promoted(t, e.promote(t, "maven-proxy", "maven-aged", "org.example:lib", "1.0"), jar, pom)
	e.strictRefuses(t, "maven", "org.example:lib", "2.0", coord.Coordinates{Ecosystem: "maven", Name: "org.example:lib", Version: "2.0"})
	if p := e.promote(t, "maven-proxy", "maven-prod", "org.example:lib", "3.0-SNAPSHOT"); p.status != http.StatusBadRequest {
		t.Errorf("a SNAPSHOT out of a cache = %d %s", p.status, p.body)
	}

	// Nor is a cached build of one, under the version it is indexed as;
	// a release out of the same proxy is.
	build := e.maven.AddSnapshot(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "3.0-SNAPSHOT", Published: monthAgo}, 1)
	e.mustGet(t, "/repository/maven-mixed/org/example/lib/3.0-SNAPSHOT/lib-3.0-SNAPSHOT.jar")
	if p := e.promote(t, "maven-mixed", "maven-prod", "org.example:lib", build); p.status != http.StatusBadRequest || !strings.Contains(p.Error, "3.0-SNAPSHOT") {
		t.Errorf("a SNAPSHOT's build out of a cache = %d %s", p.status, p.body)
	}
	e.mustGet(t, "/repository/maven-mixed/"+young)
	promoted(t, e.promote(t, "maven-mixed", "maven-prod", "org.example:lib", "2.0"), young)
}

// TestPromoteMavenSigned promotes into a repository that requires OpenPGP
// signatures: a version goes with the signature of each of its files, and
// not without one of them.
func TestPromoteMavenSigned(t *testing.T) {
	e := newCacheEnv(t)
	e.maven.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "1.0", Published: monthAgo})
	jar, pom := fakeupstream.MavenFile("org.example", "lib", "1.0", ".jar"), fakeupstream.MavenFile("org.example", "lib", "1.0", ".pom")
	promote := func() promotion { return e.promote(t, "maven-proxy", "maven-signed", "org.example:lib", "1.0") }
	refused := func(p promotion, reason string) {
		t.Helper()
		if p.status != http.StatusUnprocessableEntity || p.Rule != "signed" || p.Stage != "promote" || !strings.Contains(p.Reason, reason) {
			t.Fatalf("promotion = %d %s, want a 422 by rule signed with %q", p.status, p.body, reason)
		}
	}
	for _, f := range []string{jar, pom} {
		body := e.mustGet(t, "/repository/maven-proxy/"+f)
		refused(promote(), "no OpenPGP signature")
		e.maven.SetFile(f+".asc", e.mavenKey.DetachSign(t, body, true), monthAgo)
		e.mustGet(t, "/repository/maven-proxy/"+f+".asc")
	}
	promoted(t, promote(), jar, jar+".asc", pom, pom+".asc")
	e.mustGet(t, "/repository/maven-signed/"+jar)

	// A signature that is not good for its file.
	e.maven.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "2.0", Published: monthAgo})
	bad := fakeupstream.MavenFile("org.example", "lib", "2.0", ".jar")
	e.maven.SetFile(bad+".asc", e.mavenKey.DetachSign(t, []byte("other"), true), monthAgo)
	e.mustGet(t, "/repository/maven-proxy/"+bad)
	e.mustGet(t, "/repository/maven-proxy/"+bad+".asc")
	refused(e.promote(t, "maven-proxy", "maven-signed", "org.example:lib", "2.0"), "is not good")
}

// TestPromoteCacheApt promotes a Debian package out of a proxy's cache
// into the pool of a hosted repository, for the architectures it
// indexes.
func TestPromoteCacheApt(t *testing.T) {
	e := newCacheEnv(t)
	for _, arch := range []string{"amd64", "arm64"} {
		e.apt.Add(t, "stable", "main", "hello", "1:2.10-3", arch, nil)
		e.apt.Add(t, "stable", "main", "arm-only", "1.0", arch, nil)
	}
	e.apt.Publish(t)
	amd, arm := fakeupstream.DebPath("main", "hello", "1:2.10-3", "amd64"), fakeupstream.DebPath("main", "hello", "1:2.10-3", "arm64")

	notCached(t, e.promote(t, "apt-proxy", "apt-prod", "hello", "1:2.10-3"))
	deb := e.mustGet(t, "/repository/apt-proxy/"+amd)
	e.mustGet(t, "/repository/apt-proxy/"+arm)
	// Both architectures are cached; prod indexes amd64 only.
	promoted(t, e.promote(t, "apt-proxy", "apt-prod", "hello", "1:2.10-3"), amd)
	if got := e.mustGet(t, "/repository/apt-prod/"+amd); string(got) != string(deb) {
		t.Error("prod serves other bytes than the proxy did")
	}
	index := string(e.mustGet(t, "/repository/apt-prod/dists/stable/main/binary-amd64/Packages"))
	if !strings.Contains(index, "Package: hello\n") || !strings.Contains(index, "Version: 1:2.10-3\n") || !strings.Contains(index, "Filename: "+amd+"\n") {
		t.Errorf("prod's Packages = %s", index)
	}

	e.mustGet(t, "/repository/apt-proxy/"+fakeupstream.DebPath("main", "arm-only", "1.0", "arm64"))
	if p := e.promote(t, "apt-proxy", "apt-prod", "arm-only", "1.0"); p.status != http.StatusBadRequest || !strings.Contains(p.Error, "arm64") {
		t.Errorf("a package cached for an architecture prod does not index = %d %s", p.status, p.body)
	}
	// The strict proxy first sees the version now, and its min-age counts
	// from then.
	e.strictRefuses(t, "apt", "hello", "1:2.10-3", coord.Coordinates{Ecosystem: "apt", Name: "hello", Version: "1:2.10-3"})
}

// TestPromoteCacheRPM promotes an rpm out of a proxy's cache.
func TestPromoteCacheRPM(t *testing.T) {
	e := newCacheEnv(t)
	for _, p := range []struct {
		version string
		at      time.Time
	}{{"1.0", monthAgo}, {"2.0", hourAgo}} {
		e.rpm.Add(fakeupstream.RPMPackage{Name: "hello", Version: p.version, Release: "1", Arch: "x86_64", Published: p.at, License: "MIT",
			Body: fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "hello", Version: p.version, Release: "1", Arch: "x86_64", Epoch: -1})})
	}
	e.rpm.Publish(t)
	old, young := fakeupstream.RPMPath("hello", "1.0", "1", "x86_64"), fakeupstream.RPMPath("hello", "2.0", "1", "x86_64")

	notCached(t, e.promote(t, "rpm-proxy", "rpm-prod", "hello", "1.0-1.x86_64"))
	body := e.mustGet(t, "/repository/rpm-proxy/"+old)
	promoted(t, e.promote(t, "rpm-proxy", "rpm-prod", "hello", "0:1.0-1.x86_64"), old)
	if got := e.mustGet(t, "/repository/rpm-prod/"+old); string(got) != string(body) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if status, b := e.get(t, "/repository/rpm-prod/repodata/repomd.xml"); status != http.StatusOK || !strings.Contains(string(b), "primary") {
		t.Errorf("prod's repomd.xml = %d %s", status, b)
	}

	e.mustGet(t, "/repository/rpm-proxy/"+young)
	refusedBy(t, e.promote(t, "rpm-proxy", "rpm-aged", "hello", "2.0-1.x86_64"), "rpm-aged", "promote")
	promoted(t, e.promote(t, "rpm-proxy", "rpm-aged", "hello", "1.0-1.x86_64"), old)
	e.strictRefuses(t, "rpm", "hello", "2.0-1.x86_64", coord.Coordinates{Ecosystem: "rpm", Name: "hello", Version: "2.0-1.x86_64"})
}

const cacheAPKKeyEnv = "STOWHOUSE_PROMOTE_TEST_APK_KEY"

// TestPromoteCacheAPK promotes a package out of a proxy's cache: the
// directory of Alpine's it came from is not in the hosted repository's path,
// and another build of the version from another directory is refused.
func TestPromoteCacheAPK(t *testing.T) {
	e := newCacheEnv(t)
	web := fakeupstream.APKPackage{Name: "web", Version: "1.0-r0", Arch: "x86_64", License: "MIT"}
	e.apk.Add("v3.22/main/x86_64", web)
	const path = "x86_64/web-1.0-r0.apk"

	notCached(t, e.promote(t, "apk-proxy", "apk-prod", "web", "1.0-r0.x86_64"))
	body := e.mustGet(t, "/repository/apk-proxy/v3.22/main/"+path)
	promoted(t, e.promote(t, "apk-proxy", "apk-prod", "web", "1.0-r0.x86_64"), path)
	if got := e.mustGet(t, "/repository/apk-prod/"+path); string(got) != string(body) {
		t.Error("prod serves other bytes than the proxy did")
	}
	e.mustGet(t, "/repository/apk-prod/x86_64/APKINDEX.tar.gz")

	// Two builds of one version, of which the target has one path for.
	api := fakeupstream.APKPackage{Name: "api", Version: "1.0-r0", Arch: "x86_64"}
	e.apk.Add("v3.21/main/x86_64", api)
	api.Info = "commit = 1234\n"
	e.apk.Add("v3.22/main/x86_64", api)
	e.mustGet(t, "/repository/apk-proxy/v3.21/main/x86_64/api-1.0-r0.apk")
	e.mustGet(t, "/repository/apk-proxy/v3.22/main/x86_64/api-1.0-r0.apk")
	if r := e.promote(t, "apk-proxy", "apk-prod", "api", "1.0-r0.x86_64"); r.status == http.StatusOK || r.status == http.StatusCreated {
		t.Errorf("one of two builds was promoted: %+v", r)
	}

	refusedBy(t, e.promote(t, "apk-proxy", "apk-aged", "web", "1.0-r0.x86_64"), "apk-aged", "promote")
	e.strictRefuses(t, "apk", "web", "1.0-r0.x86_64", coord.Coordinates{Ecosystem: "apk", Name: "web", Version: "1.0-r0.x86_64"})
}

// TestPromoteCacheHelm promotes a chart out of a proxy's cache, with its
// provenance file when that was pulled too.
func TestPromoteCacheHelm(t *testing.T) {
	e := newCacheEnv(t)
	chart := e.helm.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	e.helm.SetFile("/charts/web-1.0.0.tgz.prov", []byte("signed"))
	e.helm.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "2.0.0"})
	const path = "charts/web/web-1.0.0.tgz"

	notCached(t, e.promote(t, "helm-proxy", "helm-prod", "web", "1.0.0"))
	e.mustGet(t, "/repository/helm-proxy/"+path+".prov")
	notCached(t, e.promote(t, "helm-proxy", "helm-prod", "web", "1.0.0")) // the chart itself was not pulled
	e.mustGet(t, "/repository/helm-proxy/"+path)
	promoted(t, e.promote(t, "helm-proxy", "helm-prod", "web", "1.0.0"), path, path+".prov")
	if got := e.mustGet(t, "/repository/helm-prod/"+path); string(got) != string(chart) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if index := string(e.mustGet(t, "/repository/helm-prod/index.yaml")); !strings.Contains(index, `"description":"The web chart"`) || strings.Contains(index, "2.0.0") {
		t.Errorf("prod's index = %s", index)
	}
	e.mustGet(t, "/repository/helm-proxy/charts/web/web-2.0.0.tgz")
	promoted(t, e.promote(t, "helm-proxy", "helm-prod", "web", "2.0.0"), "charts/web/web-2.0.0.tgz")
	// The age counts from the pull, not from the index's "created".
	refusedBy(t, e.promote(t, "helm-proxy", "helm-aged", "web", "1.0.0"), "helm-aged", "promote")
	e.strictRefuses(t, "helm", "web", "1.0.0", coord.Coordinates{Ecosystem: "helm", Name: "web", Version: "1.0.0"})
}

// TestPromoteCacheConda promotes a build out of a proxy's cache: the files
// of it that were pulled, stored as an upload of them.
func TestPromoteCacheConda(t *testing.T) {
	e := newCacheEnv(t)
	pkg := fakeupstream.CondaPackage{Name: "web", Version: "1.0", Build: "py310_0", Subdir: "linux-64", Record: map[string]any{"depends": []string{"patched"}}}
	file := e.conda.Add(t, pkg)
	pkg.Build = "py311_0"
	e.conda.Add(t, pkg)
	e.conda.AddOld(nil)
	other := fakeupstream.CondaPackage{Name: "old-tool", Version: "1.0", Build: "0", Subdir: "noarch"}
	e.conda.Add(t, other)
	const path, ver = "linux-64/web-1.0-py310_0.conda", "1.0-py310_0.linux-64"

	notCached(t, e.promote(t, "conda-proxy", "conda-prod", "web", ver))
	e.mustGet(t, "/repository/conda-proxy/"+path)
	promoted(t, e.promote(t, "conda-proxy", "conda-prod", "web", ver), path)
	if got := e.mustGet(t, "/repository/conda-prod/"+path); string(got) != string(file) {
		t.Error("prod serves other bytes than the proxy did")
	}
	// The record is the package's own: a channel's patches stay with it.
	if index := string(e.mustGet(t, "/repository/conda-prod/linux-64/repodata.json")); !strings.Contains(index, `"depends":[]`) || strings.Contains(index, "py311") {
		t.Errorf("prod's index = %s", index)
	}
	notCached(t, e.promote(t, "conda-proxy", "conda-prod", "web", "1.0-py311_0.linux-64"))
	// Two files that do not say the same: the .conda alone.
	e.mustGet(t, "/repository/conda-proxy/noarch/old-tool-1.0-0.tar.bz2")
	e.mustGet(t, "/repository/conda-proxy/noarch/old-tool-1.0-0.conda")
	promoted(t, e.promote(t, "conda-proxy", "conda-prod", "old-tool", "1.0-0.noarch"), "noarch/old-tool-1.0-0.conda")

	refusedBy(t, e.promote(t, "conda-proxy", "conda-aged", "web", ver), "conda-aged", "promote")
	e.strictRefuses(t, "conda", "web", ver, coord.Coordinates{Ecosystem: "conda", Name: "web", Version: ver})
}

// TestPromoteCacheRubyGems promotes a gem out of a proxy's cache: that for
// the platform asked for, with the licences its gemspec states.
func TestPromoteCacheRubyGems(t *testing.T) {
	e := newCacheEnv(t)
	now := time.Now()
	file := e.gems.Add(t, fakeupstream.Gem{Name: "web", Version: "1.0", Platform: "java", Requires: []string{"rack >= 2"}, Licences: []string{"ISC"}, Created: now})
	e.gems.Add(t, fakeupstream.Gem{Name: "web", Version: "1.0", Created: now})
	const path, ver = "gems/web-1.0-java.gem", "1.0-java"

	notCached(t, e.promote(t, "rubygems-proxy", "rubygems-prod", "web", ver))
	e.mustGet(t, "/repository/rubygems-proxy/"+path)
	promoted(t, e.promote(t, "rubygems-proxy", "rubygems-prod", "web", ver), path)
	if got := e.mustGet(t, "/repository/rubygems-prod/"+path); string(got) != string(file) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if index := string(e.mustGet(t, "/repository/rubygems-prod/info/web")); !strings.Contains(index, "1.0-java rack:>= 2|checksum:"+blob.Sum(file).Hex()) || strings.Count(index, "\n") != 2 {
		t.Errorf("prod's index = %s", index)
	}
	if v, err := e.store.GetHostedVersion(t.Context(), "rubygems-prod", "web", ver); err != nil || !strings.Contains(string(v.Metadata), `"licenses":["ISC"]`) {
		t.Errorf("stored as %+v, %v", v, err)
	}
	notCached(t, e.promote(t, "rubygems-proxy", "rubygems-prod", "web", "1.0"))
	notCached(t, e.promote(t, "rubygems-proxy", "rubygems-prod", "web", "../1"))
	refusedBy(t, e.promote(t, "rubygems-proxy", "rubygems-aged", "web", ver), "rubygems-aged", "promote")
	e.strictRefuses(t, "rubygems", "web", ver, coord.Coordinates{Ecosystem: "rubygems", Name: "web", Version: ver})
}

// TestPromoteCacheTerraform promotes a provider out of a proxy's cache: the
// zips of the platforms that were pulled, and not its checksums.
func TestPromoteCacheTerraform(t *testing.T) {
	e := newCacheEnv(t)
	zips := e.tf.Add(t, "acme/web", "1.0.0", "linux_amd64", "darwin_arm64", "windows_amd64")
	const dir = "v1/providers/acme/web/1.0.0/terraform-provider-web_1.0.0_"

	notCached(t, e.promote(t, "terraform-proxy", "terraform-prod", "acme/web", "1.0.0"))
	e.mustGet(t, "/repository/terraform-proxy/"+dir+"linux_amd64.zip")
	e.mustGet(t, "/repository/terraform-proxy/"+dir+"darwin_arm64.zip")
	e.mustGet(t, "/repository/terraform-proxy/"+dir+"windows_amd64_SHA256SUMS")
	promoted(t, e.promote(t, "terraform-proxy", "terraform-prod", "acme/web", "1.0.0"), dir+"darwin_arm64.zip", dir+"linux_amd64.zip")
	if got := e.mustGet(t, "/repository/terraform-prod/"+dir+"linux_amd64.zip"); string(got) != string(zips["linux_amd64"]) {
		t.Error("prod serves other bytes than the proxy did")
	}
	refusedBy(t, e.promote(t, "terraform-proxy", "terraform-aged", "acme/web", "1.0.0"), "terraform-aged", "promote")
	e.strictRefuses(t, "terraform", "acme/web", "1.0.0", coord.Coordinates{Ecosystem: "terraform", Name: "acme/web", Version: "1.0.0"})
}

// TestPromoteCacheComposer promotes a release out of a proxy's cache: its zip,
// with the composer.json that is in it. A branch is not promoted.
func TestPromoteCacheComposer(t *testing.T) {
	e := newCacheEnv(t)
	zip := e.php.Add(t, "acme/web", "v1.0.0", map[string]any{"require": map[string]any{"acme/patched": "*"}, "published-time": time.Now().Format(time.RFC3339)})
	e.php.Add(t, "acme/web", "dev-main", nil)
	e.php.Add(t, "acme/other", "1.0.0", nil)
	e.php.SetZip("acme/other", fakeupstream.ComposerCommit("acme/other", "1.0.0"), fakeupstream.ComposerZip(t, "", map[string]any{"name": "acme/renamed"}))
	const path = "dists/acme/web/v1.0.0.zip"

	notCached(t, e.promote(t, "composer-proxy", "composer-prod", "acme/web", "v1.0.0"))
	e.mustGet(t, "/repository/composer-proxy/"+path)
	promoted(t, e.promote(t, "composer-proxy", "composer-prod", "acme/web", "v1.0.0"), path)
	if got := e.mustGet(t, "/repository/composer-prod/"+path); string(got) != string(zip) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if doc := string(e.mustGet(t, "/repository/composer-prod/p2/acme/web.json")); !strings.Contains(doc, `"version":"v1.0.0"`) || strings.Contains(doc, "acme/patched") {
		t.Errorf("prod's metadata = %s", doc)
	}
	e.mustGet(t, "/repository/composer-proxy/dists/acme/web/dev-main.zip")
	e.mustGet(t, "/repository/composer-proxy/dists/acme/other/1.0.0.zip")
	for _, c := range [][3]string{{"acme/web", "dev-main#" + fakeupstream.ComposerCommit("acme/web", "dev-main"), "only a release"}, {"acme/other", "1.0.0", "says it is acme/renamed"}} {
		if p := e.promote(t, "composer-proxy", "composer-prod", c[0], c[1]); p.status != http.StatusBadRequest || !strings.Contains(p.Error, c[2]) {
			t.Errorf("%s %s = %d %s, want 400 with %q", c[0], c[1], p.status, p.body, c[2])
		}
	}
	refusedBy(t, e.promote(t, "composer-proxy", "composer-aged", "acme/web", "v1.0.0"), "composer-aged", "promote")
	e.strictRefuses(t, "composer", "acme/web", "v1.0.0", coord.Coordinates{Ecosystem: "composer", Name: "acme/web", Version: "v1.0.0"})
}

// TestPromoteCacheAnsible promotes a collection's version out of a proxy's
// cache: its tarball, with what its MANIFEST.json says.
func TestPromoteCacheAnsible(t *testing.T) {
	e := newCacheEnv(t)
	tar := e.ans.Add(t, "acme", "web", "1.0.0", map[string]any{"created_at": time.Now().UTC().Format(time.RFC3339), "license": []any{"Apache-2.0"}})
	e.ans.Add(t, "acme", "other", "1.0.0", nil)
	const path = "download/acme-web-1.0.0.tar.gz"

	notCached(t, e.promote(t, "ansible-proxy", "ansible-prod", "acme.web", "1.0.0"))
	e.mustGet(t, "/repository/ansible-proxy/"+path)
	promoted(t, e.promote(t, "ansible-proxy", "ansible-prod", "acme.web", "1.0.0"), path)
	if got := e.mustGet(t, "/repository/ansible-prod/"+path); string(got) != string(tar) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if doc := string(e.mustGet(t, "/repository/ansible-prod/api/v3/collections/acme/web/versions/1.0.0/")); !strings.Contains(doc, `"Apache-2.0"`) {
		t.Errorf("prod's version = %s", doc)
	}
	for _, c := range [][2]string{{"acme.web", "1.0"}, {"acme", "1.0.0"}, {"acme.other", "1.0.0"}} {
		notCached(t, e.promote(t, "ansible-proxy", "ansible-prod", c[0], c[1]))
	}
	refusedBy(t, e.promote(t, "ansible-proxy", "ansible-aged", "acme.web", "1.0.0"), "ansible-aged", "promote")
	e.strictRefuses(t, "ansible", "acme.web", "1.0.0", coord.Coordinates{Ecosystem: "ansible", Name: "acme.web", Version: "1.0.0"})
}

// TestPromoteCacheHex promotes a release out of a proxy's cache: its
// tarball, with what its metadata.config says.
func TestPromoteCacheHex(t *testing.T) {
	e := newCacheEnv(t)
	tar := e.hex.Add(t, fakeupstream.HexPackage{Name: "web", Version: "1.2.0", Licences: []string{"MIT"}})
	e.hex.Add(t, fakeupstream.HexPackage{Name: "other", Version: "1.0.0"})
	e.hex.Add(t, fakeupstream.HexPackage{Name: "old", Version: "1.0.0", NoChecksum: true})
	const path = "tarballs/web-1.2.0.tar"

	notCached(t, e.promote(t, "hex-proxy", "hex-prod", "web", "1.2.0"))
	e.mustGet(t, "/repository/hex-proxy/"+path)
	promoted(t, e.promote(t, "hex-proxy", "hex-prod", "web", "1.2.0"), path)
	if got := e.mustGet(t, "/repository/hex-prod/"+path); string(got) != string(tar) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if doc := string(e.mustGet(t, "/repository/hex-prod/api/packages/web")); !strings.Contains(doc, `"latest_version":"1.2.0"`) || !strings.Contains(doc, `"licenses":["MIT"]`) {
		t.Errorf("prod's package = %s", doc)
	}
	for _, c := range [][2]string{{"web", "1.2"}, {"Web", "1.2.0"}, {"other", "1.0.0"}} {
		notCached(t, e.promote(t, "hex-proxy", "hex-prod", c[0], c[1]))
	}
	// A tarball a hosted repository would not take by upload.
	e.mustGet(t, "/repository/hex-proxy/tarballs/old-1.0.0.tar")
	if rec := e.promote(t, "hex-proxy", "hex-prod", "old", "1.0.0"); rec.status != http.StatusBadRequest || !strings.Contains(rec.body, "no CHECKSUM") {
		t.Errorf("promoting a tarball without CHECKSUM = %d %s", rec.status, rec.body)
	}
	// The age is counted from the time the upstream's registry states.
	e.hex.Release("web", "1.2.0").Published = time.Now().Add(-time.Hour)
	e.strictRefuses(t, "hex", "web", "1.2.0", coord.Coordinates{Ecosystem: "hex", Name: "web", Version: "1.2.0"})
}

// TestPromoteCacheCRAN promotes an R package's version out of a proxy's
// cache: its source package, with what its DESCRIPTION says.
func TestPromoteCacheCRAN(t *testing.T) {
	e := newCacheEnv(t)
	tar := e.cran.Add(t, "src/contrib", "web", "1.2-0", map[string]string{"License": "GPL (>= 2)"})
	e.cran.Add(t, "src/contrib", "other", "1.0", nil)
	archived := e.cran.Archive(t, "web", "1.1")
	const path = "src/contrib/web_1.2-0.tar.gz"

	notCached(t, e.promote(t, "cran-proxy", "cran-prod", "web", "1.2-0"))
	e.mustGet(t, "/repository/cran-proxy/"+path)
	promoted(t, e.promote(t, "cran-proxy", "cran-prod", "web", "1.2-0"), path)
	if got := e.mustGet(t, "/repository/cran-prod/"+path); string(got) != string(tar) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if idx := string(e.mustGet(t, "/repository/cran-prod/src/contrib/PACKAGES")); !strings.Contains(idx, "Package: web\nVersion: 1.2-0\n") || !strings.Contains(idx, "License: GPL (>= 2)\nMD5sum: "+fakeupstream.CRANMD5(tar)) {
		t.Errorf("prod's index = %s", idx)
	}
	// A version the upstream has archived.
	e.mustGet(t, "/repository/cran-proxy/src/contrib/Archive/web/web_1.1.tar.gz")
	promoted(t, e.promote(t, "cran-proxy", "cran-prod", "web", "1.1"), "src/contrib/web_1.1.tar.gz")
	if got := e.mustGet(t, "/repository/cran-prod/src/contrib/Archive/web/web_1.1.tar.gz"); string(got) != string(archived) {
		t.Error("prod serves other bytes of the archived version")
	}
	for _, c := range [][2]string{{"web", "1.2"}, {"Web", "1.2-0"}, {"other", "1.0"}} {
		notCached(t, e.promote(t, "cran-proxy", "cran-prod", c[0], c[1]))
	}
	e.strictRefuses(t, "cran", "web", "1.2-0", coord.Coordinates{Ecosystem: "cran", Name: "web", Version: "1.2-0"})
}

// TestPromoteCacheConan promotes a recipe revision out of a proxy's cache:
// with the binaries that were pulled whole, and only once all of the recipe
// was.
func TestPromoteCacheConan(t *testing.T) {
	e := newCacheEnv(t)
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
	recipe := fakeupstream.ConanRecipe(t, "class A(ConanFile):\n    license = \"ISC\"\n", nil, map[string]string{"a.c": "int a;"})
	bin := fakeupstream.ConanBinary(t, "[settings]\n", map[string]string{"a.h": "int a;"})
	dir := e.cpp.Add("web/1.0", recipe, now)
	whole := e.cpp.AddBinary(dir, strings.Repeat("a", 40), bin, now)
	part := e.cpp.AddBinary(dir, strings.Repeat("b", 40), bin, now)
	ver := "1.0#" + recipe.Revision
	pull := func(dir string, names ...string) {
		t.Helper()
		for _, n := range names {
			e.mustGet(t, "/repository/conan-proxy/"+dir+"/files/"+n)
		}
	}

	notCached(t, e.promote(t, "conan-proxy", "conan-prod", "web", ver))
	pull(dir, "conanfile.py")
	pull(whole, "conaninfo.txt", "conan_package.tgz")
	pull(part, "conaninfo.txt")
	if p := e.promote(t, "conan-proxy", "conan-prod", "web", ver); p.status != http.StatusBadRequest || !strings.Contains(p.Error, "conan_sources") || !strings.Contains(p.Error, "install --build") {
		t.Fatalf("without the sources = %d %s", p.status, p.body)
	}
	pull(dir, "conan_sources.tgz")
	want := []string{dir + "/files/conan_sources.tgz", dir + "/files/conanfile.py", dir + "/files/conanmanifest.txt",
		whole + "/files/conan_package.tgz", whole + "/files/conaninfo.txt", whole + "/files/conanmanifest.txt"}
	promoted(t, e.promote(t, "conan-proxy", "conan-prod", "web", ver), want...)
	if got := e.mustGet(t, "/repository/conan-prod/"+dir+"/files/conanfile.py"); string(got) != string(recipe.Files["conanfile.py"]) {
		t.Error("prod serves other bytes than the proxy did")
	}
	if got := string(e.mustGet(t, "/repository/conan-prod/v2/conans/web/1.0/_/_/search")); !strings.Contains(got, strings.Repeat("a", 40)) || strings.Contains(got, strings.Repeat("b", 40)) {
		t.Errorf("prod's binaries = %s", got)
	}
	if v, err := e.store.GetHostedVersion(t.Context(), "conan-prod", "web", ver); err != nil || !strings.Contains(string(v.Metadata), `"licences":["ISC"]`) {
		t.Errorf("stored as %+v, %v", v, err)
	}
	notCached(t, e.promote(t, "conan-proxy", "conan-prod", "web", "1.0"))
	refusedBy(t, e.promote(t, "conan-proxy", "conan-aged", "web", ver), "conan-aged", "promote")
	e.strictRefuses(t, "conan", "web", ver, coord.Coordinates{Ecosystem: "conan", Name: "web", Version: ver})
}

// TestPromoteCacheNuGet promotes packages out of a proxy's cache, one of
// them unlisted upstream.
func TestPromoteCacheNuGet(t *testing.T) {
	e := newCacheEnv(t)
	body := e.nuget.Add(t, fakeupstream.NuGetPackage{ID: "Fake.Lib", Version: "1.0.0", License: "MIT"})
	e.nuget.Add(t, fakeupstream.NuGetPackage{ID: "Fake.Lib", Version: "1.1.0", Unlisted: true})
	const path, next = "v3/flatcontainer/fake.lib/1.0.0/fake.lib.1.0.0.nupkg", "v3/flatcontainer/fake.lib/1.1.0/fake.lib.1.1.0.nupkg"

	e.mustGet(t, "/repository/nuget-proxy/v3/registration/fake.lib/index.json")
	notCached(t, e.promote(t, "nuget-proxy", "nuget-prod", "fake.lib", "1.0.0"))
	e.mustGet(t, "/repository/nuget-proxy/"+path)
	e.mustGet(t, "/repository/nuget-proxy/"+next)
	promoted(t, e.promote(t, "nuget-proxy", "nuget-prod", "Fake.Lib", "1.0"), path) // in any spelling
	promoted(t, e.promote(t, "nuget-proxy", "nuget-prod", "fake.lib", "1.1.0"), next)
	if got := e.mustGet(t, "/repository/nuget-prod/"+path); string(got) != string(body) {
		t.Error("prod serves other bytes than the proxy did")
	}
	index := string(e.mustGet(t, "/repository/nuget-prod/v3/registration/fake.lib/index.json"))
	if !strings.Contains(index, `"licenseExpression":"MIT"`) || strings.Count(index, `"listed":true`) != 1 || strings.Count(index, `"listed":false`) != 1 {
		t.Errorf("prod's registration = %s", index)
	}
	e.nuget.Add(t, fakeupstream.NuGetPackage{ID: "Young", Version: "1.0.0", Published: time.Now()})
	e.mustGet(t, "/repository/nuget-proxy/v3/flatcontainer/young/1.0.0/young.1.0.0.nupkg")
	// The age counts from the publish time upstream states.
	refusedBy(t, e.promote(t, "nuget-proxy", "nuget-aged", "young", "1.0.0"), "nuget-aged", "promote")
	promoted(t, e.promote(t, "nuget-proxy", "nuget-aged", "fake.lib", "1.0.0"), path)
	e.strictRefuses(t, "nuget", "young", "1.0.0", coord.Coordinates{Ecosystem: "nuget", Name: "young", Version: "1.0.0"})
}

// TestPromoteCacheOCI promotes an image out of a proxy's cache: a whole
// closure or nothing, each manifest read through the proxy.
func TestPromoteCacheOCI(t *testing.T) {
	e := newCacheEnv(t)
	img := e.oci.AddImage(t, "team/app", "v1", "linux/amd64", "linux/arm64")
	pull := func(repo string, manifest string, blobs ...string) {
		t.Helper()
		e.mustGet(t, "/v2/"+repo+"/team/app/manifests/"+manifest)
		for _, b := range blobs {
			e.mustGet(t, "/v2/"+repo+"/team/app/blobs/"+b)
		}
	}
	partial := func(p promotion) {
		t.Helper()
		if p.status != http.StatusConflict || !strings.Contains(p.Error, "holds only a part") {
			t.Fatalf("promotion = %d %s, want the 409 of an image that is not all cached", p.status, p.body)
		}
	}

	// Nothing of the image is cached: the tag is read as for a pull, and
	// nothing else is fetched.
	partial(e.promote(t, "oci-proxy", "oci-prod", "team/app", "v1"))
	for _, b := range img.Blobs {
		if n := e.oci.BlobGets("team/app", b); n != 0 {
			t.Errorf("the promotion fetched blob %s", b)
		}
	}

	// One platform pulled, as docker pull does: the index is not whole,
	// the platform's manifest is.
	pull("oci-proxy", "v1")
	pull("oci-proxy", img.Manifests[0], img.Blobs[:2]...)
	partial(e.promote(t, "oci-proxy", "oci-prod", "team/app", "v1"))
	if p := e.promote(t, "oci-proxy", "oci-prod", "team/app", img.Manifests[0]); p.status != http.StatusCreated {
		t.Fatalf("one platform by digest = %d %s", p.status, p.body)
	}
	e.mustGet(t, "/v2/oci-prod/team/app/manifests/"+img.Manifests[0])
	if status, _ := e.get(t, "/v2/oci-prod/team/app/manifests/v1"); status != http.StatusNotFound {
		t.Errorf("prod has the tag after a promotion by digest: %d", status)
	}

	// The whole image pulled: the tag is promoted with it.
	pull("oci-proxy", img.Manifests[1], img.Blobs[2:]...)
	if p := e.promote(t, "oci-proxy", "oci-prod", "team/app", "v1"); p.status != http.StatusCreated {
		t.Fatalf("the whole image = %d %s", p.status, p.body)
	}
	if got, want := e.mustGet(t, "/v2/oci-prod/team/app/manifests/v1"), e.oci.Manifest(t, "team/app", "v1"); string(got) != string(want) {
		t.Error("prod serves another index than the upstream's")
	}
	for _, b := range img.Blobs {
		e.mustGet(t, "/v2/oci-prod/team/app/blobs/"+b)
	}

	// A hosted target judges the image by the time the proxy first
	// fetched it; a proxy whose own rule refuses the image hands nothing
	// on.
	refusedBy(t, e.promote(t, "oci-proxy", "oci-aged", "team/app", "v1"), "oci-aged", "promote")
	for _, d := range append(append([]string{img.Index}, img.Manifests...), img.Blobs...) {
		e.seed(t, "oci-proxy", "oci-strict", coord.Coordinates{Ecosystem: "oci", Name: "team/app", Version: d})
	}
	refusedBy(t, e.promote(t, "oci-strict", "oci-prod", "team/app", img.Index), "oci-strict", "artifact")
	if p := e.promoteAs(t, tokenCI, "oci-proxy", "oci-aged", "team/app", "v1", `,"dist_tags":true`); p.status != http.StatusBadRequest {
		t.Errorf("dist_tags for an image = %d %s", p.status, p.body)
	}
}

// TestPromoteOwnerAudited: a promotion asked for with a token a user owns
// records that user on every audit row it causes: the promotion in both
// repositories, the reads made of the proxy, and a refusal. The same
// promotion with a service token records none (threat model row 12).
func TestPromoteOwnerAudited(t *testing.T) {
	e := newCacheEnv(t)
	e.npm.Add(t, "left", "1.0.0", nil, monthAgo)
	e.npm.Add(t, "right", "1.0.0", nil, monthAgo)
	e.mustGet(t, "/repository/npm-proxy/left/-/left-1.0.0.tgz")
	e.mustGet(t, "/repository/npm-proxy/right/-/right-1.0.0.tgz")

	promoted(t, e.promoteAs(t, tokenOwned, "npm-proxy", "npm-prod", "left", "1.0.0", ""), "left/-/left-1.0.0.tgz")
	notCached(t, e.promoteAs(t, tokenOwned, "npm-proxy", "npm-prod", "left", "9.9.9", ""))
	promoted(t, e.promote(t, "npm-proxy", "npm-prod", "right", "1.0.0"), "right/-/right-1.0.0.tgz")

	if err := e.srv.Audit().Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows, err := e.store.ListAudit(t.Context(), meta.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	owned, service := map[string]int{}, map[string]int{}
	for _, r := range rows {
		n, want := service, int64(0)
		if r.Principal == "ada-laptop" {
			n, want = owned, e.owner
		}
		n[r.Action]++
		if r.OwnerUserID != want {
			t.Errorf("row %+v has owner %d, want %d", r, r.OwnerUserID, want)
		}
	}
	if owned[meta.ActionPromote] != 2 || owned[meta.ActionPromoteRefuse] != 1 || owned[meta.ActionServe] == 0 {
		t.Errorf("rows of the owned token = %v, want 2 promote, 1 promote_refuse and the proxy's serve", owned)
	}
	if service[meta.ActionPromote] != 2 {
		t.Errorf("rows of the service token = %v, want 2 promote", service)
	}
}

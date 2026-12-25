//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// The variables that hold the keys the two installations of
// TestReplicationFormats sign their indexes with, the secret the source
// signs its notifications with and the target's token on the source.
const (
	replFmtSrcPGPEnv = "STOWHOUSE_E2E_REPLFMT_SRC_PGP"
	replFmtTgtPGPEnv = "STOWHOUSE_E2E_REPLFMT_TGT_PGP"
	replFmtSrcAPKEnv = "STOWHOUSE_E2E_REPLFMT_SRC_APK"
	replFmtTgtAPKEnv = "STOWHOUSE_E2E_REPLFMT_TGT_APK"
	replFmtNotifyEnv = "STOWHOUSE_E2E_REPLFMT_NOTIFY"
	replFmtTokenEnv  = "STOWHOUSE_E2E_REPLFMT_TOKEN" //nolint:gosec // The name of a variable, not a credential.
)

// replFmtRepos are the hosted repositories of TestReplicationFormats: one
// of each format replication was not tested with before ADR 0143 (npm,
// PyPI, OCI, generic, Go, Cargo and apt's distributions have tests of
// their own). %[1]s is the installation's PGP key variable and %[2]s what
// goes into each repository (the target's replication block).
const replFmtRepos = `signing_keys:
  - {name: alpine, key_envs: [%[3]s], repositories: [alpine]}
repositories:
  - {name: mvn, format: maven, type: hosted%[2]s}
  - {name: debs, format: apt, type: hosted, apt: {distributions: [stable], architectures: [amd64], signing_key_env: %[1]s}%[2]s}
  - {name: rpms, format: rpm, type: hosted, rpm: {signing_key_env: %[1]s}%[2]s}
  - {name: alpine, format: apk, type: hosted, apk: {signing_key: alpine}%[2]s}
  - {name: nuget, format: nuget, type: hosted%[2]s}
  - {name: charts, format: helm, type: hosted%[2]s}
  - {name: channel, format: conda, type: hosted%[2]s}
  - {name: gems, format: rubygems, type: hosted%[2]s}
  - {name: php, format: composer, type: hosted%[2]s}
  - {name: dart, format: pub, type: hosted%[2]s}
  - {name: spm, format: swift, type: hosted%[2]s}
  - {name: cpp, format: conan, type: hosted%[2]s}
  - {name: tf, format: terraform, type: hosted, terraform: {signing_key_env: %[1]s}%[2]s}
`

// replFmtNames are the names of replFmtRepos.
var replFmtNames = []string{"mvn", "debs", "rpms", "alpine", "nuget", "charts", "channel", "gems", "php", "dart", "spm", "cpp", "tf"}

// replFmtConfig is an installation of TestReplicationFormats: %[1]s its
// address, %[2]s its repositories, %[3]s its replication and auth blocks,
// %[4]s..%[6]s the blob directory, the audit log and the Postgres schema.
const replFmtConfig = `version: 1
file_definitions_enabled: true
server: {listen: %[1]q, shutdown_drain_delay: 0s, base_url: "http://%[1]s"}
storage:
  blob: {type: fs, fs: {path: %[4]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[6]s}
%[2]sosv: {enabled: false}
audit: {output: %[5]q}
%[3]s`

// bootReplFmt boots an installation of replFmtConfig on addr.
func bootReplFmt(t *testing.T, addr, repos, rest string) *node {
	t.Helper()
	dir := t.TempDir()
	schema := "e2e_" + randHex(6)
	cfgPath := filepath.Join(dir, "stowhouse.yaml")
	cfg := fmt.Sprintf(replFmtConfig, addr, repos, rest, filepath.Join(dir, "blobs"), filepath.Join(dir, "audit.log"), schema)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var n *node
	if dsn := os.Getenv(dsnEnv); dsn != "" {
		dropSchemaAtCleanup(t, dsn, schema)
		n = bootBinary(t, cfgPath, dsn, addr)
	} else {
		n = bootInProcess(t, cfgPath, testutil.NewStore(), addr)
	}
	n.cfgPath = cfgPath
	waitReady(t, n, 60*time.Second)
	return n
}

// TestReplicationFormats publishes one package of every hosted format on
// a source installation, through the format's own protocol, and fetches
// each from a target installation that replicates the repositories (ADR
// 0143): through the format's protocol, and with its real client where
// one is on PATH. The target pulls once an hour, so that what it serves
// within the test it got because the source's notification made it pull.
// The indexes a format signs are the target's own, signed with the
// target's key: a client of the mirror trusts the mirror's key, and the
// source's private key never leaves the source.
func TestReplicationFormats(t *testing.T) {
	t.Parallel()
	srcPGP, tgtPGP := testutil.NewPGPKey(t), testutil.NewPGPKey(t)
	setenv(t, replFmtSrcPGPEnv, string(srcPGP.SecretKey(t)))
	setenv(t, replFmtTgtPGPEnv, string(tgtPGP.SecretKey(t)))
	setenv(t, replFmtSrcAPKEnv, fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	setenv(t, replFmtTgtAPKEnv, fakeupstream.NewAPKKey(t, 2).PrivateKey(t))
	setenv(t, replFmtNotifyEnv, "e2e-notify-"+strings.Repeat("s", 32))
	rw, rwSum := newToken(t)
	replica, replicaSum := newToken(t)
	reader, readerSum := newToken(t)
	setenv(t, replFmtTokenEnv, replica)

	srcAddr, tgtAddr := freeAddr(t), freeAddr(t)
	src := bootReplFmt(t, srcAddr, fmt.Sprintf(replFmtRepos, replFmtSrcPGPEnv, "", replFmtSrcAPKEnv), fmt.Sprintf(`replication:
  source: true
  notify:
    - {name: mirror, url: "http://%s", repositories: [%s], secret_env: %s, allow_private_addresses: true}
auth:
  tokens:
    - {name: rw, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: replica, sha256: %s, repositories: ["*"], scopes: [replicate]}
`, tgtAddr, strings.Join(replFmtNames, ", "), replFmtNotifyEnv, rwSum, replicaSum))
	pull := fmt.Sprintf(", replication: {source_url: %q, token_env: %s, interval: 1h, notify_secret_env: %s}", src.url, replFmtTokenEnv, replFmtNotifyEnv)
	tgt := bootReplFmt(t, tgtAddr, fmt.Sprintf(replFmtRepos, replFmtTgtPGPEnv, pull, replFmtTgtAPKEnv), fmt.Sprintf(`auth:
  tokens:
    - {name: reader, sha256: %s, repositories: ["*"], scopes: [read]}
`, readerSum))

	// The target's first round has run, and found nothing or a source
	// still preparing its feed: from here on only a notification makes it
	// pull within the test.
	for _, name := range replFmtNames {
		eventually(t, "the first round of "+name, tgt, func() bool {
			return metric(t, tgt, "stowhouse_replication_last_success_timestamp_seconds", `repo="`+name+`"`) > 0 ||
				metric(t, tgt, "stowhouse_replication_errors_total", `repo="`+name+`"`) > 0
		})
	}

	put := func(path string, body []byte) {
		t.Helper()
		if code, b := aptPut(t, src.url+"/repository/"+path, rw, body); code != http.StatusCreated {
			t.Fatalf("PUT %s = %d %s", path, code, b)
		}
	}
	// fetch returns what the target answers to a reader.
	fetch := func(path string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tgt.url+"/repository/"+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+reader)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}
	// served waits until the target serves path, and returns it.
	served := func(path string) []byte {
		t.Helper()
		var body []byte
		eventually(t, "the target serves "+path, tgt, func() bool {
			code, b := fetch(path)
			body = b
			return code == http.StatusOK
		})
		return body
	}
	// same waits until the target serves path with the bytes published.
	same := func(path string, want []byte) {
		t.Helper()
		if got := served(path); !bytes.Equal(got, want) {
			t.Errorf("the target serves other bytes at %s than were published (%d for %d)", path, len(got), len(want))
		}
	}
	// lists waits until the document at path holds every one of want.
	lists := func(path string, want ...string) string {
		t.Helper()
		var doc string
		eventually(t, fmt.Sprintf("%s lists %q", path, want), tgt, func() bool {
			code, b := fetch(path)
			doc = string(b)
			return code == http.StatusOK && !slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(doc, w) })
		})
		return doc
	}
	gunzip := func(b []byte) string {
		t.Helper()
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	// own checks that a detached or clear signature is of the target's
	// key and not of the source's.
	keyring := func(k *testutil.PGPKey) *pgp.Keyring {
		t.Helper()
		kr, err := pgp.ParseKeyring(k.PublicKey(t))
		if err != nil {
			t.Fatal(err)
		}
		return kr
	}
	ownDetached := func(what string, signed, sig []byte) {
		t.Helper()
		if _, err := keyring(tgtPGP).VerifyDetached(signed, sig, time.Now()); err != nil {
			t.Errorf("%s does not verify with the target's key: %v", what, err)
		}
		if _, err := keyring(srcPGP).VerifyDetached(signed, sig, time.Now()); err == nil {
			t.Errorf("%s verifies with the source's key", what)
		}
	}
	client := func(bin, require string) (string, bool) {
		t.Helper()
		path, err := exec.LookPath(bin)
		if err == nil {
			return path, true
		}
		if os.Getenv(require) == "1" {
			t.Errorf("%s is not on PATH", bin)
		} else {
			t.Logf("%s is not on PATH: only the protocol was tested (%s=1 makes this a failure)", bin, require)
		}
		return "", false
	}
	host, err := url.Parse(tgt.url)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("maven", func(t *testing.T) {
		jar := emptyJar(t)
		mavenDeploy(t, src.url+"/repository/mvn", rw, "parent", "1.0", map[string][]byte{"parent-1.0.pom": hostedPOM("parent", "1.0", "pom")})
		for _, build := range []string{"20261127.100000-1", "20261127.110000-2"} {
			mavenDeploy(t, src.url+"/repository/mvn", rw, "ext", "1.0-SNAPSHOT", map[string][]byte{
				"ext-1.0-" + build + ".pom": hostedPOM("ext", "1.0-SNAPSHOT", "jar"),
				"ext-1.0-" + build + ".jar": jar,
			})
		}
		// The metadata is generated by the target from what it holds.
		lists("mvn/e2e/hosted/parent/maven-metadata.xml", "<release>1.0</release>")
		lists("mvn/e2e/hosted/ext/1.0-SNAPSHOT/maven-metadata.xml", "<buildNumber>2</buildNumber>", "<value>1.0-20261127.110000-2</value>")
		same("mvn/e2e/hosted/ext/1.0-SNAPSHOT/ext-1.0-20261127.110000-2.jar", jar)

		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, tgt.url+"/repository/mvn", reader)
		dir := t.TempDir()
		pom := `<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>e2e.hosted</groupId><artifactId>parent</artifactId><version>[1.0,2.0)</version><relativePath/></parent>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
</project>
`
		if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := e.run(t, dir, "-U", "validate"); err != nil || !e.has("e2e/hosted/parent/1.0/parent-1.0.pom") {
			t.Errorf("mvn validate against the target: %v\n%s", err, out)
		}
	})

	t.Run("apt", func(t *testing.T) {
		deb := fakeupstream.MinimalDeb(t, "hello", "2.10-3", "amd64")
		put("debs/hello_2.10-3_amd64.deb", deb)
		packages := lists("debs/dists/stable/main/binary-amd64/Packages", "Package: hello")
		m := regexp.MustCompile(`(?m)^Filename: (\S+)$`).FindStringSubmatch(packages)
		if m == nil {
			t.Fatalf("Packages names no file:\n%s", packages)
		}
		same("debs/"+m[1], deb)
		ownDetached("Release.gpg", served("debs/dists/stable/Release"), served("debs/dists/stable/Release.gpg"))
		if _, _, err := keyring(tgtPGP).VerifyClearsigned(served("debs/dists/stable/InRelease"), time.Now()); err != nil {
			t.Errorf("InRelease does not verify with the target's key: %v", err)
		}
	})

	t.Run("rpm", func(t *testing.T) {
		rpm := fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "hello", Epoch: 1, Version: "2.12", Release: "1.el9", Arch: "noarch"})
		const file = "hello-2.12-1.el9.noarch.rpm"
		put("rpms/"+file, rpm)
		same("rpms/Packages/h/"+file, rpm)
		var primary string
		eventually(t, "the target's primary lists the package", tgt, func() bool {
			_, repomd := fetch("rpms/repodata/repomd.xml")
			for _, m := range repomdData.FindAllSubmatch(repomd, -1) {
				if code, gz := fetch("rpms/" + string(m[3])); string(m[1]) == "primary" && code == http.StatusOK {
					primary = gunzip(gz)
				}
			}
			return strings.Contains(primary, `<location href="Packages/h/`+file+`"/>`)
		})
		// The signature is read with the document it signs: a build
		// between the two requests would make them differ.
		eventually(t, "repomd.xml and its signature agree", tgt, func() bool {
			_, repomd := fetch("rpms/repodata/repomd.xml")
			_, sig := fetch("rpms/repodata/repomd.xml.asc")
			_, err := keyring(tgtPGP).VerifyDetached(repomd, sig, time.Now())
			return err == nil
		})
		ownDetached("repomd.xml.asc", served("rpms/repodata/repomd.xml"), served("rpms/repodata/repomd.xml.asc"))
	})

	t.Run("apk", func(t *testing.T) {
		pkg := fakeupstream.APKFile(t, fakeupstream.APKPackage{Name: "corpdb", Version: "1.0-r0", Arch: "x86_64"})
		put("alpine/x86_64/corpdb-1.0-r0.apk", pkg)
		same("alpine/x86_64/corpdb-1.0-r0.apk", pkg)
		eventually(t, "the target's APKINDEX lists the package", tgt, func() bool {
			code, b := fetch("alpine/x86_64/APKINDEX.tar.gz")
			return code == http.StatusOK && strings.Contains(gunzip(b), "P:corpdb")
		})
		// The index is signed with the target's key: its name is the one
		// in the signature's file name, and the one the target publishes.
		index := gunzip(served("alpine/x86_64/APKINDEX.tar.gz"))
		srcKeys := strings.Fields(string(func() []byte {
			_, b, err := tokenGet(t, src.url+"/repository/alpine/keys/", rw)
			if err != nil {
				t.Fatal(err)
			}
			return []byte(b)
		}()))
		tgtKeys := strings.Fields(string(served("alpine/keys/")))
		if len(srcKeys) != 1 || len(tgtKeys) != 1 || srcKeys[0] == tgtKeys[0] {
			t.Fatalf("keys: the source's %q, the target's %q", srcKeys, tgtKeys)
		}
		if !strings.Contains(index, ".SIGN.RSA256."+tgtKeys[0]) || strings.Contains(index, srcKeys[0]) {
			t.Errorf("the target's index is not signed with its own key %s alone", tgtKeys[0])
		}
	})

	t.Run("nuget", func(t *testing.T) {
		pkg := fakeupstream.NuGetPackage{ID: "Acme.Core", Version: "1.2.0", License: "MIT"}.Nupkg(t)
		put("nuget/api/v2/package", pkg)
		lists("nuget/v3/flatcontainer/acme.core/index.json", `"1.2.0"`)
		lists("nuget/v3/registration/acme.core/index.json", `"1.2.0"`)
		same("nuget/v3/flatcontainer/acme.core/1.2.0/acme.core.1.2.0.nupkg", pkg)
	})

	t.Run("helm", func(t *testing.T) {
		chart := fakeupstream.HelmChart(t, "app", "1.0.0", "")
		put("charts/app-1.0.0.tgz", chart)
		lists("charts/index.yaml", "app-1.0.0.tgz", "1.0.0")
		same("charts/charts/app/app-1.0.0.tgz", chart)
	})

	t.Run("conda", func(t *testing.T) {
		p := fakeupstream.CondaPackage{Name: "own", Version: "1.0", Build: "0", Subdir: "noarch", Index: map[string]any{"depends": []string{}}}
		file := fakeupstream.CondaFile(t, p)
		put("channel/noarch/own-1.0-0.conda", file)
		lists("channel/noarch/repodata.json", `"own-1.0-0.conda"`)
		same("channel/noarch/own-1.0-0.conda", file)
	})

	t.Run("rubygems", func(t *testing.T) {
		g := fakeupstream.Gem{Name: "corpgem", Version: "1.0"}
		file := fakeupstream.GemFile(t, g)
		put("gems/gems/corpgem-1.0.gem", file)
		lists("gems/versions", "corpgem 1.0")
		lists("gems/info/corpgem", "\n1.0 ")
		same("gems/gems/corpgem-1.0.gem", file)

		gem, ok := client("gem", "STOWHOUSE_REQUIRE_RUBY")
		if !ok {
			return
		}
		home := t.TempDir()
		cmd := exec.CommandContext(t.Context(), gem, "fetch", "corpgem", "--version", "1.0", "--clear-sources", //nolint:gosec // Test runs the client under test.
			"--source", "http://token:"+reader+"@"+host.Host+"/repository/gems/")
		cmd.Dir = home
		cmd.Env = slices.Concat([]string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_SPEC_CACHE=" + filepath.Join(home, "specs")}, testutil.LoaderEnv())
		out, err := cmd.CombinedOutput()
		if got, rerr := os.ReadFile(filepath.Join(home, "corpgem-1.0.gem")); err != nil || rerr != nil || !bytes.Equal(got, file) {
			t.Errorf("gem fetch from the target: %v %v\n%s", err, rerr, out)
		}
	})

	t.Run("composer", func(t *testing.T) {
		zip := fakeupstream.ComposerZip(t, "", map[string]any{"name": "corp/db", "autoload": map[string]any{"files": []string{"src/value.php"}}})
		put("php/dists/corp/db/1.0.0.zip", zip)
		doc := lists("php/p2/corp/db.json", `"1.0.0"`)
		var meta struct {
			Packages map[string][]struct {
				Dist struct{ URL string }
			}
		}
		if err := json.Unmarshal([]byte(doc), &meta); err != nil || len(meta.Packages["corp/db"]) != 1 {
			t.Fatalf("the target's metadata: %v\n%s", err, doc)
		}
		// The metadata the target generates leads to the target.
		at := meta.Packages["corp/db"][0].Dist.URL
		if !strings.HasPrefix(at, tgt.url+"/repository/php/") {
			t.Fatalf("the dist is at %q, not on the target", at)
		}
		same(strings.TrimPrefix(at, tgt.url+"/repository/"), zip)

		composer, ok := client("composer", "STOWHOUSE_REQUIRE_COMPOSER")
		if !ok {
			return
		}
		dir := t.TempDir()
		project, err := json.Marshal(map[string]any{
			"name": "corp/app", "version": "1.0.0", "require": map[string]string{"corp/db": "*"}, "minimum-stability": "stable",
			"repositories": []any{map[string]string{"type": "composer", "url": tgt.url + "/repository/php"}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"secure-http": false, "audit": map[string]any{"block-insecure": false}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "composer.json"), project, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), composer, "update", "--no-audit", "--no-interaction", "--no-ansi") //nolint:gosec // Test runs the client under test.
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "COMPOSER_HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "COMPOSER_ALLOW_SUPERUSER=1",
			"COMPOSER_AUTH=" + fmt.Sprintf(`{"http-basic":{%q:{"username":"token","password":%q}}}`, host.Host, reader)}
		out, err := cmd.CombinedOutput()
		if _, serr := os.Stat(filepath.Join(dir, "vendor", "corp", "db", "src", "value.php")); err != nil || serr != nil {
			t.Errorf("composer update against the target: %v %v\n%s", err, serr, out)
		}
	})

	t.Run("pub", func(t *testing.T) {
		archive, _ := fakeupstream.PubPackage(t, "corp_db", "1.0.0", nil)
		put("dart/packages/corp_db/versions/1.0.0.tar.gz", archive)
		doc := lists("dart/api/packages/corp_db", `"1.0.0"`)
		var listing struct {
			Versions []struct {
				ArchiveURL string `json:"archive_url"`
				SHA256     string `json:"archive_sha256"`
			}
		}
		if err := json.Unmarshal([]byte(doc), &listing); err != nil || len(listing.Versions) != 1 {
			t.Fatalf("the target's list of versions: %v\n%s", err, doc)
		}
		// The list the target generates leads to the target.
		at := listing.Versions[0].ArchiveURL
		if !strings.HasPrefix(at, tgt.url+"/repository/dart/") {
			t.Fatalf("the archive is at %q, not on the target", at)
		}
		if sum := sha256.Sum256(archive); listing.Versions[0].SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("the target states the SHA-256 %s", listing.Versions[0].SHA256)
		}
		same(strings.TrimPrefix(at, tgt.url+"/repository/"), archive)

		dart, ok := client("dart", "STOWHOUSE_REQUIRE_DART")
		if !ok {
			return
		}
		dir, home := t.TempDir(), t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "pubspec.yaml"), []byte("name: app\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\ndependencies:\n  corp_db: ^1.0.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		run := func(args ...string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), dart, args...) //nolint:gosec // Test runs the client under test.
			cmd.Dir = dir
			cmd.Env = slices.Concat([]string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "PUB_CACHE=" + filepath.Join(home, "cache"),
				"PATH=" + os.Getenv("PATH"), "PUB_HOSTED_URL=" + tgt.url + "/repository/dart", "CI=true", "STOW_READ=" + reader}, testutil.LoaderEnv())
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("dart %v against the target: %v\n%s", args, err, out)
			}
		}
		run("pub", "token", "add", tgt.url+"/repository/dart", "--env-var", "STOW_READ")
		run("pub", "get")
		if lock, err := os.ReadFile(filepath.Join(dir, "pubspec.lock")); err != nil || !strings.Contains(string(lock), "corp_db") { //nolint:gosec // The test's own directory.
			t.Errorf("dart pub get against the target locked no corp_db: %v\n%s", err, lock)
		}
	})

	// No Swift toolchain is installed for these tests: the target is asked
	// what SwiftPM asks.
	t.Run("swift", func(t *testing.T) {
		archive := fakeupstream.SwiftPackage(t, "db", "1.0.0")
		put("spm/corp/db/1.0.0.zip", archive)
		// The list the target generates leads to the target.
		lists("spm/corp/db", `"url":"`+tgt.url+`/repository/spm/corp/db/1.0.0"`)
		sum := sha256.Sum256(archive)
		lists("spm/corp/db/1.0.0", `"checksum":"`+hex.EncodeToString(sum[:])+`"`)
		// The manifest, which the source read out of the archive.
		lists("spm/corp/db/1.0.0/Package.swift", "// db 1.0.0")
		same("spm/corp/db/1.0.0.zip", archive)
	})

	t.Run("conan", func(t *testing.T) {
		recipe := fakeupstream.ConanRecipe(t, conanfile("corpplain", "corpplain 1.0"), nil, map[string]string{"a.h": "//\n"})
		dir := fakeupstream.ConanDir("corpplain/1.0") + "/revisions/" + recipe.Revision + "/files/"
		for _, f := range []string{"conan_sources.tgz", "conanfile.py", "conanmanifest.txt"} {
			put("cpp/"+dir+f, recipe.Files[f])
		}
		lists("cpp/v2/conans/corpplain/1.0/_/_/latest", recipe.Revision)
		lists("cpp/v2/conans/search?q=corpplain/*", "corpplain/1.0")
		for _, f := range []string{"conan_sources.tgz", "conanfile.py", "conanmanifest.txt"} {
			same("cpp/"+dir+f, recipe.Files[f])
		}

		conan, ok := client("conan", "STOWHOUSE_REQUIRE_CONAN")
		if !ok {
			return
		}
		home := t.TempDir()
		run := func(args ...string) string {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), conan, args...) //nolint:gosec // Test runs the client under test.
			cmd.Dir = home
			// PYTHONUSERBASE: a conan installed for the user is found
			// under the home the test replaces.
			cmd.Env = []string{"HOME=" + home, "CONAN_HOME=" + home, "PATH=" + os.Getenv("PATH"), "TMPDIR=" + t.TempDir(), "NO_COLOR=1", "CONAN_NON_INTERACTIVE=1",
				"PYTHONUSERBASE=" + filepath.Join(os.Getenv("HOME"), ".local")}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("conan %s: %v\n%s", strings.Join(args, " "), err, out)
			}
			return string(out)
		}
		run("remote", "add", "stow", tgt.url+"/repository/cpp", "--index", "0")
		run("remote", "disable", "conancenter")
		run("remote", "login", "stow", "token", "-p", reader)
		run("download", "corpplain/1.0", "-r", "stow", "--only-recipe")
		if out := run("list", "corpplain/1.0#*"); !strings.Contains(out, recipe.Revision) {
			t.Errorf("conan downloaded another recipe than the published one:\n%s", out)
		}
	})

	t.Run("terraform", func(t *testing.T) {
		const plat = "linux_amd64"
		file := fakeupstream.TerraformFile("corp/db", "1.0.0", plat)
		zip := fakeupstream.TerraformZip(t, "db", "1.0.0", "hosted")
		module := fakeupstream.TerraformModule(t, ".tar.gz", "one")
		put("tf/v1/providers/corp/db/1.0.0/"+file, zip)
		put("tf/v1/modules/corp/net/aws/1.0.0/module.tar.gz", module)
		lists("tf/v1/providers/corp/db/versions", `"1.0.0"`)
		lists("tf/v1/modules/corp/net/aws/versions", `"1.0.0"`)
		same("tf/v1/providers/corp/db/1.0.0/"+file, zip)
		// What terraform verifies a provider with: the checksums, signed
		// by the key the registry names. Both are the target's.
		var dl struct {
			SHASumsURL          string `json:"shasums_url"`
			SHASumsSignatureURL string `json:"shasums_signature_url"`
		}
		doc := served("tf/v1/providers/corp/db/1.0.0/download/linux/amd64")
		if err := json.Unmarshal(doc, &dl); err != nil || dl.SHASumsURL == "" || dl.SHASumsSignatureURL == "" {
			t.Fatalf("the target's download document: %v\n%s", err, doc)
		}
		// The links are relative to the document.
		rel := func(u string) string {
			t.Helper()
			at, err := (&url.URL{Path: "/repository/tf/v1/providers/corp/db/1.0.0/download/linux/amd64"}).Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			return strings.TrimPrefix(at.RequestURI(), "/repository/")
		}
		ownDetached("the provider's SHA256SUMS.sig", served(rel(dl.SHASumsURL)), served(rel(dl.SHASumsSignatureURL)))
	})

	// What the target served it holds because it was told: a round of its
	// own is an hour away.
	for _, name := range replFmtNames {
		if metric(t, tgt, "stowhouse_replication_notifications_received_total", `repo="`+name+`"`, `result="pulling"`) < 1 {
			t.Errorf("%s was not pulled on a notification", name)
		}
	}
	if metric(t, src, "stowhouse_replication_notifications_sent_total", `target="mirror"`, `result="delivered"`) < 1 {
		t.Error("the source counts no delivered notification")
	}

	// A delete on the source is one on the target, in a format whose
	// index is generated.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, src.url+"/repository/charts/charts/app/app-1.0.0.tgz", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+rw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("DELETE of the chart on the source = %d", resp.StatusCode)
	}
	eventually(t, "the delete replicated", tgt, func() bool {
		code, _ := fetch("charts/charts/app/app-1.0.0.tgz")
		_, index := fetch("charts/index.yaml")
		return code == http.StatusNotFound && !strings.Contains(string(index), "app-1.0.0.tgz")
	})
}

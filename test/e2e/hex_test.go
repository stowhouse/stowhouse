//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// requireMixEnv, set to "1", fails the test of mix itself where it would
// skip for want of mix.
const requireMixEnv = "STOWHOUSE_REQUIRE_MIX"

// hexKeyEnv holds the key the node's hex repositories sign with.
const hexKeyEnv = "STOWHOUSE_E2E_HEX_KEY"

// hexConfig is a node with a proxy of a Hex repository, a hosted
// repository and a group of both. %[1]s is the upstream's URL, %[2]s and
// %[3]s the sha256 of a token that may write and of one that may only
// read, %[4]q the upstream's public key. The doubled verbs are boot's.
const hexConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: hexpm
    format: hex
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-evil, no-old]
    hex: {signing_key_env: ` + hexKeyEnv + `, keys: [%[4]q]}
  - {name: hexint, format: hex, type: hosted, hex: {signing_key_env: ` + hexKeyEnv + `}}
  - name: stowhex
    format: hex
    type: group
    group: {members: [hexint, hexpm], writable_member: hexint}
    hex: {signing_key_env: ` + hexKeyEnv + `}
policy:
  rules:
    - name: no-evil
      type: package-list
      package_list: {deny: [{ecosystem: hex, packages: ["evil*"], reason: not here}]}
    - name: no-old
      type: package-list
      package_list: {deny: [{ecosystem: hex, packages: ["**"], versions: ["<1.0.0"], reason: too old}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// hexDo sends a request to a repository path of n as mix does: with the
// token as the whole Authorization header.
func hexDo(t *testing.T, n *node, method, path, token string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, n.url+"/repository/"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", token)
	req.Header.Set("Accept", "application/vnd.hex+erlang")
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

// hexUpstream is a repository with packages policy allows and refuses.
func hexUpstream(t *testing.T) *fakeupstream.Hex {
	t.Helper()
	up := fakeupstream.NewHex(t)
	up.Add(t, fakeupstream.HexPackage{Name: "alpha", Version: "1.2.0", Licences: []string{"MIT"}, Requirements: []fakeupstream.HexRequirement{{Package: "base0", Requirement: "~> 1.4"}}})
	up.Add(t, fakeupstream.HexPackage{Name: "alpha", Version: "0.9.0", Licences: []string{"MIT"}})
	up.Add(t, fakeupstream.HexPackage{Name: "base0", Version: "1.4.1", Licences: []string{"Apache-2.0"}})
	up.Add(t, fakeupstream.HexPackage{Name: "evil_pkg", Version: "1.0.0"})
	up.Add(t, fakeupstream.HexPackage{Name: "corpkit", Version: "9.0.0"}) // A public package with an internal name.
	return up
}

// hexFields calls each with the fields of a protobuf message.
func hexFields(t *testing.T, b []byte, each func(n protowire.Number, v []byte)) {
	t.Helper()
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			t.Fatalf("not protobuf: %v", protowire.ParseError(n))
		}
		b = b[n:]
		var v []byte
		if typ == protowire.BytesType {
			v, n = protowire.ConsumeBytes(b)
		} else {
			n = protowire.ConsumeFieldValue(num, typ, b)
		}
		if n < 0 {
			t.Fatalf("not protobuf: %v", protowire.ParseError(n))
		}
		b = b[n:]
		each(num, v)
	}
}

// hexRelease is what a client reads of a release in the registry.
type hexRelease struct{ inner, outer []byte }

// hexPackage reads /packages/<name> of repo as a Hex client does: it
// unpacks the resource, checks its signature with the repository's
// /public_key and that it is of the repository and package asked, and
// returns the releases by version.
func hexPackage(t *testing.T, n *node, repo, name, token string) map[string]hexRelease {
	t.Helper()
	status, key := hexDo(t, n, http.MethodGet, repo+"/public_key", token, nil)
	block, _ := pem.Decode(key)
	if status != http.StatusOK || block == nil {
		t.Fatalf("%s/public_key = %d %s", repo, status, key)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	status, body := hexDo(t, n, http.MethodGet, repo+"/packages/"+name, token, nil)
	if status != http.StatusOK {
		t.Fatalf("%s/packages/%s = %d %s", repo, name, status, body)
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var payload, signature []byte
	hexFields(t, signed, func(f protowire.Number, v []byte) {
		switch f {
		case 1:
			payload = v
		case 2:
			signature = v
		}
	})
	sum := sha512.Sum512(payload)
	if err := rsa.VerifyPKCS1v15(parsed.(*rsa.PublicKey), crypto.SHA512, sum[:], signature); err != nil {
		t.Fatalf("%s/packages/%s is not signed by the repository's key: %v", repo, name, err)
	}
	out := map[string]hexRelease{}
	var gotName, gotRepo string
	hexFields(t, payload, func(f protowire.Number, v []byte) {
		switch f {
		case 1:
			var vers string
			var rel hexRelease
			hexFields(t, v, func(f protowire.Number, v []byte) {
				switch f {
				case 1:
					vers = string(v)
				case 2:
					rel.inner = v
				case 5:
					rel.outer = v
				}
			})
			out[vers] = rel
		case 2:
			gotName = string(v)
		case 3:
			gotRepo = string(v)
		}
	})
	if gotName != name || gotRepo != repo {
		t.Fatalf("%s/packages/%s states the package %q of the repository %q", repo, name, gotName, gotRepo)
	}
	return out
}

// hexFetch downloads a release's tarball and checks it against the outer
// checksum of the registry, as a client does.
func hexFetch(t *testing.T, n *node, repo, name, vers, token string) []byte {
	t.Helper()
	rel, ok := hexPackage(t, n, repo, name, token)[vers]
	if !ok {
		t.Fatalf("%s: the registry has no release %s of %s", repo, vers, name)
	}
	status, b := hexDo(t, n, http.MethodGet, repo+"/tarballs/"+name+"-"+vers+".tar", token, nil)
	if status != http.StatusOK {
		t.Fatalf("%s %s-%s.tar = %d %s", repo, name, vers, status, b)
	}
	if sum := sha256.Sum256(b); !bytes.Equal(sum[:], rel.outer) {
		t.Fatalf("%s: %s-%s.tar does not have the outer checksum of the registry", repo, name, vers)
	}
	return b
}

func hexVersions(m map[string]hexRelease) string {
	out := make([]string, 0, len(m))
	for v := range m {
		out = append(out, v)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func hexBoot(t *testing.T) (n *node, up *fakeupstream.Hex, write, read string) {
	t.Helper()
	up = hexUpstream(t)
	write, writeSum := newToken(t)
	read, readSum := newToken(t)
	n = boot(t, fmt.Sprintf(hexConfig, up.URL, writeSum, readSum, up.PublicKey(t)), 60*time.Second,
		hexKeyEnv+"="+fakeupstream.HexPrivatePEM(t, fakeupstream.HexKey(t)))
	return n, up, write, read
}

// TestExitHexProtocol reads a proxy, a hosted repository and a group of
// both over HTTP with the requests of mix deps.get, verifying what a Hex
// client verifies, and publishes with the request of mix hex.publish.
func TestExitHexProtocol(t *testing.T) {
	t.Parallel()
	n, up, write, read := hexBoot(t)

	if got := hexVersions(hexPackage(t, n, "hexpm", "alpha", read)); got != "1.2.0" {
		t.Errorf("the proxy's releases of alpha: %q", got)
	}
	hexFetch(t, n, "hexpm", "alpha", "1.2.0", read)
	if status, _ := hexDo(t, n, http.MethodGet, "hexpm/tarballs/alpha-0.9.0.tar", read, nil); status != http.StatusForbidden {
		t.Errorf("a refused version = %d", status)
	}
	n.requireRefusal(t, "hex:alpha@0.9.0", "no-old", "too old")
	if got := hexVersions(hexPackage(t, n, "hexpm", "evil_pkg", read)); got != "" {
		t.Errorf("the proxy's releases of a refused package: %q", got)
	}
	if status, _ := hexDo(t, n, http.MethodGet, "hexpm/packages/alpha", "stw_"+strings.Repeat("0", 40), nil); status != http.StatusUnauthorized {
		t.Errorf("a key nobody has = %d", status)
	}

	// A registry the upstream's key did not sign is not served.
	other := fakeupstream.HexKey(t)
	for other.Equal(up.Key()) {
		other = fakeupstream.HexKey(t)
	}
	forged := fakeupstream.HexPackagePayload("base0", "hexpm", []*fakeupstream.HexRelease{{Version: "6.6.6", Inner: make([]byte, 32), Outer: make([]byte, 32)}})
	up.SetRaw("packages/base0", fakeupstream.HexSigned(t, other, forged))
	if status, b := hexDo(t, n, http.MethodGet, "hexpm/packages/base0", read, nil); status != http.StatusBadGateway {
		t.Errorf("a registry resource signed by another key = %d %s", status, b)
	}
	up.SetRaw("packages/base0", nil)

	// A publish through the group is the hosted member's, and its name is
	// no longer the public package's.
	pkg, _, _ := fakeupstream.HexTarball(t, fakeupstream.HexPackage{Name: "corpkit", Version: "1.0.0", Licences: []string{"MIT"}})
	if status, b := hexDo(t, n, http.MethodPost, "stowhex/api/packages/corpkit/releases", read, pkg); status != http.StatusForbidden {
		t.Errorf("a publish with a key that may only read = %d %s", status, b)
	}
	if status, b := hexDo(t, n, http.MethodPost, "stowhex/api/packages/corpkit/releases", write, pkg); status != http.StatusCreated {
		t.Fatalf("publish = %d %s", status, b)
	}
	if got := hexVersions(hexPackage(t, n, "stowhex", "corpkit", read)); got != "1.0.0" {
		t.Errorf("the group's releases of corpkit: %q", got)
	}
	if got := hexFetch(t, n, "stowhex", "corpkit", "1.0.0", read); !bytes.Equal(got, pkg) {
		t.Error("the group does not serve what was published")
	}
	hexFetch(t, n, "stowhex", "alpha", "1.2.0", read)
	hexFetch(t, n, "stowhex", "base0", "1.4.1", read)
	if status, _ := hexDo(t, n, http.MethodGet, "stowhex/tarballs/corpkit-9.0.0.tar", read, nil); status != http.StatusNotFound {
		t.Errorf("the public package of an internal name = %d", status)
	}
	if !slices.ContainsFunc(n.audit(t), func(l auditLine) bool {
		return l.Action == "hosted_publish" && l.Coords == "hex:corpkit@1.0.0" && l.Principal == "publisher"
	}) {
		t.Error("audit log lacks the publish of corpkit 1.0.0")
	}
}

// TestExitHexWithMix fetches dependencies with mix itself, through the
// group, configured as the client setup page says. It needs mix with Hex
// installed (mix local.hex).
func TestExitHexWithMix(t *testing.T) {
	t.Parallel()
	mix, err := exec.LookPath("mix")
	if err != nil {
		if os.Getenv(requireMixEnv) == "1" || os.Getenv(testutil.RequireClientsEnv) == "1" {
			t.Fatal("mix is not on PATH")
		}
		t.Skip("mix is not on PATH")
	}
	n, _, write, read := hexBoot(t)
	pkg, _, _ := fakeupstream.HexTarball(t, fakeupstream.HexPackage{Name: "corpkit", Version: "1.0.0", Licences: []string{"MIT"}})
	if status, b := hexDo(t, n, http.MethodPost, "stowhex/api/packages/corpkit/releases", write, pkg); status != http.StatusCreated {
		t.Fatalf("publish = %d %s", status, b)
	}

	home := t.TempDir()
	project := filepath.Join(home, "app")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	status, key := hexDo(t, n, http.MethodGet, "stowhex/public_key", read, nil)
	if status != http.StatusOK {
		t.Fatalf("public_key = %d", status)
	}
	keyFile := filepath.Join(home, "stowhouse.pem")
	mixExs := `defmodule App.MixProject do
  use Mix.Project

  def project do
    [app: :app, version: "0.1.0", deps: [{:alpha, "~> 1.0", repo: "stowhex"}, {:corpkit, "1.0.0", repo: "stowhex"}]]
  end
end
`
	for path, content := range map[string]string{keyFile: string(key), filepath.Join(project, "mix.exs"): mixExs} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), mix, args...) //nolint:gosec // Test runs the mix found on PATH.
		cmd.Dir = project
		cmd.Env = append([]string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH"), "HEX_HOME=" + filepath.Join(home, "hex"), "MIX_ENV=dev",
			"HEX_OFFLINE=0", "HEX_UNSAFE_HTTPS=0", "LC_ALL=C.UTF-8", "STOWHOUSE_TOKEN=" + read}, testutil.LoaderEnv()...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mix %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	run("hex.repo", "add", "stowhex", n.url+"/repository/stowhex", "--public-key", keyFile, "--auth-key", read)
	run("deps.get")
	lock, err := os.ReadFile(filepath.Join(project, "mix.lock"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"alpha": {:hex, :alpha, "1.2.0"`, `"base0": {:hex, :base0, "1.4.1"`, `"corpkit": {:hex, :corpkit, "1.0.0"`, `"stowhex"`} {
		if !strings.Contains(string(lock), want) {
			t.Errorf("mix.lock lacks %s:\n%s", want, lock)
		}
	}
	if _, err := os.Stat(filepath.Join(project, "deps", "alpha", "mix.exs")); err != nil {
		t.Errorf("alpha was not unpacked: %v", err)
	}
}

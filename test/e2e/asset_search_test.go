//go:build e2e

package e2e

import (
	"crypto/sha1" //nolint:gosec // What a Maven user searches by.
	"encoding/hex"
	"encoding/json"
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

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// assetSearchConfig is a node with a proxy of each format whose packages
// are found once a file of them is cached, and a hosted repository.
// %[1]s to %[4]s are the maven, oci, apt and rpm upstreams, %[5]s and
// %[6]s the archives' keys, and %[7]s and %[8]s the sha256 of an admin's
// token and of a client's, and %[9]s the node's own URL; the doubled verbs
// are boot's.
const assetSearchConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[9]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: central, format: maven, type: proxy, upstream: {url: %[1]q}}
  - {name: images, format: oci, type: proxy, upstream: {url: %[2]q}}
  - {name: debian, format: apt, type: proxy, upstream: {url: %[3]q}, apt: {keyring_files: [%[5]q], distributions: [bookworm]}}
  - {name: fedora, format: rpm, type: proxy, upstream: {url: %[4]q}, rpm: {keyring_files: [%[6]q]}}
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: admin, sha256: %[7]s, repositories: ["*"], scopes: [read, admin]}
    - {name: e2e, sha256: %[8]s, repositories: ["*"], scopes: [read, write]}
ui: {enabled: true, local_users: {enabled: true}}
`

// TestAssetSearch fetches files through a maven, an oci, an apt and an rpm
// proxy with curl and crane and uploads one, and finds them all with curl:
// the packages by what the files say of them, and the files by the
// checksums sha256sum and sha1sum print and by name, group and version, a
// page at a time.
func TestAssetSearch(t *testing.T) {
	t.Parallel()
	curl, crane := testutil.LookClient(t, "curl"), testutil.LookClient(t, "crane")
	maven, images := fakeupstream.NewMaven(t), fakeupstream.NewOCI(t)
	for _, v := range []string{"1.9", "1.10"} {
		maven.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: v})
	}
	maven.SetFile("org/example/lib/1.10/lib-1.10.pom", []byte(`<project><artifactId>lib</artifactId><description>Counts gizmos</description></project>`), time.Now())
	images.AddImage(t, "team/gizmo", "v1", "linux/amd64")
	apt, rpm := fakeupstream.NewApt(t, fakeupstream.AptOptions{}), fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	apt.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	apt.Publish(t)
	rpm.Add(fakeupstream.RPMPackage{Name: "greet", Version: "2.12", Release: "1.fc40", Arch: "noarch", Body: fakeupstream.BuildRPM(t,
		fakeupstream.RPMSpec{Name: "greet", Version: "2.12", Release: "1.fc40", Arch: "noarch", Summary: "Greets a gizmo"})})
	rpm.Publish(t)
	dir := t.TempDir()
	aptKey, rpmKey := filepath.Join(dir, "apt.gpg"), filepath.Join(dir, "rpm.gpg")
	for p, k := range map[string][]byte{aptKey: apt.Key.PublicKey(t), rpmKey: rpm.Key.PublicKey(t)} {
		if err := os.WriteFile(p, k, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	adminToken, adminSum := newToken(t)
	token, sum := newToken(t)
	n := bootAt(t, func(baseURL string) string {
		return fmt.Sprintf(assetSearchConfig, maven.URL, images.URL, apt.URL, rpm.URL, aptKey, rpmKey, adminSum, sum, baseURL)
	}, 60*time.Second)

	run := func(args ...string) (string, error) {
		b, err := exec.CommandContext(t.Context(), curl, append([]string{"-sS", "--max-time", "30"}, args...)...).CombinedOutput() //nolint:gosec // The test's own arguments.
		return string(b), err
	}
	fetch := func(path string) []byte {
		t.Helper()
		out := filepath.Join(dir, "file")
		if b, err := run("-f", "-u", "e2e:"+token, "-o", out, n.url+path); err != nil {
			t.Fatalf("curl %s: %v\n%s", path, err, b)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	fetch("/repository/central/org/example/lib/1.10/lib-1.10.pom")
	jar := fetch("/repository/central/org/example/lib/1.10/lib-1.10.jar")
	fetch("/repository/central/org/example/lib/1.9/lib-1.9.jar")
	fetch("/repository/debian/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"))
	fetch("/repository/fedora/" + fakeupstream.RPMPath("greet", "2.12", "1.fc40", "noarch"))
	c := newCraneEnv(t, crane, n.url, token)
	if out, err := c.run(t, "pull", c.ref("images", "team/gizmo:v1"), filepath.Join(dir, "image.tar")); err != nil {
		t.Fatalf("crane pull: %v\n%s", err, out)
	}
	digest, err := c.run(t, "digest", c.ref("images", "team/gizmo:v1"))
	if err != nil {
		t.Fatalf("crane digest: %v\n%s", err, digest)
	}
	digest = strings.TrimSpace(digest)
	// The jar again, under a name that says nothing.
	upload := filepath.Join(dir, "upload")
	if err := os.WriteFile(upload, jar, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run("-f", "-u", "e2e:"+token, "-T", upload, n.url+"/repository/files/attic/old.bin"); err != nil {
		t.Fatalf("upload: %v\n%s", err, out)
	}

	type asset struct{ Repository, Name, Version, Path, SHA256, SHA1 string }
	search := func(q url.Values) (found []string, next string) {
		t.Helper()
		out, err := run("-f", "-H", "Authorization: Bearer "+adminToken, n.url+"/api/v1/search/assets?"+q.Encode())
		var page struct {
			Assets []asset
			Next   string
		}
		if err == nil {
			err = json.Unmarshal([]byte(out), &page)
		}
		if err != nil {
			t.Fatalf("search %v: %v\n%s", q, err, out)
		}
		for _, a := range page.Assets {
			found = append(found, a.Repository+" "+a.Name+" "+a.Path)
		}
		return found, page.Next
	}
	h1 := sha1.Sum(jar) //nolint:gosec // As above.
	const jar10, jar9, pom = "central org.example:lib lib-1.10.jar", "central org.example:lib lib-1.9.jar", "central org.example:lib lib-1.10.pom"
	for _, tt := range []struct {
		q    url.Values
		want []string
	}{
		{url.Values{"sha256": {blob.Sum(jar).Hex()}}, []string{"files attic/old.bin attic/old.bin", jar10}},
		{url.Values{"sha1": {hex.EncodeToString(h1[:])}}, []string{"files attic/old.bin attic/old.bin", jar10}},
		{url.Values{"sha256": {digest}}, []string{"images team/gizmo manifest"}},
		{url.Values{"group": {"org.example"}, "name": {"lib"}}, []string{jar10, pom, jar9}},
		{url.Values{"name": {"lib"}, "version": {"1.10"}, "sort": {"-name"}}, []string{pom, jar10}},
		{url.Values{"name": {"hello"}, "format": {"apt"}}, []string{"debian hello " + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")}},
		{url.Values{"name": {"gre*"}}, []string{"fedora greet " + fakeupstream.RPMPath("greet", "2.12", "1.fc40", "noarch")}},
		{url.Values{"name": {"gizmo"}, "version": {"v1"}}, []string{"images team/gizmo manifest"}},
		{url.Values{"sha1": {strings.Repeat("a", 40)}}, nil},
	} {
		if got, next := search(tt.q); !slices.Equal(got, tt.want) || next != "" {
			t.Errorf("search %v = %q, %q; want %q", tt.q, got, next, tt.want)
		}
	}
	var paged []string
	for q := (url.Values{"name": {"lib"}, "limit": {"1"}}); len(paged) < 10; {
		page, next := search(q)
		paged = append(paged, page...)
		if next == "" {
			break
		}
		q.Set("after", next)
	}
	if !slices.Equal(paged, []string{jar10, pom, jar9}) {
		t.Errorf("one at a time: %q", paged)
	}

	// Packages, by what the cached files say of them.
	packages := func(q string) string {
		out, err := run("-f", "-H", "Authorization: Bearer "+adminToken, n.url+"/api/v1/search?q="+q)
		var page struct {
			Results []struct{ Repository, Name, Version, Description string }
		}
		if err == nil {
			err = json.Unmarshal([]byte(out), &page)
		}
		if err != nil {
			t.Fatalf("package search: %v\n%s", err, out)
		}
		var found []string
		for _, r := range page.Results {
			found = append(found, fmt.Sprintf("%s %s@%s %s", r.Repository, r.Name, r.Version, r.Description))
		}
		slices.Sort(found)
		return strings.Join(found, "\n")
	}
	for q, want := range map[string]string{
		"counts": "central org.example:lib@1.10 Counts gizmos",
		"hello":  "debian hello@2.10-3 test package",
		"greet":  "fedora greet@2.12-1.fc40.noarch Greets a gizmo",
		"team":   "images team/gizmo@ ",
	} {
		eventually(t, "package search for "+q, n, func() bool { return packages(q) == want })
	}

	// What is no search, and who may not.
	for _, tt := range []struct {
		query, token string
		want         int
	}{
		{"", adminToken, http.StatusBadRequest},
		{"?sha256=abc", adminToken, http.StatusBadRequest},
		{"?name=lib", token, http.StatusForbidden},
		{"?name=lib", "", http.StatusUnauthorized},
	} {
		args := []string{"-o", os.DevNull, "-w", "%{http_code}", n.url + "/api/v1/search/assets" + tt.query}
		if tt.token != "" {
			args = append(args, "-H", "Authorization: Bearer "+tt.token)
		}
		if got, err := run(args...); err != nil || got != fmt.Sprint(tt.want) {
			t.Errorf("GET %q = %s, %v; want %d", tt.query, got, err, tt.want)
		}
	}
}

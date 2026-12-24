//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// aptFlatConfig is a node with two apt proxies of the archive %[1]q,
// verified against the keyring file %[2]q and open to anonymous reads:
// "flat" of its flat directory at the URL itself, and "debian" of its
// bookworm distribution. The doubled verbs are boot's.
const aptFlatConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: flat
    format: apt
    type: proxy
    upstream: {url: %[1]q}
    apt: {keyring_files: [%[2]q], flat: ["."]}
  - name: debian
    format: apt
    type: proxy
    upstream: {url: %[1]q}
    apt: {keyring_files: [%[2]q], distributions: [bookworm], architectures: [amd64]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth: {anonymous_read: true}
`

// TestAptFlatAndSource is the end-to-end test of the apt proxy's flat
// repositories and source packages (ADR 0037 as amended): a node serves a
// flat directory's verified release, index, package and source package
// files, and a distribution's source package from pool/; then, when
// apt-get is on PATH, real apt updates from "deb <url> ./" and from
// deb-src lines and downloads a package and both source packages.
func TestAptFlatAndSource(t *testing.T) {
	t.Parallel()
	up := fakeupstream.NewApt(t, fakeupstream.AptOptions{ValidFor: 24 * time.Hour})
	flatSource := map[string][]byte{
		"greet_1.0.dsc":    []byte("Format: 3.0 (native)\nSource: greet\nVersion: 1.0\n"),
		"greet_1.0.tar.xz": []byte("the source of greet 1.0"),
	}
	up.AddFlat(t, ".", "greet", "1.0", "amd64", nil)
	up.AddFlatSource(".", "greet", "1.0", flatSource)
	poolSource := map[string][]byte{
		"hello_2.10-3.dsc":           []byte("Format: 3.0 (quilt)\nSource: hello\nVersion: 2.10-3\n"),
		"hello_2.10.orig.tar.gz":     []byte("the upstream tarball of hello 2.10"),
		"hello_2.10-3.debian.tar.xz": []byte("the Debian changes of hello 2.10-3"),
	}
	up.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	up.AddSource("bookworm", "main", "hello", "2.10-3", poolSource)
	up.Publish(t)
	keyring := filepath.Join(t.TempDir(), "archive.gpg")
	if err := os.WriteFile(keyring, up.Key.PublicKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	n := boot(t, fmt.Sprintf(aptFlatConfig, up.URL, keyring), 60*time.Second)
	flat, debian := n.url+"/repository/flat", n.url+"/repository/debian"

	if in := httpGet(t, flat+"/InRelease", http.StatusOK); !bytes.Equal(in, up.File("InRelease")) {
		t.Error("the flat InRelease is not the archive's bytes")
	}
	// apt asks for <url>/./InRelease: the server redirects to the clean
	// path.
	if in := httpGet(t, flat+"/./InRelease", http.StatusOK); !bytes.Equal(in, up.File("InRelease")) {
		t.Error("the flat InRelease asked as ./InRelease is not the archive's bytes")
	}
	httpGet(t, flat+"/Packages.gz", http.StatusOK)
	deb := fakeupstream.FlatDebPath(".", "greet", "1.0", "amd64")
	if body := httpGet(t, flat+"/"+deb, http.StatusOK); !bytes.Equal(body, up.File(deb)) {
		t.Error("the flat .deb is not the archive's bytes")
	}
	if !aptServed(t, n, "apt:greet@1.0") {
		t.Error("no serve audit event for apt:greet@1.0")
	}
	aptResume(t, flat+"/"+deb, up.File(deb))
	for name, want := range flatSource {
		if body := httpGet(t, flat+"/"+name, http.StatusOK); !bytes.Equal(body, want) {
			t.Errorf("flat source file %s is not the archive's bytes", name)
		}
	}
	httpGet(t, flat+"/unlisted_1.0_amd64.deb", http.StatusNotFound)
	httpGet(t, flat+"/dists/bookworm/InRelease", http.StatusNotFound)

	dir := fakeupstream.SourceDir("main", "hello")
	for name, want := range poolSource {
		if body := httpGet(t, debian+"/"+dir+"/"+name, http.StatusOK); !bytes.Equal(body, want) {
			t.Errorf("pool source file %s is not the archive's bytes", name)
		}
	}
	if !aptServed(t, n, "apt:hello@2.10-3") {
		t.Error("no serve audit event for apt:hello@2.10-3")
	}
	httpGet(t, debian+"/"+dir+"/hello_9.9.dsc", http.StatusNotFound)

	run := aptRunner(t, fmt.Sprintf("deb [arch=amd64 signed-by=%[1]s] %[2]s ./\ndeb-src [signed-by=%[1]s] %[2]s ./\ndeb-src [signed-by=%[1]s] %[3]s bookworm main\n", keyring, flat, debian))
	if run == nil {
		return
	}
	if out, err := run("", "update"); err != nil || strings.Contains(out, "W: ") || strings.Contains(out, "E: ") {
		t.Fatalf("apt-get update: %v\n%s", err, out)
	}
	dl := t.TempDir()
	if out, err := run(dl, "download", "greet"); err != nil {
		t.Fatalf("apt-get download greet: %v\n%s", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(dl, "greet_1.0_amd64.deb")); err != nil || !bytes.Equal(got, up.File(deb)) {
		t.Errorf("apt downloaded other bytes than the archive's greet .deb: %v", err)
	}
	for src, files := range map[string]map[string][]byte{"greet": flatSource, "hello": poolSource} {
		if out, err := run(dl, "source", "--download-only", src); err != nil || strings.Contains(out, "E: ") {
			t.Fatalf("apt-get source %s: %v\n%s", src, err, out)
		}
		for name, want := range files {
			if got, err := os.ReadFile(filepath.Join(dl, name)); err != nil || !bytes.Equal(got, want) {
				t.Errorf("apt-get source %s left other bytes for %s: %v", src, name, err)
			}
		}
	}
	t.Logf("apt-get update from a flat repository, download, and source from a flat directory and from pool/ through stowhouse")
}

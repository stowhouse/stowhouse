package apt

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// aptClient runs real apt-get against a proxy repository, on a private
// root that touches nothing of the host's. The test is skipped when
// apt-get is not on PATH.
type aptClient struct {
	t      *testing.T
	bin    string
	root   string
	prefix []string
}

// newAptClient prepares the private root with sources, the lines of
// sources.list, in which KEYRING stands for the archive key's file.
func newAptClient(t *testing.T, e *env, sources string) *aptClient {
	t.Helper()
	bin, err := exec.LookPath("apt-get")
	if err != nil {
		t.Skip("apt-get is not on PATH")
	}
	root := t.TempDir()
	for _, d := range []string{"etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d", "etc/apt/sources.list.d",
		"var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg", "work"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	keyring := filepath.Join(root, "k.asc")
	for name, b := range map[string][]byte{
		keyring: e.up.Key.ArmoredPublicKey(t),
		filepath.Join(root, "etc/apt/sources.list"): []byte(strings.ReplaceAll(sources, "KEYRING", keyring)),
		filepath.Join(root, "var/lib/dpkg/status"):  nil,
	} {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &aptClient{t: t, bin: bin, root: root, prefix: []string{"-o", "Dir=" + root, "-o", "Dir::State::status=" + filepath.Join(root, "var/lib/dpkg/status"),
		"-o", "Debug::NoLocking=1", "-o", "APT::Architecture=amd64", "-o", "APT::Architectures=amd64", "-o", "Acquire::Languages=none",
		"-o", "Acquire::Retries=0", "-o", "Acquire::http::Proxy=false"}}
	if os.Getuid() == 0 {
		// As root apt drops to the _apt user for downloads, which cannot
		// write the test's private directories.
		c.prefix = append(c.prefix, "-o", "APT::Sandbox::User=root")
	}
	return c
}

// run runs apt-get with args in the client's work directory and fails
// the test on an error or a warning.
func (c *aptClient) run(args ...string) {
	c.t.Helper()
	cmd := exec.CommandContext(c.t.Context(), c.bin, append(c.prefix, args...)...) //nolint:gosec // apt-get from PATH, with the test's own arguments.
	cmd.Dir = filepath.Join(c.root, "work")
	cmd.Env = append(os.Environ(), "no_proxy=127.0.0.1", "NO_PROXY=127.0.0.1")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(out), "W: ") || strings.Contains(string(out), "E: ") {
		c.t.Fatalf("apt-get %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// file returns a file apt-get left in the work directory.
func (c *aptClient) file(name string) []byte {
	c.t.Helper()
	b, err := os.ReadFile(filepath.Join(c.root, "work", name))
	if err != nil {
		c.t.Fatal(err)
	}
	return b
}

// Real apt-get uses a flat repository through the proxy: "deb <url> ./"
// updates, a package downloads and passes apt's own hash check, and so
// do the files of a source package ("deb-src <url> ./").
func TestAptClientFlatRepository(t *testing.T) {
	e := newEnv(t, envOptions{flat: []string{"."}, populate: flatPackages(".")})
	c := newAptClient(t, e, "deb [signed-by=KEYRING] "+e.repoURL+" ./\ndeb-src [signed-by=KEYRING] "+e.repoURL+" ./\n")
	c.run("update")
	c.run("download", "hello")
	if got, want := c.file("hello_1.0_amd64.deb"), e.up.File("hello_1.0_amd64.deb"); !bytes.Equal(got, want) {
		t.Errorf("apt-get download left %d bytes, the archive has %d", len(got), len(want))
	}
	c.run("source", "--download-only", "hello")
	for name, want := range flatSource {
		if got := c.file(name); !bytes.Equal(got, want) {
			t.Errorf("apt-get source left %q for %s", got, name)
		}
	}
	if !auditHas(t, e, "serve", "apt:hello@1.0", "", "") {
		t.Errorf("no serve event: %v", e.audit.Lines(t))
	}
}

// Real apt-get uses a flat directory below the URL: "deb <url> stable/".
func TestAptClientFlatDirectory(t *testing.T) {
	e := newEnv(t, envOptions{flat: []string{"stable"}, populate: flatPackages("stable")})
	c := newAptClient(t, e, "deb [signed-by=KEYRING] "+e.repoURL+" stable/\n")
	c.run("update")
	c.run("download", "hello")
	if got, want := c.file("hello_1.0_amd64.deb"), e.up.File("stable/hello_1.0_amd64.deb"); !bytes.Equal(got, want) {
		t.Errorf("apt-get download left %d bytes, the archive has %d", len(got), len(want))
	}
}

// Real apt-get fetches a source package from pool/ through the proxy
// ("deb-src <url> bookworm main"), and resumes a partial .deb with a
// Range and the If-Range date it was given.
func TestAptClientSourcePackageAndResume(t *testing.T) {
	e := newEnv(t, envOptions{populate: sourcePackages})
	c := newAptClient(t, e, "deb [signed-by=KEYRING] "+e.repoURL+" bookworm main\ndeb-src [signed-by=KEYRING] "+e.repoURL+" bookworm main\n")
	c.run("update")
	c.run("source", "--download-only", "hello=2.10-3")
	for name, want := range sourceFiles("3") {
		if got := c.file(name); !bytes.Equal(got, want) {
			t.Errorf("apt-get source left %q for %s", got, name)
		}
	}

	// A partial download in apt's cache, dated as the proxy dates the
	// file, is continued, not started again.
	p := fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	whole := e.up.File(p)
	head, _ := e.do(t, "HEAD", "/"+p, nil)
	modified, err := parseHTTPTime(head.Header.Get("Last-Modified"))
	if err != nil {
		t.Fatal(err)
	}
	partial := filepath.Join(c.root, "var/cache/apt/archives/partial", "hello_2.10-3_amd64.deb")
	if err := os.WriteFile(partial, whole[:len(whole)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(partial, modified, modified); err != nil {
		t.Fatal(err)
	}
	c.run("install", "--download-only", "-y", "hello=2.10-3")
	got, err := os.ReadFile(filepath.Join(c.root, "var/cache/apt/archives", "hello_2.10-3_amd64.deb"))
	if err != nil || !bytes.Equal(got, whole) {
		t.Fatalf("resumed .deb: %v, %d bytes, want %d", err, len(got), len(whole))
	}
	ranged := false
	for _, l := range e.audit.Lines(t) {
		if n, _ := l["size"].(float64); l["action"] == "serve" && l["coords"] == "apt:hello@2.10-3" && int(n) == len(whole)-len(whole)/2 {
			ranged = true
		}
	}
	if !ranged {
		t.Errorf("no serve event of the remaining %d bytes: apt-get did not resume: %v", len(whole)-len(whole)/2, e.audit.Lines(t))
	}
}

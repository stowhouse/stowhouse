package apt

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// Real apt-get, when it is on PATH, updates from a hosted repository
// while a publish lands between its InRelease and its index request: it
// asks for the index by hash, gets the one its InRelease lists and
// reports no hash mismatch (ADR 0048's by-hash amendment). apt runs on a
// private root and touches nothing of the host's.
func TestHostedByHashAptUpdateRacingPublish(t *testing.T) {
	aptGet, err := exec.LookPath("apt-get")
	if err != nil {
		t.Skip("apt-get is not on PATH")
	}
	e := newHostedEnv(t)
	wantCode(t, "PUT a", e.put("debs", "aa_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "aa", "1.0", "amd64")), http.StatusCreated)
	var mu sync.Mutex
	var reqs []string
	published, publishCode := false, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		// The publish lands after InRelease was served and before the
		// first index request is answered.
		if !published && strings.Contains(r.URL.Path, "/main/binary-") {
			published = true
			rec := e.put("debs", "bb_1.0_amd64.deb", fakeupstream.MinimalDeb(t, "bb", "1.0", "amd64"))
			publishCode = rec.Code
			reqs = append(reqs, "PUBLISH bb -> "+http.StatusText(rec.Code))
		}
		r.Header.Set("Authorization", "Bearer "+tokRead)
		rec := httptest.NewRecorder()
		e.handlers["debs"].ServeHTTP(rec, r)
		reqs = append(reqs, r.Method+" "+r.URL.Path+" -> "+http.StatusText(rec.Code))
		mu.Unlock()
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	defer srv.Close()
	root := t.TempDir()
	for _, d := range []string{"etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d", "etc/apt/sources.list.d",
		"var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	keyring := filepath.Join(root, "k.asc")
	for name, b := range map[string][]byte{
		keyring: e.get("debs", PublicKeyFile),
		filepath.Join(root, "etc/apt/sources.list"): []byte("deb [arch=amd64 signed-by=" + keyring + "] " + srv.URL + "/repository/debs stable main\n"),
		filepath.Join(root, "var/lib/dpkg/status"):  nil,
	} {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-o", "Dir=" + root, "-o", "Dir::State::status=" + filepath.Join(root, "var/lib/dpkg/status"), "-o", "Debug::NoLocking=1",
		"-o", "APT::Architecture=amd64", "-o", "APT::Architectures=amd64", "-o", "Acquire::Languages=none", "-o", "Acquire::Retries=0", "-o", "Acquire::http::Proxy=false"}
	if os.Getuid() == 0 {
		// As root apt drops to the _apt user for downloads, which cannot
		// write the test's private directories.
		args = append(args, "-o", "APT::Sandbox::User=root")
	}
	args = append(args, "update")
	cmd := exec.CommandContext(t.Context(), aptGet, args...)
	cmd.Env = append(os.Environ(), "no_proxy=127.0.0.1", "NO_PROXY=127.0.0.1")
	out, err := cmd.CombinedOutput()
	mu.Lock()
	defer mu.Unlock()
	log := strings.Join(reqs, "\n")
	if err != nil || strings.Contains(string(out), "W: ") || strings.Contains(string(out), "E: ") {
		t.Fatalf("apt-get update: %v\n%s\nrequests:\n%s", err, out, log)
	}
	if publishCode != http.StatusCreated {
		t.Fatalf("the publish racing the update answered %d, want 201:\n%s", publishCode, log)
	}
	if !published || !strings.Contains(log, "/by-hash/SHA256/") || strings.Contains(log, "Not Found") {
		t.Errorf("apt-get update did not fetch its index by hash across the publish:\n%s", log)
	}
}

// Real apt-get, when it is on PATH, updates from a repository with source
// packages, Translation indexes and a Valid-Until, with no warning, and downloads a source package listed in Sources
// (ADR 0060).
func TestHostedSourcesAptClient(t *testing.T) {
	aptGet, err := exec.LookPath("apt-get")
	if err != nil {
		t.Skip("apt-get is not on PATH")
	}
	e := newHostedEnv(t)
	dsc, dscName, orig, deb := helloSource()
	wantCode(t, "PUT hello", e.put("extras", "hello_2.10-3_amd64.deb", testDeb(t, testControl)), http.StatusCreated)
	for _, f := range []srcFile{{dscName, dsc}, orig, deb} {
		wantCode(t, "PUT "+f.name, e.putSource("extras", f.name, f.body), http.StatusCreated)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+tokRead)
		rec := httptest.NewRecorder()
		e.handlers["extras"].ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	defer srv.Close()
	root := t.TempDir()
	for _, d := range []string{"etc/apt/apt.conf.d", "etc/apt/preferences.d", "etc/apt/trusted.gpg.d", "etc/apt/sources.list.d",
		"var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg", "work"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	keyring := filepath.Join(root, "k.asc")
	url := srv.URL + "/repository/extras"
	for name, b := range map[string][]byte{
		keyring: e.get("extras", PublicKeyFile),
		filepath.Join(root, "etc/apt/sources.list"): []byte("deb [arch=amd64 signed-by=" + keyring + "] " + url + " stable main\ndeb-src [signed-by=" + keyring + "] " + url + " stable main\n"),
		filepath.Join(root, "var/lib/dpkg/status"):  nil,
	} {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-o", "Dir=" + root, "-o", "Dir::State::status=" + filepath.Join(root, "var/lib/dpkg/status"), "-o", "Debug::NoLocking=1",
		"-o", "APT::Architecture=amd64", "-o", "APT::Architectures=amd64", "-o", "Acquire::Languages=en", "-o", "Acquire::Retries=0", "-o", "Acquire::http::Proxy=false"}
	if os.Getuid() == 0 {
		args = append(args, "-o", "APT::Sandbox::User=root")
	}
	run := func(dir string, more ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), aptGet, append(slices.Clone(args), more...)...) //nolint:gosec // apt-get, with the arguments this test built.
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "no_proxy=127.0.0.1", "NO_PROXY=127.0.0.1")
		out, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(out), "W: ") || strings.Contains(string(out), "E: ") {
			t.Fatalf("apt-get %v: %v\n%s", more, err, out)
		}
	}
	run(root, "update")
	lists, _ := filepath.Glob(filepath.Join(root, "var/lib/apt/lists/*"))
	got := strings.Join(lists, "\n")
	for _, want := range []string{"_main_source_Sources", "_main_i18n_Translation-en"} {
		if !strings.Contains(got, want) {
			t.Errorf("apt-get update did not fetch %s; lists:\n%s", want, got)
		}
	}
	run(filepath.Join(root, "work"), "source", "--download-only", "hello=2.10-3")
	for _, f := range []string{dscName, orig.name, deb.name} {
		b, err := os.ReadFile(filepath.Join(root, "work", f))
		if err != nil {
			t.Errorf("apt-get source did not download %s: %v", f, err)
		} else if f == orig.name && !bytes.Equal(b, orig.body) {
			t.Errorf("%s = %q", f, b)
		}
	}
}

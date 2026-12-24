package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// secretMount is a directory laid out as the kubelet does a Secret volume:
// each key a link through ..data, which is itself a link to a directory of
// the current version and is replaced by a rename.
type secretMount struct {
	t   *testing.T
	dir string
	n   int
}

func newSecretMount(t *testing.T, files map[string]string) *secretMount {
	t.Helper()
	m := &secretMount{t: t, dir: t.TempDir()}
	m.update(files)
	return m
}

func (m *secretMount) update(files map[string]string) {
	m.t.Helper()
	must := func(err error) {
		m.t.Helper()
		if err != nil {
			m.t.Fatal(err)
		}
	}
	data := filepath.Join(m.dir, "..data")
	old, _ := os.Readlink(data)
	m.n++
	version := fmt.Sprintf("..2026_%d", m.n)
	must(os.Mkdir(filepath.Join(m.dir, version), 0o700))
	for name, content := range files {
		writeFile(m.t, filepath.Join(m.dir, version, name), []byte(content))
	}
	must(os.Symlink(version, data+"_tmp"))
	must(os.Rename(data+"_tmp", data))
	links, err := filepath.Glob(filepath.Join(m.dir, "[^.]*"))
	must(err)
	for _, l := range links {
		if _, ok := files[filepath.Base(l)]; !ok {
			must(os.Remove(l))
		}
	}
	for name := range files {
		if _, err := os.Lstat(filepath.Join(m.dir, name)); err != nil {
			must(os.Symlink(filepath.Join("..data", name), filepath.Join(m.dir, name)))
		}
	}
	if old != "" {
		must(os.RemoveAll(filepath.Join(m.dir, old)))
	}
}

const dirSecret = "dir-s3cret-value"

func openDir(t *testing.T, dir string, log io.Writer) *CredentialDir {
	t.Helper()
	d, err := NewCredentialDir(t.Context(), CredentialDirOptions{
		Config: config.CredentialsDir{Dir: dir, CheckInterval: config.Duration(time.Second)},
		Logger: slog.New(slog.NewTextHandler(log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func info(t *testing.T, d *CredentialDir, name string) CredentialInfo {
	t.Helper()
	infos, _ := d.List()
	for _, i := range infos {
		if i.Name == name {
			return i
		}
	}
	t.Fatalf("no credential %s in %+v", name, infos)
	return CredentialInfo{}
}

func namedRepo(repo, name, url string, realms ...string) config.Repository {
	return config.Repository{Name: repo, Upstream: config.Upstream{URL: url, TokenRealmHosts: realms, Credentials: &config.UpstreamCredentials{Name: name}}}
}

func TestParseCredential(t *testing.T) {
	const hosts = "hosts: [npm.corp.example]\n"
	for _, tc := range []struct {
		name, src string
		want      credentials
		kind      string
	}{
		{"basic", hosts + "username: alice\npassword: " + dirSecret + "\n", credentials{username: "alice", password: dirSecret}, CredentialBasic},
		{"numbers as written", hosts + "username: 007\npassword: 1e3\n", credentials{username: "007", password: "1e3"}, CredentialBasic},
		{"colon in password", hosts + "username: a\npassword: 'b:c d'\n", credentials{username: "a", password: "b:c d"}, CredentialBasic},
		{"token", hosts + "token: " + dirSecret, credentials{token: dirSecret}, CredentialBearer},
		{"block scalar", hosts + "token: |\n  " + dirSecret + "\n", credentials{token: dirSecret}, CredentialBearer},
		{"CRLF", hosts + "token: \"" + dirSecret + "\\r\\n\"\n", credentials{token: dirSecret}, CredentialBearer},
		{"json", `{"hosts": ["npm.corp.example"], "token": "` + dirSecret + `"}`, credentials{token: dirSecret}, CredentialBearer},
		{"header", hosts + "header: X-Api-Key\nvalue: k 1\n", credentials{header: "X-Api-Key", value: "k 1"}, CredentialHeader},
		{"authorization", hosts + "header: Authorization\nvalue: Token abc\n", credentials{header: "Authorization", value: "Token abc"}, CredentialHeader},
	} {
		c, err := parseCredential("c", []byte(tc.src))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		} else if c.creds != tc.want || c.kind != tc.kind {
			t.Errorf("%s: %s %+v, want %s %+v", tc.name, c.kind, c.creds, tc.kind, tc.want)
		}
	}
}

// TestParseCredentialRefusals checks what a file may not be, and that no
// refusal repeats what the file holds.
func TestParseCredentialRefusals(t *testing.T) {
	const hosts, s = "hosts: [npm.corp.example]\n", dirSecret
	for _, tc := range []struct{ name, src, want string }{
		{"empty", "", "is empty"},
		{"bare secret", s, "not a YAML mapping"},
		{"not yaml", "token: '" + s, "not valid YAML"},
		{"two documents", hosts + "token: a\n---\ntoken: " + s, "more than one"},
		{"no hosts", "token: " + s, "hosts is required"},
		{"empty hosts", "hosts: []\ntoken: " + s, "hosts is required"},
		{"hosts no list", "hosts: npm.corp.example\ntoken: " + s, "list of strings"},
		{"wildcard", "hosts: ['*.corp.example']\ntoken: " + s, "hosts[0]"},
		{"bare wildcard", "hosts: ['*']\ntoken: " + s, "hosts[0]"},
		{"url as host", "hosts: ['https://" + s + "/']\ntoken: a", "hosts[0]"},
		{"path in host", "hosts: ['a.example/b']\ntoken: " + s, "hosts[0]"},
		{"user in host", "hosts: ['u@a.example']\ntoken: " + s, "hosts[0]"},
		{"port zero", "hosts: ['a.example:0']\ntoken: " + s, "hosts[0]"},
		{"port too large", "hosts: ['a.example:70000']\ntoken: " + s, "hosts[0]"},
		{"unknown key", hosts + s + ": x\ntoken: a", "line 2: unknown key"},
		{"twice", hosts + "token: a\ntoken: " + s, "given twice"},
		{"merge", hosts + "<<: {token: " + s + "}", "unknown key"},
		{"alias", "hosts: &h [a.example]\nrepositories: *h\ntoken: " + s, "list of strings"},
		{"binary", hosts + "token: !!binary " + s, "must be a string"},
		{"null", hosts + "username: " + s + "\npassword:\n", "password must be a string"},
		{"list as token", hosts + "token: [" + s + "]", "must be a string"},
		{"no secret", hosts, "set username and password, or token"},
		{"username alone", hosts + "username: " + s, "set username and password, or token"},
		{"two kinds", hosts + "token: a\nheader: X-A\nvalue: " + s, "set username and password, or token"},
		{"colon in username", hosts + "username: 'a:" + s + "'\npassword: b", "username"},
		{"line break in password", hosts + "username: a\npassword: \"" + s + "\\nb\"", "password"},
		{"two final line breaks", hosts + "token: \"" + s + "\\n\\n\"", "token"},
		{"space in token", hosts + "token: 'a " + s + "'", "token"},
		{"only a line break", hosts + "username: a\npassword: \"\\n\"", "password"},
		{"long token", hosts + "token: " + strings.Repeat("a", maxTokenLen+1), "token"},
		{"header injection", hosts + "header: \"X-A: b\\r\\nX-B\"\nvalue: " + s, "header"},
		{"value injection", hosts + "header: X-A\nvalue: \"" + s + "\\r\\nX-B: c\"", "value"},
		{"host header", hosts + "header: Host\nvalue: " + s, "header"},
		{"framing header", hosts + "header: transfer-encoding\nvalue: " + s, "header"},
		{"length header", hosts + "header: Content-Length\nvalue: " + s, "header"},
		{"proxy header", hosts + "header: Proxy-Authorization\nvalue: " + s, "header"},
		{"range header", hosts + "header: Range\nvalue: " + s, "header"},
		{"conditional header", hosts + "header: If-None-Match\nvalue: " + s, "header"},
		{"empty repositories", hosts + "repositories: []\ntoken: " + s, "repositories is empty"},
		{"repository name", hosts + "repositories: ['" + s + "/*']\ntoken: a", "repositories[0]"},
	} {
		_, err := parseCredential("c", []byte(tc.src))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one with %q", tc.name, err, tc.want)
		} else if strings.Contains(err.Error(), s) {
			t.Errorf("%s: %q repeats the file", tc.name, err)
		}
	}
}

func TestCredentialNeverPrinted(t *testing.T) {
	c, err := parseCredential("c", []byte("hosts: [a.example]\ntoken: "+dirSecret))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	slog.New(slog.NewTextHandler(&b, nil)).Info("x", "c", c)
	slog.New(slog.NewJSONHandler(&b, nil)).Info("x", "c", c)
	fmt.Fprintf(&b, "%v %+v %#v %s", c, c, c, c)
	if strings.Contains(b.String(), dirSecret) {
		t.Errorf("printed: %s", b.String())
	}
}

// TestCredentialHosts checks the binding: exactly the hosts of the file, on
// the port given or 443, over https (or http on loopback).
func TestCredentialHosts(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "c.yaml"), []byte("hosts: [npm.corp.example, 'npm.corp.example:8443', '127.0.0.1:4873', '[2001:db8::1]:443']\ntoken: "+dirSecret))
	d := openDir(t, dir, io.Discard)
	for url, ok := range map[string]bool{
		"https://npm.corp.example":             true,
		"https://NPM.corp.example/a/b":         true,
		"https://npm.corp.example:443/":        true,
		"https://npm.corp.example:8443":        true,
		"https://[2001:db8:0::1]/":             true,
		"http://127.0.0.1:4873":                true,
		"http://npm.corp.example:443":          false,
		"http://npm.corp.example":              false,
		"https://npm.corp.example:9443":        false,
		"https://attacker.example":             false,
		"https://npm.corp.example.evil.test":   false,
		"https://x.npm.corp.example":           false,
		"https://npm.corp.example@evil.test/":  false,
		"https://evil.test/npm.corp.example":   false,
		"https://evil.test?npm.corp.example":   false,
		"https://evil.test#@npm.corp.example/": false,
		"https://npm.corp.example./":           false,
		"https://npm.corp.exampl\u00e9":        false,
		"https://127.0.0.1":                    false,
	} {
		err := d.Check(namedRepo("npm", "c", url))
		if (err == nil) != ok {
			t.Errorf("%s: %v, want allowed %t", url, err, ok)
		}
		var fe *config.FieldError
		if err != nil && (!errors.As(err, &fe) || fe.Path != "upstream.credentials.name" || strings.Contains(err.Error(), dirSecret)) {
			t.Errorf("%s: err = %v", url, err)
		}
	}
}

func TestCredentialCheck(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "basic.yaml"), []byte("hosts: [reg.example, auth.example]\nrepositories: [oci]\nusername: a\npassword: "+dirSecret))
	writeFile(t, filepath.Join(dir, "token.yaml"), []byte("hosts: [reg.example]\ntoken: "+dirSecret))
	d := openDir(t, dir, io.Discard)
	for _, tc := range []struct {
		name string
		r    config.Repository
		want string // a part of the error; "": none
	}{
		{"none", config.Repository{Name: "x"}, ""},
		{"allowed", namedRepo("oci", "basic", "https://reg.example", "auth.example"), ""},
		{"another repository", namedRepo("other", "basic", "https://reg.example"), "not for repository"},
		{"realm host", namedRepo("oci", "basic", "https://reg.example", "auth.example", "evil.test"), "upstream.token_realm_hosts[1]"},
		{"a token goes to no realm", namedRepo("oci", "token", "https://reg.example", "evil.test"), ""},
		{"missing", namedRepo("oci", "nope", "https://reg.example"), "there is no credential"},
		{"traversal", namedRepo("oci", "../basic", "https://reg.example"), "there is no credential"},
	} {
		err := d.Check(tc.r)
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	var none *CredentialDir
	if err := none.Check(namedRepo("oci", "basic", "https://reg.example")); err == nil || !strings.Contains(err.Error(), "is not set") {
		t.Errorf("without a directory: %v", err)
	}
	if infos, problem := none.List(); len(infos) != 0 || problem != "" || none.Reload(t.Context()) != nil {
		t.Errorf("without a directory: %v %q", infos, problem)
	}
}

// TestCredentialDirFiles checks which files count, and that none is read
// from outside the directory.
func TestCredentialDirFiles(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	good := "hosts: [a.example]\ntoken: " + dirSecret
	writeFile(t, outside, []byte(good))
	dir := t.TempDir()
	for name, content := range map[string]string{
		"good.yaml": good, "db-password": dirSecret, "README.txt": "x", ".hidden.yaml": good, "Upper.yaml": good,
		"large.yaml": good + "\n#" + strings.Repeat("x", maxCredentialFile),
	} {
		writeFile(t, filepath.Join(dir, name), []byte(content))
	}
	for link, target := range map[string]string{"abs.yaml": outside, "rel.yaml": "../" + filepath.Base(filepath.Dir(outside)) + "/outside.yaml", "in.yaml": "good.yaml", "dangling.yaml": "gone"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	d := openDir(t, dir, &log)
	infos, _ := d.List()
	got := map[string]bool{}
	for _, i := range infos {
		got[i.Name] = i.Problem == ""
	}
	want := map[string]bool{"good": true, "in": true, "abs": false, "rel": false, "Upper": false, "large": false, "sub": false, "pipe": false}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("usable = %v, want %v", got, want)
	}
	if strings.Contains(log.String()+fmt.Sprint(infos), dirSecret) {
		t.Error("a secret was logged or listed")
	}
}

func TestCredentialDirReload(t *testing.T) {
	v := func(n int) string { return fmt.Sprintf("hosts: [a.example]\ntoken: %s-%d", dirSecret, n) }
	m := newSecretMount(t, map[string]string{"a.yaml": v(1), "b.yaml": v(1), "bad.yaml": "token: " + dirSecret})
	var log bytes.Buffer
	var seen []string
	d, err := NewCredentialDir(t.Context(), CredentialDirOptions{
		Config: config.CredentialsDir{Dir: m.dir, CheckInterval: config.Duration(time.Second)},
		Logger: slog.New(slog.NewTextHandler(&log, nil)),
		Observe: func(changed, failed bool, usable, invalid int) {
			seen = append(seen, fmt.Sprintf("%t %t %d %d", changed, failed, usable, invalid))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := func(name string) string {
		if c := d.set.Load().entries[name].cred; c != nil {
			return strings.TrimPrefix(c.creds.token, dirSecret+"-")
		}
		return ""
	}
	reload := func(files map[string]string) {
		t.Helper()
		if files != nil {
			m.update(files)
		}
		if err := d.Reload(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	first := d.set.Load().entries["a"].cred

	// The same content under a new ..data is no change.
	reload(map[string]string{"a.yaml": v(1), "b.yaml": v(1), "bad.yaml": "token: " + dirSecret})
	if d.set.Load().entries["a"].cred != first {
		t.Error("unchanged content was replaced")
	}
	// One rotated, one broken (keeps its content), one repaired.
	reload(map[string]string{"a.yaml": v(2), "b.yaml": "token: " + dirSecret, "bad.yaml": v(1)})
	if token("a") != "2" || token("b") != "1" || token("bad") != "1" {
		t.Errorf("after a rotation: a %q, b %q, bad %q", token("a"), token("b"), token("bad"))
	}
	if i := info(t, d, "b"); i.Problem == "" || i.Kind != CredentialBearer {
		t.Errorf("a broken file with content before it: %+v", i)
	}
	reload(nil) // the same problem is logged once
	if n := strings.Count(log.String(), "credential=b "); n != 1 {
		t.Errorf("the problem of b was logged %d times:\n%s", n, log.String())
	}
	// Taken away.
	reload(map[string]string{"a.yaml": v(2)})
	if token("b") != "" || token("a") != "2" {
		t.Errorf("after removals: a %q, b %q", token("a"), token("b"))
	}
	// The directory itself gone: everything stays, and is said to.
	moved := m.dir + "-moved"
	if err := os.Rename(m.dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := d.Reload(t.Context()); err == nil {
		t.Error("no error for a missing directory")
	}
	if _, problem := d.List(); problem == "" || token("a") != "2" {
		t.Errorf("without the directory: problem %q, a %q", problem, token("a"))
	}
	if err := os.Rename(moved, m.dir); err != nil {
		t.Fatal(err)
	}
	reload(nil)
	if _, problem := d.List(); problem != "" {
		t.Errorf("problem %q after the directory is back", problem)
	}
	want := []string{"true true 2 1", "false true 2 1", "true true 3 1", "false true 3 1", "true false 1 0", "false true 1 0", "false false 1 0"}
	if !slices.Equal(seen, want) {
		t.Errorf("observed %q\nwant %q", seen, want)
	}
	if strings.Contains(log.String(), dirSecret) {
		t.Errorf("a secret was logged:\n%s", log.String())
	}
}

func TestCredentialDirRun(t *testing.T) {
	m := newSecretMount(t, nil)
	d, err := NewCredentialDir(t.Context(), CredentialDirOptions{Config: config.CredentialsDir{Dir: m.dir, CheckInterval: config.Duration(5 * time.Millisecond)}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	m.update(map[string]string{"late.yaml": "hosts: [a.example]\ntoken: x"})
	for start := time.Now(); d.Check(namedRepo("r", "late", "https://a.example")) != nil; time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the added credential was never seen")
		}
	}
	stop()
	<-done
}

func TestCredentialDirMissingAtStart(t *testing.T) {
	d, err := NewCredentialDir(t.Context(), CredentialDirOptions{Config: config.CredentialsDir{Dir: filepath.Join(t.TempDir(), "none")}})
	if err == nil || !strings.Contains(err.Error(), "upstream_credentials.dir") {
		t.Errorf("err = %v", err)
	}
	if err := d.Check(namedRepo("r", "a", "https://a.example")); err == nil || !strings.Contains(err.Error(), "is not loaded") {
		t.Errorf("Check = %v", err)
	}
}

// credentialFixture is a Client for regBase whose credential "c" comes from
// a directory. Every request each host saw is recorded with its headers.
type credentialFixture struct {
	*authFixture
	mount  *secretMount
	dir    *CredentialDir
	log    bytes.Buffer
	header map[string][]http.Header // by host
}

func newCredentialFixture(t *testing.T, content string, mutate func(*config.Upstream), hosts map[string]http.HandlerFunc) *credentialFixture {
	t.Helper()
	f := &credentialFixture{header: map[string][]http.Header{}, authFixture: &authFixture{
		reg: &fakeRegistry{realm: regBase + "/token", service: "registry.example"}, clock: &clock{t: t0}, obs: &recorder{},
	}}
	files := map[string]string{}
	if content != "" {
		files["c.yaml"] = content
	}
	f.mount = newSecretMount(t, files)
	f.dir = openDir(t, f.mount.dir, &f.log)
	f.mux = &hostMux{hosts: map[string]http.Handler{"registry.example": registryHandler(f.reg)}}
	for host, h := range hosts {
		f.mux.hosts[host] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.header[host] = append(f.header[host], r.Header.Clone())
			h(w, r)
		})
	}
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })
	cfg := testConfig()
	cfg.URL, cfg.Credentials = regBase, &config.UpstreamCredentials{Name: "c"}
	if mutate != nil {
		mutate(&cfg)
	}
	f.client, err = New(Options{Repo: "oci", Config: cfg, Blobs: blobs, Meta: newFakeMeta(), HTTPClient: &http.Client{Transport: f.mux},
		Now: f.clock.Now, Observer: f.obs, Credentials: f.dir, Logger: slog.New(slog.NewTextHandler(&f.log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *credentialFixture) set(t *testing.T, content string) {
	t.Helper()
	files := map[string]string{}
	if content != "" {
		files["c.yaml"] = content
	}
	f.mount.update(files)
	if err := f.dir.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
}

const regHosts = "hosts: [registry.example]\n"

func okHandler(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

func TestNamedCredentialKinds(t *testing.T) {
	for _, tc := range []struct{ content, header, want string }{
		{regHosts + "username: a\npassword: p1", "Authorization", basicHeader("a", "p1")},
		{regHosts + "token: t1", "Authorization", "Bearer t1"},
		{regHosts + "header: X-Api-Key\nvalue: k1", "X-Api-Key", "k1"},
	} {
		f := newCredentialFixture(t, tc.content, nil, map[string]http.HandlerFunc{"registry.example": okHandler})
		f.mustGet(t, "/x")
		if got := f.header["registry.example"][0].Get(tc.header); got != tc.want {
			t.Errorf("%s = %q, want %q", tc.header, got, tc.want)
		}
	}
}

// TestNamedCredentialRedirect checks no kind of credential follows a
// redirect to another host, even one the Client may fetch from, and that
// a custom header, which net/http takes along everywhere, is no exception.
func TestNamedCredentialRedirect(t *testing.T) {
	for _, content := range []string{"username: a\npassword: " + dirSecret, "token: " + dirSecret, "header: X-Api-Key\nvalue: " + dirSecret} {
		f := newCredentialFixture(t, regHosts+content, func(u *config.Upstream) { u.ArtifactHosts = []string{"cdn.example"} }, map[string]http.HandlerFunc{
			"registry.example": func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/moved" {
					http.Redirect(w, r, "/file", http.StatusFound)
					return
				}
				http.Redirect(w, r, "https://cdn.example/file", http.StatusFound)
			},
			"cdn.example": okHandler,
		})
		resp, done, err := f.client.roundTrip(t.Context(), KindArtifact, regBase+"/moved", nil)
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		done(false)
		if n := len(f.header["registry.example"]); n != 2 {
			t.Fatalf("requests to the upstream = %d, want 2", n)
		}
		for _, h := range f.header["registry.example"] {
			if h.Get("Authorization") == "" && h.Get("X-Api-Key") == "" {
				t.Errorf("%s: no credential on the upstream's own origin: %v", content, h)
			}
		}
		if len(f.header["cdn.example"]) != 1 {
			t.Fatal("the redirect was not followed")
		}
		if h := f.header["cdn.example"][0]; h.Get("Authorization") != "" || h.Get("X-Api-Key") != "" || strings.Contains(fmt.Sprint(h), dirSecret) {
			t.Errorf("%s: the credential went to the redirect's host: %v", content, h)
		}
	}
}

// TestNamedCredentialRealm checks the username and password go to a token
// realm only when the credential's file lists its host, whatever the
// repository's token_realm_hosts allow.
func TestNamedCredentialRealm(t *testing.T) {
	for _, tc := range []struct {
		hosts string
		ok    bool
	}{{"[registry.example, auth.example]", true}, {"[registry.example]", false}} {
		f := newCredentialFixture(t, "hosts: "+tc.hosts+"\nusername: a\npassword: p1", func(u *config.Upstream) { u.TokenRealmHosts = []string{"auth.example"} }, nil)
		f.reg.realm, f.reg.user, f.reg.pass = "https://auth.example/token", "a", "p1"
		f.mux.hosts["auth.example"] = registryHandler(f.reg)
		_, _, err := f.get(t, regBase+"/v2/a/manifests/1")
		n := len(f.mux.requests("auth.example"))
		if tc.ok && (err != nil || n != 1) {
			t.Errorf("listed realm: %v, %d requests to it", err, n)
		}
		if !tc.ok && (!errors.Is(err, ErrURLRefused) || n != 0) {
			t.Errorf("realm not listed: %v, %d requests to it", err, n)
		}
	}
}

// TestNamedCredentialStaticIgnoresChallenge: a token or header credential
// answers no challenge, so nothing goes to a realm.
func TestNamedCredentialStaticIgnoresChallenge(t *testing.T) {
	for _, content := range []string{"token: t", "header: X-Api-Key\nvalue: k"} {
		f := newCredentialFixture(t, regHosts+content, nil, nil)
		if code, _, err := f.get(t, regBase+"/v2/a/manifests/1"); err == nil && code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want a 401", content, code)
		}
		if n := len(f.mux.requests("registry.example")); n != 1 {
			t.Errorf("%s: %d requests, want 1", content, n)
		}
	}
}

// TestNamedCredentialMissing checks a repository whose credential cannot be
// used sends nothing, not even anonymously, serves what it has, leaves the
// circuit breaker alone, and recovers when the credential comes.
func TestNamedCredentialMissing(t *testing.T) {
	f := newCredentialFixture(t, "", nil, map[string]http.HandlerFunc{"registry.example": okHandler})
	if !strings.Contains(f.log.String(), "credential cannot be used") {
		t.Errorf("New logged nothing about it:\n%s", f.log.String())
	}
	ctx := t.Context()
	req := DocumentRequest{Key: "k", URL: regBase + "/doc"}
	for range 5 {
		if _, err := f.client.Document(ctx, req); !errors.Is(err, ErrCredential) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v, want ErrCredential and ErrUnavailable", err)
		}
	}
	if n := len(f.header["registry.example"]); n != 0 || f.client.BreakerState() != BreakerClosed {
		t.Fatalf("%d requests, breaker %v", n, f.client.BreakerState())
	}
	f.set(t, regHosts+"token: t1")
	doc, err := f.client.Document(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, doc.Body)
	// Bound elsewhere, and then gone: the cached document is served past
	// its TTL, and nothing is sent.
	for _, content := range []string{"hosts: [other.example]\ntoken: t2", ""} {
		f.set(t, content)
		f.clock.Advance(10 * time.Minute)
		doc, err := f.client.Document(ctx, req)
		if err != nil {
			t.Fatalf("a stale document with %q: %v", content, err)
		}
		readAll(t, doc.Body)
	}
	if n := len(f.header["registry.example"]); n != 1 {
		t.Errorf("requests = %d, want 1", n)
	}
}

// TestNamedCredentialWithdrawnMidRequest: a credential that goes between a
// request and the answer to its 401 is no failure of the upstream, so the
// breaker does not keep the repository shut once it is back.
func TestNamedCredentialWithdrawnMidRequest(t *testing.T) {
	var f *credentialFixture
	f = newCredentialFixture(t, "", nil, map[string]http.HandlerFunc{
		"registry.example": func(w http.ResponseWriter, _ *http.Request) {
			f.set(t, "")
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://registry.example/token",service="s",scope="repository:x:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
		},
	})
	for i := range 20 {
		f.set(t, regHosts+"username: a\npassword: p1")
		_, err := f.client.Document(t.Context(), DocumentRequest{Key: fmt.Sprint(i), URL: regBase + "/v2/x/manifests/1"})
		if !errors.Is(err, ErrCredential) {
			t.Fatalf("request %d: %v, want ErrCredential", i, err)
		}
		if s := f.client.BreakerState(); s != BreakerClosed {
			t.Fatalf("breaker %v after %d withdrawals", s, i+1)
		}
	}
}

// TestNamedCredentialRotation checks a rotation reaches the next request
// and drops what the credential before it led to: cached tokens, refused
// ones, and 404s.
func TestNamedCredentialRotation(t *testing.T) {
	f := newCredentialFixture(t, regHosts+"username: a\npassword: p1", nil, nil)
	f.reg.user, f.reg.pass = "a", "p1"
	f.mustGet(t, "/v2/x/manifests/1")
	if n := f.reg.tokens(); n != 1 {
		t.Fatalf("tokens = %d", n)
	}
	// The registry changes its password and withdraws the tokens: refused.
	f.reg.mu.Lock()
	f.reg.pass, f.reg.valid = "p2", nil
	f.reg.mu.Unlock()
	if _, _, err := f.get(t, regBase+"/v2/x/manifests/1"); err == nil {
		t.Fatal("the withdrawn token was accepted")
	}
	// The directory follows: at once, without waiting out a refusal.
	f.set(t, regHosts+"username: a\npassword: p2")
	f.mustGet(t, "/v2/x/manifests/1")
	// A rotation while the old token is still good asks for a new one.
	before := f.reg.tokens()
	f.reg.mu.Lock()
	f.reg.pass = "p3"
	f.reg.mu.Unlock()
	f.set(t, regHosts+"username: a\npassword: p3")
	f.mustGet(t, "/v2/x/manifests/1")
	if n := f.reg.tokens(); n != before+1 {
		t.Errorf("tokens after a rotation = %d, want %d", n, before+1)
	}
}

func TestNamedCredentialNegativeCache(t *testing.T) {
	f := newCredentialFixture(t, regHosts+"token: weak", nil, map[string]http.HandlerFunc{
		"registry.example": func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer strong" {
				http.NotFound(w, r)
				return
			}
			okHandler(w, r)
		},
	})
	req := DocumentRequest{Key: "k", URL: regBase + "/doc"}
	for range 2 {
		if _, err := f.client.Document(t.Context(), req); !errors.Is(err, ErrNotFound) {
			t.Fatalf("err = %v, want ErrNotFound", err)
		}
	}
	if n := len(f.header["registry.example"]); n != 1 {
		t.Fatalf("requests = %d, want 1: the 404 is cached", n)
	}
	f.clock.Advance(time.Second)
	f.set(t, regHosts+"token: strong")
	doc, err := f.client.Document(t.Context(), req)
	if err != nil {
		t.Fatalf("after the rotation: %v", err)
	}
	readAll(t, doc.Body)
}

func TestNewNamedCredentialRefusals(t *testing.T) {
	cfg := testConfig()
	cfg.URL, cfg.Credentials = "https://registry.example", &config.UpstreamCredentials{Name: "c"}
	if _, err := New(Options{Repo: "r", Config: cfg, Blobs: nopBlobs{}, Meta: newFakeMeta()}); err == nil || !strings.Contains(err.Error(), "upstream_credentials.dir") {
		t.Errorf("without a directory: %v", err)
	}
	cfg.URL = "http://registry.example"
	if _, err := New(Options{Repo: "r", Config: cfg, Blobs: nopBlobs{}, Meta: newFakeMeta(), Credentials: openDir(t, t.TempDir(), io.Discard)}); err == nil {
		t.Error("plain http to another machine was accepted")
	}
}

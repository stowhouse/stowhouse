package server

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestUpstreamCredentialsDirectory runs a server with a credentials
// directory (ADR 0088): a repository of the file starts before its
// credential exists, a runtime one gets a credential added later, a group
// serves from it, a rotation arrives without a restart, and no log, metric
// or answer holds a secret.
func TestUpstreamCredentialsDirectory(t *testing.T) {
	const v1, v2 = "dir-first-secret", "dir-second-secret"
	w := newWorld(t)
	rec := newAuthRecorder(t, w.npm.URL)
	u, err := url.Parse(rec.URL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	put := func(token string) {
		t.Helper()
		tmp := filepath.Join(dir, ".tmp")
		if err := os.WriteFile(tmp, fmt.Appendf(nil, "hosts: [%q]\ntoken: %s\n", u.Host, token), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "corp.yaml")); err != nil {
			t.Fatal(err)
		}
	}
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+
		fmt.Sprintf("runtime_repositories: {enabled: true, poll_interval: %s, allow_private_upstreams: true}\n", runtimePoll)+
		"upstream_credentials: {dir: "+dir+", check_interval: 10ms}\n")
	for i := range cfg.Repositories {
		if cfg.Repositories[i].Name == "npm" {
			cfg.Repositories[i].Upstream.URL = rec.URL
			cfg.Repositories[i].Upstream.Credentials = &config.UpstreamCredentials{Name: "corp"}
			cfg.Repositories[i].Upstream.MetadataTTL = 0
		}
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	if code, body := r.get(t, "/repository/npm/is-number"); code != http.StatusServiceUnavailable || !strings.Contains(body, "credential") || len(rec.seen()) != 0 {
		t.Errorf("before the credential exists: %d %.200s, %d upstream requests", code, body, len(rec.seen()))
	}
	put(v1)
	wait := func(want string) {
		t.Helper()
		for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
			code, body := r.get(t, "/repository/npm/is-number")
			if seen := rec.seen(); code == http.StatusOK && len(seen) > 0 && seen[len(seen)-1] == "Bearer "+want {
				return
			}
			if time.Since(start) > 10*time.Second {
				t.Fatalf("the upstream never saw the credential: %d %.200s", code, body)
			}
		}
	}
	wait(v1)

	rp := w.npm2()
	rp.Name, rp.Upstream.URL, rp.Upstream.Credentials = "private", rec.URL, &config.UpstreamCredentials{Name: "corp"}
	if _, err := r.srv.Admin().Create(t.Context(), "admin", rp); err != nil {
		t.Fatal(err)
	}
	if _, err := r.srv.Admin().Create(t.Context(), "admin", config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"private"}}}); err != nil {
		t.Fatal(err)
	}
	if code, body := r.get(t, "/repository/all/is-number"); code != http.StatusOK {
		t.Errorf("through a group: %d %.200s", code, body)
	}
	put(v2)
	wait(v2)
	for _, a := range rec.seen() {
		if !slices.Contains([]string{"Bearer " + v1, "Bearer " + v2}, a) {
			t.Errorf("an upstream request carried %q", a)
		}
	}
	_, metrics := r.get(t, "/metrics")
	for _, want := range []string{`stowhouse_upstream_credentials{state="usable"} 1`, `stowhouse_upstream_credentials{state="invalid"} 0`, `stowhouse_upstream_credentials_reloads_total{outcome="ok"} 2`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	for what, text := range map[string]string{"logs": r.logs.String(), "audit log": r.audit.String(), "metrics": metrics} {
		if strings.Contains(text, v1) || strings.Contains(text, v2) {
			t.Errorf("%s holds a secret:\n%s", what, text)
		}
	}
}

// TestUpstreamCredentialsDirectoryMissing: a node does not start on a
// directory that is not there, as with auth.tokens_file.
func TestUpstreamCredentialsDirectoryMissing(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\nupstream_credentials: {dir: "+filepath.Join(t.TempDir(), "none")+"}\n")
	if _, err := New(t.Context(), fakeOptions(cfg, newFakeStore())); err == nil || !strings.Contains(err.Error(), "upstream_credentials.dir") {
		t.Errorf("New = %v", err)
	}
}

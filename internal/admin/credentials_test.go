package admin

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// useLog collects what is audited, whole.
type useLog []string

func (l *useLog) Activity(_ context.Context, r audit.Request, a audit.Activity) error {
	*l = append(*l, fmt.Sprintf("%s %s %s %s: %s", a.Action, r.Principal, r.Repo, a.Coordinates.Name, a.Reason))
	return nil
}

func TestNamedCredentials(t *testing.T) {
	const secret = "dir-s3cret-value"
	ctx := t.Context()
	dir := t.TempDir()
	put := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := config.Parse(strings.NewReader(base + "upstream_credentials: {dir: " + dir + ", check_interval: 1h}\n"))
	if err != nil {
		t.Fatal(err)
	}
	creds, err := upstream.NewCredentialDir(ctx, upstream.CredentialDirOptions{Config: cfg.UpstreamCredentials})
	if err != nil {
		t.Fatal(err)
	}
	var log useLog
	store := testutil.NewStore()
	s, err := New(Options{Config: cfg, Store: store, Resolver: resolver, Credentials: creds, Audit: &log})
	if err != nil {
		t.Fatal(err)
	}
	named := func(name, cred, url string) config.Repository {
		r := npmRepo(name, url)
		r.Upstream.Credentials = &config.UpstreamCredentials{Name: cred}
		return r
	}
	refused := func(what string, r config.Repository, want string) {
		t.Helper()
		_, err := s.Create(ctx, "alice", r)
		if got := fieldPath(t, err); got != "upstream.credentials.name" || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: path %s, err %v", what, got, err)
		}
	}
	refused("missing", named("a", "corp", "https://registry.example.com"), "there is no credential")
	// Added after the start: a write reads the directory, whatever the
	// check interval.
	put("corp", "hosts: [registry.example.com, 93.184.215.14]\nrepositories: [a, b]\ntoken: "+secret)
	put("broken", "token: "+secret)
	refused("another host", named("a", "corp", "https://93.184.215.15"), "may not be sent to")
	refused("another repository", named("c", "corp", "https://registry.example.com"), "not for repository")
	refused("unusable", named("a", "broken", "https://registry.example.com"), "hosts is required")
	if len(log) != 0 {
		t.Errorf("refusals were audited as uses: %v", log)
	}
	r, err := s.Create(ctx, "alice", named("a", "corp", "https://registry.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	// Another change is no new use; another upstream is.
	next := r.Config.Clone()
	next.Upstream.Timeout = config.Duration(7 * time.Second)
	if r, err = s.Update(ctx, "bob", "a", r.Version, next); err != nil {
		t.Fatal(err)
	}
	next = r.Config.Clone()
	next.Upstream.URL = "https://93.184.215.14/npm"
	if r, err = s.Update(ctx, "bob", "a", r.Version, next); err != nil {
		t.Fatal(err)
	}
	next = r.Config.Clone()
	next.Upstream.URL = "https://93.184.215.15"
	if _, err := s.Update(ctx, "bob", "a", r.Version, next); fieldPath(t, err) != "upstream.credentials.name" {
		t.Errorf("moved to a host not allowed: %v", err)
	}
	want := []string{
		meta.ActionUpstreamCredentialUse + " alice a corp: used for https://registry.example.com",
		meta.ActionUpstreamCredentialUse + " bob a corp: used for https://93.184.215.14",
	}
	if fmt.Sprint([]string(log)) != fmt.Sprint(want) {
		t.Errorf("audited %q\nwant %q", log, want)
	}

	// The credential goes: the repository stays served, and says so.
	if err := os.Remove(filepath.Join(dir, "corp.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := creds.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	r, err = s.Get(ctx, "a")
	if err != nil || r.Problem != "" || !strings.Contains(r.CredentialProblem, "there is no credential") {
		t.Errorf("Get = Problem %q, CredentialProblem %q, %v", r.Problem, r.CredentialProblem, err)
	}
	uc := s.UpstreamCredentials()
	if !uc.Configured || len(uc.Credentials) != 1 || uc.Credentials[0].Name != "broken" || strings.Contains(fmt.Sprintf("%+v", uc), secret) {
		t.Errorf("UpstreamCredentials = %+v", uc)
	}
	// It can still be taken offline, or given another setting that has
	// nothing to do with the credential, without giving the credential up.
	// Where the credential goes cannot be changed.
	next = r.Config.Clone()
	next.Upstream.Offline = true
	if r, err = s.Update(ctx, "bob", "a", r.Version, next); err != nil || !r.Config.Upstream.Offline || r.Config.Upstream.CredentialName() != "corp" {
		t.Errorf("taken offline without its credential: %+v, %v", r.Config.Upstream, err)
	}
	for what, change := range map[string]func(*config.Upstream){
		"url":          func(u *config.Upstream) { u.URL = "https://registry.example.com" },
		"token realms": func(u *config.Upstream) { u.TokenRealmHosts = []string{"registry.example.com"} },
		"credential":   func(u *config.Upstream) { u.Credentials = &config.UpstreamCredentials{Name: "broken"} },
	} {
		next = r.Config.Clone()
		if change(&next.Upstream); what == "token realms" {
			next.Format = config.FormatOCI
		}
		if _, err := s.Update(ctx, "bob", "a", r.Version, next); fieldPath(t, err) != "upstream.credentials.name" {
			t.Errorf("%s changed without the credential: %v", what, err)
		}
	}
	m, err := store.GetRuntimeRepository(ctx, "a")
	if err != nil || strings.Contains(string(m.Spec), secret) {
		t.Errorf("stored spec = %s, %v", m.Spec, err)
	}
}

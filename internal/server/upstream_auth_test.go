package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// authRecorder is a reverse proxy in front of target that records the
// Authorization header of every request.
type authRecorder struct {
	*httptest.Server
	mu    sync.Mutex
	auths []string
}

func newAuthRecorder(t *testing.T, target string) *authRecorder {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	a := &authRecorder{}
	rp := httputil.NewSingleHostReverseProxy(u)
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.auths = append(a.auths, r.Header.Get("Authorization"))
		a.mu.Unlock()
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *authRecorder) seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.auths...)
}

// TestUpstreamCredentialsNotSentToSumDB checks a go repository's
// credentials go to its module proxy only: the checksum database is a
// second upstream client built from the same upstream block, and must not
// inherit them (ADR 0022).
func TestUpstreamCredentialsNotSentToSumDB(t *testing.T) {
	up := fakeupstream.NewGo(t)
	proxy := newAuthRecorder(t, up.URL)
	sumdb := newAuthRecorder(t, up.SumDBURL)
	t.Setenv("STOWHOUSE_TEST_GOPROXY_TOKEN", "goproxy-token")
	src := fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
  - name: go
    format: go
    type: proxy
    upstream: {url: %q, credentials: {token_env: STOWHOUSE_TEST_GOPROXY_TOKEN}}
    go:
      sumdb: {name: %s, url: %q, public_key: %q}
`, filepath.Join(t.TempDir(), "blobs"), proxy.URL, up.SumDBName, sumdb.URL, up.SumDBKey)
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, Options{
		Config:   cfg,
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return store, nil },
	})
	r.waitReady(t)
	if code, body := r.get(t, "/repository/go/github.com/!burnt!sushi/toml/@v/v0.3.1.zip"); code != http.StatusOK {
		t.Fatalf("zip = %d %.300s", code, body)
	}
	if len(proxy.seen()) == 0 || len(sumdb.seen()) == 0 {
		t.Fatalf("requests: proxy %d, sumdb %d; want both", len(proxy.seen()), len(sumdb.seen()))
	}
	for _, a := range proxy.seen() {
		if a != "Bearer goproxy-token" {
			t.Errorf("module proxy request Authorization = %q, want the token", a)
		}
	}
	for _, a := range sumdb.seen() {
		if a != "" {
			t.Errorf("checksum database request carried Authorization %q", a)
		}
	}
}

// TestRuntimeRepositoryCredentialAllowList checks runtime repositories and
// upstream credentials end to end (ADR 0022): a variable in
// runtime_repositories.credential_env is sent to the upstream; a variable
// outside it is refused at write time, and a stored specification that
// names one all the same is not served and the variable is never sent;
// and no credential value reaches the logs, the audit log or the admin
// service's answers.
func TestRuntimeRepositoryCredentialAllowList(t *testing.T) {
	w := newWorld(t)
	rec := newAuthRecorder(t, w.npm.URL)
	const allowed, secret = "rt-allowed-token-value", "rt-other-secret-value"
	t.Setenv("STOWHOUSE_TEST_RT_TOKEN", allowed)
	t.Setenv("STOWHOUSE_TEST_RT_SECRET", secret)
	store := newFakeStore()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+
		fmt.Sprintf("runtime_repositories: {enabled: true, poll_interval: %s, allow_private_upstreams: true, credential_env: [STOWHOUSE_TEST_RT_TOKEN]}\n", runtimePoll))
	ctx := t.Context()

	// Stored behind the service's back, as by an older version or a
	// direct database write: it must not be served.
	if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "sneaky", Actor: "test", Time: time.Now(),
		Spec: fmt.Appendf(nil, `{"name": "sneaky", "format": "npm", "type": "proxy", "upstream": {"url": %q, "artifact_hosts": [], "credentials": {"token_env": "STOWHOUSE_TEST_RT_SECRET"}}}`, rec.URL)}); err != nil {
		t.Fatal(err)
	}

	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	if code, _ := r.get(t, "/repository/sneaky/is-number"); code != http.StatusNotFound {
		t.Errorf("repository naming an unlisted variable: %d, want 404", code)
	}
	if got, err := r.srv.Admin().Get(ctx, "sneaky"); err != nil || !strings.Contains(got.Problem, "not in runtime_repositories.credential_env") {
		t.Errorf("Get(sneaky) = %+v, %v; want a Problem naming the allow-list", got, err)
	}

	repo := func(name, env string) config.Repository {
		rp := w.npm2()
		rp.Name, rp.Upstream.URL = name, rec.URL
		rp.Upstream.Credentials = &config.UpstreamCredentials{TokenEnv: env}
		return rp
	}
	_, err := r.srv.Admin().Create(ctx, "admin", repo("other", "STOWHOUSE_TEST_RT_SECRET"))
	var fe *config.FieldError
	if !errors.As(err, &fe) || fe.Path != "upstream.credentials.token_env" {
		t.Errorf("Create with an unlisted variable: %v", err)
	}
	if code, _ := r.get(t, "/repository/other/is-number"); code != http.StatusNotFound {
		t.Errorf("refused repository: %d, want 404", code)
	}

	created, err := r.srv.Admin().Create(ctx, "admin", repo("private", "STOWHOUSE_TEST_RT_TOKEN"))
	if err != nil {
		t.Fatal(err)
	}
	if code, body := r.get(t, "/repository/private/is-number"); code != http.StatusOK {
		t.Fatalf("repository with a listed variable: %d %.300s", code, body)
	}
	seen := rec.seen()
	if len(seen) == 0 {
		t.Fatal("no upstream request")
	}
	for _, a := range seen {
		if a != "Bearer "+allowed {
			t.Errorf("upstream request Authorization = %q, want the listed variable's token", a)
		}
	}

	spec, err := config.MarshalRepositoryJSON(created.Config)
	if err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{"logs": r.logs.String(), "audit log": r.audit.String(), "repository": string(spec), "error": fmt.Sprint(err, fe)} {
		for _, v := range []string{allowed, secret} {
			if strings.Contains(text, v) {
				t.Errorf("%s holds a credential value:\n%s", what, text)
			}
		}
	}
}

// TestRuntimeGetenv checks the environment a runtime repository's upstream
// client is built with holds the listed variables only.
func TestRuntimeGetenv(t *testing.T) {
	t.Setenv("STOWHOUSE_TEST_RT_TOKEN", "listed")
	t.Setenv("STOWHOUSE_TEST_RT_SECRET", "unlisted")
	s := &Server{cfg: &config.Config{RuntimeRepositories: config.RuntimeRepositories{CredentialEnv: []string{"STOWHOUSE_TEST_RT_TOKEN"}}}}
	if got := s.runtimeGetenv("STOWHOUSE_TEST_RT_TOKEN"); got != "listed" {
		t.Errorf("listed variable = %q", got)
	}
	for _, name := range []string{"STOWHOUSE_TEST_RT_SECRET", "PATH", ""} {
		if got := s.runtimeGetenv(name); got != "" {
			t.Errorf("unlisted variable %q = %q, want nothing", name, got)
		}
	}
	if got := (&Server{cfg: &config.Config{}}).runtimeGetenv("STOWHOUSE_TEST_RT_TOKEN"); got != "" {
		t.Errorf("with the default (empty) list = %q, want nothing", got)
	}
}

// TestRuntimeRepositoryCredentialUnsetAtLoad starts a node whose store
// already holds a runtime repository naming a listed variable that is
// unset on this replica (set on the replica that took the write, or
// removed since): the node starts and serves the rest, that repository is
// not served and counts as invalid, and the admin service reports the
// variable, never a value.
func TestRuntimeRepositoryCredentialUnsetAtLoad(t *testing.T) {
	w := newWorld(t)
	const other = "rt-other-listed-value"
	t.Setenv("STOWHOUSE_TEST_RT_UNSET", "")
	t.Setenv("STOWHOUSE_TEST_RT_TOKEN", other)
	store := newFakeStore()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+
		fmt.Sprintf("runtime_repositories: {enabled: true, poll_interval: %s, allow_private_upstreams: true, credential_env: [STOWHOUSE_TEST_RT_TOKEN, STOWHOUSE_TEST_RT_UNSET]}\n", runtimePoll))
	ctx := t.Context()
	put := func(name, upstream string) {
		t.Helper()
		if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: name, Actor: "test", Time: time.Now(),
			Spec: fmt.Appendf(nil, `{"name": %q, "format": "npm", "type": "proxy", "upstream": %s}`, name, upstream)}); err != nil {
			t.Fatal(err)
		}
	}
	put("pending", fmt.Sprintf(`{"url": %q, "artifact_hosts": [], "credentials": {"token_env": "STOWHOUSE_TEST_RT_UNSET"}}`, w.npm.URL))
	put("good", fmt.Sprintf(`{"url": %q, "artifact_hosts": []}`, w.npm.URL))

	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	if code, _ := r.get(t, "/repository/good/is-number"); code != http.StatusOK {
		t.Errorf("the other runtime repository: %d", code)
	}
	if code, _ := r.get(t, "/repository/pending/is-number"); code != http.StatusNotFound {
		t.Errorf("repository whose variable is unset: %d, want 404", code)
	}
	_, body := r.get(t, "/metrics")
	for _, want := range []string{`stowhouse_runtime_repository_invalid{repo="pending"} 1`, `stowhouse_runtime_repositories 1`} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	if !strings.Contains(r.logs.String(), "STOWHOUSE_TEST_RT_UNSET") {
		t.Errorf("no log line names the variable:\n%s", r.logs.String())
	}
	got, err := r.srv.Admin().Get(ctx, "pending")
	if err != nil || !strings.Contains(got.Problem, "STOWHOUSE_TEST_RT_UNSET is unset or empty") {
		t.Errorf("Get(pending) = Problem %q, %v", got.Problem, err)
	}
	list, err := r.srv.Admin().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	problems := ""
	for _, rp := range list {
		if rp.Name == "pending" {
			problems = rp.Problem
		} else if rp.Problem != "" {
			t.Errorf("List: %s has Problem %q", rp.Name, rp.Problem)
		}
	}
	if !strings.Contains(problems, "STOWHOUSE_TEST_RT_UNSET is unset or empty") {
		t.Errorf("List: pending has Problem %q", problems)
	}
	for what, text := range map[string]string{"logs": r.logs.String(), "audit log": r.audit.String(), "problem": got.Problem + problems} {
		if strings.Contains(text, other) {
			t.Errorf("%s holds a credential value:\n%s", what, text)
		}
	}
}

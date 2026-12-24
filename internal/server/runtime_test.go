package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// runtimePoll is the poll interval of the runtime-repository tests.
const runtimePoll = 100 * time.Millisecond

func runtimeBlock(allowPrivate bool) string {
	return fmt.Sprintf("runtime_repositories: {enabled: true, poll_interval: %s, allow_private_upstreams: %v}\n", runtimePoll, allowPrivate)
}

// npm2 is a runtime npm repository over the world's npm fake.
func (w *world) npm2(policy ...string) config.Repository {
	up := config.DefaultUpstream()
	up.URL = w.npm.URL
	up.ArtifactHosts = []string{}
	return config.Repository{Name: "npm2", Format: config.FormatNPM, Type: config.TypeProxy, Upstream: up, Policy: policy}
}

// waitFor polls GET path on r until it answers want, failing after 50 poll
// intervals. It returns how long that took.
func (r *running) waitFor(t *testing.T, path string, want int) time.Duration {
	t.Helper()
	const limit = 50 * runtimePoll
	start := time.Now()
	var code int
	var body string
	for time.Since(start) < limit {
		if code, body = r.get(t, path); code == want {
			return time.Since(start)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("GET %s = %d after %s, want %d\n%.300s", path, code, limit, want, body)
	return 0
}

// TestRuntimeRepositoriesAcrossReplicas runs two servers on one store, as
// two replicas on one database: a repository created through the service
// layer on one is served there at once and by the other within the poll
// interval; an update and a delete follow the same way.
func TestRuntimeRepositoriesAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()

	if code, _ := b.get(t, "/repository/npm2/is-number"); code != http.StatusNotFound {
		t.Fatalf("before create: %d, want 404", code)
	}
	created, err := a.srv.Admin().Create(ctx, "alice", w.npm2())
	if err != nil {
		t.Fatal(err)
	}
	if created.Version != 1 || created.Source != admin.SourceRuntime || created.CreatedBy != "alice" || created.Problem != "" {
		t.Fatalf("created = %+v", created)
	}
	// The replica that wrote applies it before Create returns.
	if code, body := a.get(t, "/repository/npm2/is-number"); code != http.StatusOK || !strings.Contains(body, `"7.0.0"`) {
		t.Fatalf("writer replica: %d %.200s", code, body)
	}
	if took := b.waitFor(t, "/repository/npm2/is-number", http.StatusOK); took > 20*runtimePoll {
		t.Errorf("other replica took %s with a %s poll", took, runtimePoll)
	}

	// An update on the other replica: min-age now refuses fresh-lib.
	tarball := "/repository/npm2/fresh-lib/-/fresh-lib-1.0.0.tgz"
	if code, _ := a.get(t, tarball); code != http.StatusOK {
		t.Fatalf("fresh-lib before the update: %d", code)
	}
	if _, err := b.srv.Admin().Update(ctx, "bob", "npm2", 1, w.npm2("min-age")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.srv.Admin().Update(ctx, "bob", "npm2", 1, w.npm2()); !errors.Is(err, admin.ErrConflict) {
		t.Fatalf("update at a stale version: %v, want ErrConflict", err)
	}
	a.waitFor(t, tarball, http.StatusForbidden)

	_, body := a.get(t, "/metrics")
	for _, want := range []string{
		`stowhouse_http_requests_total{repo="npm2",code_class="2xx",method="GET"}`,
		`stowhouse_upstream_breaker_state{repo="npm2"} 0`,
		`stowhouse_runtime_repositories 1`,
		`stowhouse_policy_verdicts_total{repo="npm2",rule="min-age",verdict="deny"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}

	if err := a.srv.Admin().Delete(ctx, "carol", "npm2", 2); err != nil {
		t.Fatal(err)
	}
	if code, _ := a.get(t, "/repository/npm2/is-number"); code != http.StatusNotFound {
		t.Errorf("writer replica after delete: %d, want 404", code)
	}
	b.waitFor(t, "/repository/npm2/is-number", http.StatusNotFound)
	if _, body := a.get(t, "/metrics"); strings.Contains(body, `stowhouse_upstream_breaker_state{repo="npm2"}`) {
		t.Error("the deleted repository's breaker gauge is still exposed")
	}
	// The file's repositories were served throughout.
	if code, _ := b.get(t, "/repository/npm/is-number"); code != http.StatusOK {
		t.Errorf("file repository: %d", code)
	}
}

// TestRuntimeRepositoryInvalidSkipped stores a repository that names a rule
// the file does not declare: the server starts, serves the valid one,
// skips the invalid one with a log line and a metric, and serves it once
// it is fixed.
func TestRuntimeRepositoryInvalidSkipped(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	ctx := t.Context()
	put := func(name, spec string) meta.RuntimeRepository {
		t.Helper()
		m, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: name, Spec: []byte(spec), Actor: "test", Time: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	put("good", fmt.Sprintf(`{"name": "good", "format": "npm", "type": "proxy", "upstream": {"url": %q, "artifact_hosts": []}}`, w.npm.URL))
	bad := put("bad", fmt.Sprintf(`{"name": "bad", "format": "npm", "type": "proxy", "upstream": {"url": %q}, "policy": ["removed-rule"]}`, w.npm.URL))
	put("garbled", `{"name": "garbled", "nope": true}`)

	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	if code, _ := r.get(t, "/repository/good/is-number"); code != http.StatusOK {
		t.Errorf("valid runtime repository: %d", code)
	}
	for _, name := range []string{"bad", "garbled"} {
		if code, _ := r.get(t, "/repository/"+name+"/is-number"); code != http.StatusNotFound {
			t.Errorf("invalid runtime repository %s: %d, want 404", name, code)
		}
		if !strings.Contains(r.logs.String(), `"repo":"`+name+`"`) {
			t.Errorf("no log line names %s:\n%s", name, r.logs.String())
		}
	}
	_, body := r.get(t, "/metrics")
	for _, want := range []string{`stowhouse_runtime_repository_invalid{repo="bad"} 1`, `stowhouse_runtime_repositories 1`} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	got, err := r.srv.Admin().Get(ctx, "bad")
	if err != nil || !strings.Contains(got.Problem, "removed-rule") {
		t.Errorf("Get(bad) = %+v, %v; want a Problem naming the rule", got, err)
	}

	// Fixing it through the service layer serves it and clears the gauge.
	fixed := w.npm2()
	fixed.Name = "bad"
	if _, err := r.srv.Admin().Update(ctx, "admin", "bad", bad.Version, fixed); err != nil {
		t.Fatal(err)
	}
	if code, _ := r.get(t, "/repository/bad/is-number"); code != http.StatusOK {
		t.Errorf("fixed repository: %d", code)
	}
	if _, body := r.get(t, "/metrics"); strings.Contains(body, `stowhouse_runtime_repository_invalid{repo="bad"}`) {
		t.Error("the fixed repository is still reported invalid")
	}
}

// TestRuntimeRepositoryFirstLoadFails starts a server whose store cannot
// be read for runtime repositories: the file's repositories serve, the
// failure is logged at error level, and the runtime repositories arrive
// on a later poll once the store recovers.
func TestRuntimeRepositoryFirstLoadFails(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	if _, err := store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "npm2",
		Spec:  fmt.Appendf(nil, `{"name": "npm2", "format": "npm", "type": "proxy", "upstream": {"url": %q, "artifact_hosts": []}}`, w.npm.URL),
		Actor: "test", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	store.set(func(s *fakeStore) { s.runtimeErr = errors.New("connection refused") })

	r := start(t, fakeOptions(cfg, store))
	logs := r.logs.String()
	if !strings.Contains(logs, `"level":"ERROR","msg":"runtime repositories: first load failed`) ||
		!strings.Contains(logs, "connection refused") {
		t.Errorf("the failed first load is not logged at error level:\n%s", logs)
	}
	r.waitReady(t)
	if code, _ := r.get(t, "/repository/npm/is-number"); code != http.StatusOK {
		t.Errorf("file repository during the store failure: %d", code)
	}
	// What retention is told: the repositories it sees are not all of
	// them yet, so eviction's arming cleanup must wait (ADR 0044, 4a).
	if r.srv.repositoriesComplete() {
		t.Error("the repositories count as complete before the runtime ones loaded")
	}
	store.set(func(s *fakeStore) { s.runtimeErr = nil })
	r.waitFor(t, "/repository/npm2/is-number", http.StatusOK)
	if !r.srv.repositoriesComplete() {
		t.Error("the repositories do not count as complete after the first load")
	}
}

// failingFormat builds no handler, as a format would for a repository it
// cannot serve.
type failingFormat struct{ format.Format }

func (failingFormat) NewHandler(config.Repository, format.Deps) (http.Handler, error) {
	return nil, errors.New("cannot build")
}

// TestRuntimeRepositoryBuildFailureNoMetrics stores a runtime repository
// whose handler fails to build: it is not served and leaves no breaker or
// dry-run series behind, since nothing would ever remove them.
func TestRuntimeRepositoryBuildFailureNoMetrics(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	o := fakeOptions(cfg, store)
	o.AuditOutput, o.Logger = io.Discard, slog.New(slog.DiscardHandler)
	srv, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	// No Serve, so no poll loop reads formats while it is replaced.
	saved := formats[config.FormatNPM]
	formats[config.FormatNPM] = failingFormat{saved}
	t.Cleanup(func() { formats[config.FormatNPM] = saved })

	if _, err := store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: "npm3",
		Spec:  fmt.Appendf(nil, `{"name": "npm3", "format": "npm", "type": "proxy", "upstream": {"url": %q}}`, w.npm.URL),
		Actor: "test", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := srv.ApplyRuntimeRepositories(t.Context()); err != nil {
		t.Fatal(err)
	}
	if rec := serve(srv.Handler(), "/repository/npm3/is-number"); rec.Code != http.StatusNotFound {
		t.Errorf("unbuildable repository: %d, want 404", rec.Code)
	}
	body := serve(srv.Handler(), "/metrics").Body.String()
	if !strings.Contains(body, `stowhouse_runtime_repository_invalid{repo="npm3"} 1`) {
		t.Errorf("/metrics does not report npm3 invalid:\n%s", body)
	}
	for _, leak := range []string{`stowhouse_upstream_breaker_state{repo="npm3"}`, `stowhouse_policy_dry_run{repo="npm3"}`} {
		if strings.Contains(body, leak) {
			t.Errorf("/metrics has %s for a repository that was never built", leak)
		}
	}
}

// TestRuntimeRepositorySSRFGuard checks both halves of the guard on a
// server whose runtime repositories may not use internal addresses: the
// service layer refuses a loopback upstream at write time, and a
// repository that reached the store anyway (DNS changed after the write)
// cannot connect to it. The file's repositories, on the same loopback
// fake, are not guarded.
func TestRuntimeRepositorySSRFGuard(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(false)), store))
	r.waitReady(t)
	ctx := t.Context()

	_, err := r.srv.Admin().Create(ctx, "alice", w.npm2())
	var fe *config.FieldError
	if !errors.Is(err, config.ErrInvalid) || !errors.As(err, &fe) || fe.Path != "upstream.url" || !strings.Contains(fe.Msg, "127.0.0.1") {
		t.Fatalf("create with a loopback upstream: %v, want a field error on upstream.url", err)
	}
	if _, err := store.GetRuntimeRepository(ctx, "npm2"); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("refused repository was stored: %v", err)
	}

	spec, err := config.MarshalRepositoryJSON(w.npm2())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm2", Spec: spec, Actor: "test", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := r.srv.ApplyRuntimeRepositories(ctx); err != nil {
		t.Fatal(err)
	}
	if code, body := r.get(t, "/repository/npm2/is-number"); code < 500 {
		t.Errorf("runtime repository on a loopback upstream: %d %.200s, want a 5xx", code, body)
	}
	if code, _ := r.get(t, "/repository/npm/is-number"); code != http.StatusOK {
		t.Errorf("file repository on the same upstream: %d", code)
	}
}

// TestRuntimeRepositoryTokens checks a token may name a runtime repository
// before it exists, grants it once created, and that "*" covers it.
func TestRuntimeRepositoryTokens(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	const tokNPM2 = "stw_server_test_npm2_token_0123456789abcdefghijk" //nolint:gosec // Test token.
	authBlock := `auth:
  tokens:
    - {name: ci, sha256: ` + auth.Hash(tokenCI) + `, repositories: ["*"]}
    - {name: npm2-reader, sha256: ` + auth.Hash(tokNPM2) + `, repositories: [npm2]}
    - {name: npm-reader, sha256: ` + auth.Hash(tokenNPM) + `, repositories: [npm]}
`
	r := start(t, fakeOptions(w.configWith(t, "public", authBlock+runtimeBlock(true)), store))
	r.waitReady(t)
	const path = "/repository/npm2/is-number"
	if code, _ := r.get(t, path, bearer(tokNPM2)...); code != http.StatusNotFound {
		t.Fatalf("before create: %d, want 404", code)
	}
	if _, err := r.srv.Admin().Create(t.Context(), "alice", w.npm2()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		hdr  []string
		want int
	}{
		{"no token", nil, http.StatusUnauthorized},
		{"named token", bearer(tokNPM2), http.StatusOK},
		{"wildcard token", bearer(tokenCI), http.StatusOK},
		{"other repository's token", bearer(tokenNPM), http.StatusForbidden},
	} {
		if code, _ := r.get(t, path, tc.hdr...); code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, code, tc.want)
		}
	}
}

// TestRuntimeRepositoriesDisabled checks the service layer refuses writes
// and the node ignores the store when the feature is off.
func TestRuntimeRepositoriesDisabled(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.config(t, "public"), store))
	if _, err := r.srv.Admin().Create(t.Context(), "alice", w.npm2()); !errors.Is(err, admin.ErrDisabled) {
		t.Errorf("create with the feature off: %v, want ErrDisabled", err)
	}
	list, err := r.srv.Admin().List(context.Background())
	if err != nil || len(list) != 2 || list[0].Source != admin.SourceFile {
		t.Errorf("List = %+v, %v; want the two file repositories", list, err)
	}
}

// ageRule is a runtime min-age rule named "age".
func ageRule(d time.Duration) config.Rule {
	return config.Rule{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(d)}
}

// TestRuntimeRuleEditRebuildsNamingRepositories edits a runtime rule that
// one runtime repository names: the replica serves the new rule at once,
// rebuilding that repository only; another runtime repository and the
// file's repositories keep their handlers and behaviour.
func TestRuntimeRuleEditRebuildsNamingRepositories(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	r := start(t, fakeOptions(w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true)), store))
	r.waitReady(t)
	ctx := t.Context()
	svc := r.srv.Admin()

	rule, err := svc.CreateRule(ctx, "alice", ageRule(7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Create(ctx, "alice", w.npm2("age")); err != nil {
		t.Fatal(err)
	}
	other := w.npm2()
	other.Name = "npm3"
	if _, err := svc.Create(ctx, "alice", other); err != nil {
		t.Fatal(err)
	}
	const fresh = "/fresh-lib/-/fresh-lib-1.0.0.tgz"
	for _, tc := range []struct {
		repo string
		want int
	}{{"npm2", http.StatusForbidden}, {"npm3", http.StatusOK}, {"npm", http.StatusForbidden}} {
		if code, _ := r.get(t, "/repository/"+tc.repo+fresh); code != tc.want {
			t.Errorf("before the edit, %s: %d, want %d", tc.repo, code, tc.want)
		}
	}
	before := r.srv.router.snapshot()

	// fresh-lib was published seconds ago, so a 1ns minimum allows it.
	if _, err := svc.UpdateRule(ctx, "bob", "age", rule.Version, ageRule(time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	after := r.srv.router.snapshot()
	if after["npm2"] == before["npm2"] {
		t.Error("the repository naming the rule kept its handler")
	}
	for _, name := range []string{"npm3", "npm", "pypi"} {
		if after[name] != before[name] {
			t.Errorf("%s was rebuilt by an edit of a rule it does not name", name)
		}
	}
	for _, tc := range []struct {
		repo string
		want int
	}{{"npm2", http.StatusOK}, {"npm3", http.StatusOK}, {"npm", http.StatusForbidden}} {
		if code, _ := r.get(t, "/repository/"+tc.repo+fresh); code != tc.want {
			t.Errorf("after the edit, %s: %d, want %d", tc.repo, code, tc.want)
		}
	}
}

// TestRuntimeRuleInvalidSkipped stores a runtime rule that does not
// validate against the file and a repository naming it: the server
// starts, leaves the repository unserved with a log line and both
// metrics, and serves it once the rule is fixed.
func TestRuntimeRuleInvalidSkipped(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	ctx := t.Context()
	// A min-age rule without its min_age.
	bad, err := store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "age",
		Spec: []byte(`{"name": "age", "type": "min-age"}`), Actor: "test", Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := config.MarshalRepositoryJSON(w.npm2("age"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm2", Spec: spec,
		RuleRefs: []string{"age"}, Actor: "test", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}

	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	if code, _ := r.get(t, "/repository/npm2/is-number"); code != http.StatusNotFound {
		t.Errorf("repository naming an invalid rule: %d, want 404", code)
	}
	if code, _ := r.get(t, "/repository/npm/is-number"); code != http.StatusOK {
		t.Errorf("file repository: %d", code)
	}
	if logs := r.logs.String(); !strings.Contains(logs, `"msg":"runtime rule is not applied`) || !strings.Contains(logs, `"rule":"age"`) {
		t.Errorf("no log line names the invalid rule:\n%s", logs)
	}
	_, body := r.get(t, "/metrics")
	for _, want := range []string{`stowhouse_runtime_rule_invalid{rule="age"} 1`, `stowhouse_runtime_repository_invalid{repo="npm2"} 1`} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	got, err := r.srv.Admin().GetRule(ctx, "age")
	if err != nil || got.Problem == "" {
		t.Errorf("GetRule(age) = %+v, %v; want a Problem", got, err)
	}

	// Fixing the rule serves the repository and clears both gauges.
	if _, err := r.srv.Admin().UpdateRule(ctx, "admin", "age", bad.Version, ageRule(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if code, _ := r.get(t, "/repository/npm2/is-number"); code != http.StatusOK {
		t.Errorf("after fixing the rule: %d", code)
	}
	if code, _ := r.get(t, "/repository/npm2/fresh-lib/-/fresh-lib-1.0.0.tgz"); code != http.StatusForbidden {
		t.Errorf("fresh-lib under the fixed rule: %d, want 403", code)
	}
	_, body = r.get(t, "/metrics")
	for _, gone := range []string{`stowhouse_runtime_rule_invalid{rule="age"}`, `stowhouse_runtime_repository_invalid{repo="npm2"}`} {
		if strings.Contains(body, gone) {
			t.Errorf("/metrics still has %s", gone)
		}
	}
}

// TestRuntimeRepositoryRetype updates a runtime repository from proxy to
// hosted to group and back: each build's gauges are exported and those of
// the type it no longer is are removed.
func TestRuntimeRepositoryRetype(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	a := start(t, fakeOptions(cfg, newFakeStore()))
	a.waitReady(t)
	ctx := t.Context()
	breaker, dryRun := `stowhouse_upstream_breaker_state{repo="npm2"}`, `stowhouse_policy_dry_run{repo="npm2"}`
	check := func(step string, wantBreaker, wantDryRun bool) {
		t.Helper()
		_, body := a.get(t, "/metrics")
		if strings.Contains(body, breaker) != wantBreaker || strings.Contains(body, dryRun) != wantDryRun {
			t.Errorf("%s: breaker gauge %t, dry-run gauge %t; want %t, %t", step, strings.Contains(body, breaker), strings.Contains(body, dryRun), wantBreaker, wantDryRun)
		}
	}
	r, err := a.srv.Admin().Create(ctx, "alice", w.npm2())
	if err != nil {
		t.Fatal(err)
	}
	check("proxy", true, true)
	h := config.DefaultHosted()
	if r, err = a.srv.Admin().Update(ctx, "alice", "npm2", r.Version, config.Repository{Name: "npm2", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}); err != nil {
		t.Fatal(err)
	}
	check("hosted", false, true)
	if r, err = a.srv.Admin().Update(ctx, "alice", "npm2", r.Version, config.Repository{Name: "npm2", Format: config.FormatNPM, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"npm"}}}); err != nil {
		t.Fatal(err)
	}
	check("group", false, false)
	if _, err = a.srv.Admin().Update(ctx, "alice", "npm2", r.Version, w.npm2()); err != nil {
		t.Fatal(err)
	}
	check("proxy again", true, true)
}

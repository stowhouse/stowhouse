package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// osvRuntime is a server whose file repositories name no osv-malicious
// rule, so that everything /readyz waits for comes from runtime rules and
// repositories. It is not Served: the OSV syncer does not run, and the
// tests stand in for it with sync, so that the first feed sync is theirs
// to time.
type osvRuntime struct {
	t     *testing.T
	w     *world
	store *fakeStore
	srv   *Server
}

func (w *world) pypi2(policy ...string) config.Repository {
	up := config.DefaultUpstream()
	up.URL = w.pypi.URL
	up.ArtifactHosts = []string{}
	return config.Repository{Name: "pypi2", Format: config.FormatPyPI, Type: config.TypeProxy, Upstream: up, Policy: policy}
}

// osvRule is a runtime fail-closed osv-malicious rule.
func osvRule(name string, dryRun bool) config.Rule {
	return config.Rule{Name: name, Type: config.RuleOSVMalicious, OnError: config.FailClosed, DryRun: dryRun}
}

// newOSVRuntime starts a server on a fresh store after seed has filled it
// and mutate has changed the configuration.
func newOSVRuntime(t *testing.T, mutate func(*config.Config), seed func(*osvRuntime)) *osvRuntime {
	t.Helper()
	h := &osvRuntime{t: t, w: newWorld(t), store: newFakeStore()}
	cfg := h.w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	for i := range cfg.Repositories {
		cfg.Repositories[i].Policy = []string{"min-age"}
	}
	if mutate != nil {
		mutate(cfg)
	}
	if seed != nil {
		seed(h)
	}
	srv, err := New(t.Context(), fakeOptions(cfg, h.store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h.srv = srv
	return h
}

func (h *osvRuntime) get(path string) (int, string) {
	h.t.Helper()
	rec := &recorder{header: http.Header{}}
	req, _ := http.NewRequestWithContext(h.t.Context(), http.MethodGet, path, nil)
	h.srv.Handler().ServeHTTP(rec, req)
	return rec.code, rec.body.String()
}

// sync records a successful first sync of ecosystem's feed in the shared
// store, as any replica's syncer would.
func (h *osvRuntime) sync(ecosystem string) {
	h.t.Helper()
	now := time.Now()
	if err := h.store.ReplaceMalicious(h.t.Context(), ecosystem, nil, meta.FeedState{Ecosystem: ecosystem, LastSuccess: now, LastAttempt: now}); err != nil {
		h.t.Fatal(err)
	}
}

// ready is what /readyz answers: ready, or the problems it lists. It also
// checks Ready, which the UI and metrics read, against the same answer.
func (h *osvRuntime) ready() (bool, string) {
	h.t.Helper()
	code, body := h.get("/readyz")
	if ok, problems := h.srv.Ready(h.t.Context()); ok != (code == http.StatusOK) {
		h.t.Fatalf("/readyz = %d but Ready = %t %v", code, ok, problems)
	}
	return code == http.StatusOK, body
}

// expect asserts readiness and what each path answers. A not-ready node
// names problem (and none of the ecosystems in absent).
func (h *osvRuntime) expect(step string, ready bool, problem string, serve map[string]int, absent ...string) {
	h.t.Helper()
	ok, body := h.ready()
	if ok != ready || (!ready && !strings.Contains(body, problem)) {
		h.t.Errorf("%s: /readyz ready = %t %q, want ready = %t containing %q", step, ok, body, ready, problem)
	}
	for _, a := range absent {
		if strings.Contains(body, a) {
			h.t.Errorf("%s: /readyz %q must not mention %q", step, body, a)
		}
	}
	for path, want := range serve {
		if code, body := h.get(path); code != want {
			h.t.Errorf("%s: GET %s = %d, want %d\n%.300s", step, path, code, want, body)
		}
	}
}

const (
	npmFile  = "/repository/npm/is-number/-/is-number-7.0.0.tgz"
	npm2File = "/repository/npm2/is-number/-/is-number-7.0.0.tgz"
	pypi2Pkg = "/repository/pypi2/files/six/1.16.0/six-1.16.0-py2.py3-none-any.whl"
)

// TestReadinessFollowsRuntimeRoutes walks readiness and package serving
// through the changes runtime reconciliation applies: each case builds its
// own node and changes it step by step. A route's policy engine reuses a
// feed state it read for policy.DefaultFeedStateTTL, so a route that
// refused for want of a first sync keeps refusing for up to that long
// after it; the steps after a sync therefore check readiness only, and
// "repository created over an already synced feed" checks serving.
func TestReadinessFollowsRuntimeRoutes(t *testing.T) {
	ctx := t.Context()
	rule := func(t *testing.T, h *osvRuntime, spec config.Rule) admin.Rule {
		t.Helper()
		r, err := h.srv.Admin().CreateRule(ctx, "alice", spec)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	repo := func(t *testing.T, h *osvRuntime, spec config.Repository) admin.Repository {
		t.Helper()
		r, err := h.srv.Admin().Create(ctx, "alice", spec)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("empty runtime bootstrap", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		h.expect("nothing at runtime", true, "", map[string]int{npmFile: 200, npm2File: 404})
	})

	t.Run("runtime repository stored before start gates the first load", func(t *testing.T) {
		h := newOSVRuntime(t, nil, func(h *osvRuntime) {
			now := time.Now()
			spec, err := config.MarshalRuleJSON(osvRule("osv-rt", false))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "osv-rt", Spec: spec, Actor: "test", Time: now}); err != nil {
				t.Fatal(err)
			}
			rspec, err := config.MarshalRepositoryJSON(h.w.npm2("osv-rt"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm2", Spec: rspec, RuleRefs: []string{"osv-rt"}, Actor: "test", Time: now}); err != nil {
				t.Fatal(err)
			}
		})
		h.expect("before the first sync", false, "osv npm: never synced", map[string]int{npm2File: 403, npmFile: 200})
		h.sync("npm")
		h.expect("after the first sync", true, "", nil)
	})

	t.Run("repository creation and first feed sync", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		rule(t, h, osvRule("osv-rt", false))
		h.expect("rule alone", true, "", map[string]int{npmFile: 200})
		repo(t, h, h.w.npm2("osv-rt"))
		h.expect("npm2 created", false, "osv npm: never synced", map[string]int{npm2File: 403, npmFile: 200})
		repo(t, h, h.w.pypi2("osv-rt"))
		h.expect("pypi2 created", false, "osv PyPI: never synced", map[string]int{pypi2Pkg: 403})
		h.sync("npm")
		h.expect("npm synced", false, "osv PyPI: never synced", map[string]int{pypi2Pkg: 403}, "osv npm")
		h.sync("PyPI")
		h.expect("PyPI synced", true, "", nil)
	})

	t.Run("repository created over an already synced feed", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		h.sync("npm")
		rule(t, h, osvRule("osv-rt", false))
		repo(t, h, h.w.npm2("osv-rt"))
		h.expect("npm2 created", true, "", map[string]int{npm2File: 200})
	})

	t.Run("a repository that does not enforce does not gate", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		rule(t, h, osvRule("osv-rt", true))
		repo(t, h, h.w.npm2("osv-rt"))
		h.expect("rule in dry-run", true, "", map[string]int{npm2File: 200})
		failOpen := osvRule("osv-open", false)
		failOpen.OnError = config.FailOpen
		rule(t, h, failOpen)
		repo(t, h, h.w.pypi2("osv-open"))
		h.expect("fail-open rule", true, "", map[string]int{pypi2Pkg: 200})
		dry := h.w.npm2("osv-rt")
		dry.Name = "npm3"
		dry.DryRun = new(true)
		repo(t, h, dry)
		h.expect("repository in dry-run", true, "", map[string]int{"/repository/npm3/is-number/-/is-number-7.0.0.tgz": 200})
	})

	t.Run("enforcement enabled and disabled by editing the rule", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		r := rule(t, h, osvRule("osv-rt", true))
		repo(t, h, h.w.npm2("osv-rt"))
		h.expect("dry-run", true, "", map[string]int{npm2File: 200})
		var err error
		if r, err = h.srv.Admin().UpdateRule(ctx, "bob", "osv-rt", r.Version, osvRule("osv-rt", false)); err != nil {
			t.Fatal(err)
		}
		h.expect("enforcing", false, "osv npm: never synced", map[string]int{npm2File: 403})
		h.sync("npm")
		h.expect("synced", true, "", nil)
		if _, err := h.srv.Admin().UpdateRule(ctx, "bob", "osv-rt", r.Version, osvRule("osv-rt", true)); err != nil {
			t.Fatal(err)
		}
		h.expect("dry-run again", true, "", map[string]int{npm2File: 200})
	})

	t.Run("repository dry-run toggled by update", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		rule(t, h, osvRule("osv-rt", false))
		spec := h.w.npm2("osv-rt")
		spec.DryRun = new(true)
		r := repo(t, h, spec)
		h.expect("repository in dry-run", true, "", map[string]int{npm2File: 200})
		spec.DryRun = new(false)
		r, err := h.srv.Admin().Update(ctx, "bob", "npm2", r.Version, spec)
		if err != nil {
			t.Fatal(err)
		}
		h.expect("repository enforcing", false, "osv npm: never synced", map[string]int{npm2File: 403})
		spec.DryRun = new(true)
		if _, err := h.srv.Admin().Update(ctx, "bob", "npm2", r.Version, spec); err != nil {
			t.Fatal(err)
		}
		h.expect("repository in dry-run again", true, "", map[string]int{npm2File: 200})
	})

	t.Run("removing the last dependent repository", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		rule(t, h, osvRule("osv-rt", false))
		a := repo(t, h, h.w.npm2("osv-rt"))
		second := h.w.npm2("osv-rt")
		second.Name = "npm3"
		b := repo(t, h, second)
		h.expect("two dependents", false, "osv npm: never synced", map[string]int{npm2File: 403})
		if err := h.srv.Admin().Delete(ctx, "bob", "npm2", a.Version); err != nil {
			t.Fatal(err)
		}
		h.expect("one dependent left", false, "osv npm: never synced", map[string]int{npm2File: 404, "/repository/npm3/is-number/-/is-number-7.0.0.tgz": 403})
		if err := h.srv.Admin().Delete(ctx, "bob", "npm3", b.Version); err != nil {
			t.Fatal(err)
		}
		h.expect("none left", true, "", map[string]int{"/repository/npm3/is-number/-/is-number-7.0.0.tgz": 404, npmFile: 200})
	})

	t.Run("policy emptied by update", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		rule(t, h, osvRule("osv-rt", false))
		r := repo(t, h, h.w.npm2("osv-rt"))
		h.expect("naming the rule", false, "osv npm: never synced", map[string]int{npm2File: 403})
		if _, err := h.srv.Admin().Update(ctx, "bob", "npm2", r.Version, h.w.npm2()); err != nil {
			t.Fatal(err)
		}
		h.expect("policy emptied", true, "", map[string]int{npm2File: 200})
	})

	t.Run("rejected updates change neither readiness nor serving", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		rr := rule(t, h, osvRule("osv-rt", true))
		r := repo(t, h, h.w.npm2("osv-rt"))
		h.expect("dry-run", true, "", map[string]int{npm2File: 200})

		// A stale version, and a repository naming a rule that does not exist.
		if _, err := h.srv.Admin().UpdateRule(ctx, "bob", "osv-rt", rr.Version+1, osvRule("osv-rt", false)); !errors.Is(err, admin.ErrConflict) {
			t.Fatalf("stale rule update: %v, want ErrConflict", err)
		}
		if _, err := h.srv.Admin().Update(ctx, "bob", "npm2", r.Version, h.w.npm2("osv-rt", "missing")); err == nil {
			t.Fatal("update naming a missing rule was accepted")
		}
		if _, err := h.srv.Admin().UpdateRule(ctx, "bob", "osv-rt", rr.Version, config.Rule{Name: "osv-rt", Type: "no-such-type"}); err == nil {
			t.Fatal("update to an unknown rule type was accepted")
		}
		h.expect("rejected while in dry-run", true, "", map[string]int{npm2File: 200})

		// The same rejections while enforcing keep the node waiting.
		if _, err := h.srv.Admin().UpdateRule(ctx, "bob", "osv-rt", rr.Version, osvRule("osv-rt", false)); err != nil {
			t.Fatal(err)
		}
		if _, err := h.srv.Admin().Update(ctx, "bob", "npm2", r.Version, h.w.npm2("osv-rt", "missing")); err == nil {
			t.Fatal("update naming a missing rule was accepted")
		}
		h.expect("rejected while enforcing", false, "osv npm: never synced", map[string]int{npm2File: 403})
	})

	t.Run("a stored repository that does not validate is not served and does not gate", func(t *testing.T) {
		h := newOSVRuntime(t, nil, func(h *osvRuntime) {
			now := time.Now()
			spec, err := config.MarshalRuleJSON(osvRule("osv-rt", false))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.CreateRuntimeRule(ctx, meta.RuntimeRuleWrite{Name: "osv-rt", Spec: spec, Actor: "test", Time: now}); err != nil {
				t.Fatal(err)
			}
			rspec, err := config.MarshalRepositoryJSON(h.w.npm2("osv-rt", "missing"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm2", Spec: rspec, RuleRefs: []string{"osv-rt"}, Actor: "test", Time: now}); err != nil {
				t.Fatal(err)
			}
		})
		h.expect("invalid repository", true, "", map[string]int{npm2File: 404, npmFile: 200})
	})

	t.Run("a failed load keeps the previous routes and readiness", func(t *testing.T) {
		h := newOSVRuntime(t, nil, nil)
		rule(t, h, osvRule("osv-rt", false))
		r := repo(t, h, h.w.npm2("osv-rt"))
		h.expect("enforcing", false, "osv npm: never synced", map[string]int{npm2File: 403})
		if err := h.store.DeleteRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "npm2", Version: r.Version, Actor: "bob", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
		h.store.set(func(s *fakeStore) { s.runtimeErr = errors.New("db down") })
		if err := h.srv.ApplyRuntimeRepositories(ctx); err == nil {
			t.Fatal("apply succeeded with the generation unreadable")
		}
		h.expect("load failed", false, "osv npm: never synced", map[string]int{npm2File: 403})
		h.store.set(func(s *fakeStore) { s.runtimeErr = nil })
		if err := h.srv.ApplyRuntimeRepositories(ctx); err != nil {
			t.Fatal(err)
		}
		h.expect("load recovered", true, "", map[string]int{npm2File: 404})
	})

	t.Run("grace period", func(t *testing.T) {
		h := newOSVRuntime(t, func(c *config.Config) { c.OSV.ReadinessGrace = config.Duration(time.Hour) }, nil)
		now := h.srv.ready.start
		h.srv.ready.now = func() time.Time { return now }
		rule(t, h, osvRule("osv-rt", false))
		repo(t, h, h.w.npm2("osv-rt"))
		h.expect("inside the grace", false, "osv npm: never synced", map[string]int{npm2File: 403})
		now = now.Add(time.Hour)
		// Past the grace the node takes traffic, its fail-closed rule
		// still refusing until the first sync.
		h.expect("grace over", true, "", map[string]int{npm2File: 403})
		repo(t, h, h.w.pypi2("osv-rt"))
		h.expect("repository created after the grace", true, "", map[string]int{pypi2Pkg: 403})
		h.sync("npm")
		h.sync("PyPI")
		h.expect("synced", true, "", nil)
	})
}

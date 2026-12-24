package ui_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/ui"
	"github.com/stowhouse/stowhouse/internal/usage"
)

// fakeGC is api.GC over a fixed list of runs.
type fakeGC struct {
	mu                        sync.Mutex
	runs                      []meta.GCRun
	startErr, listErr, getErr error
	started                   []gc.Request
}

func (f *fakeGC) StartBackground(req gc.Request) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, req)
	if f.startErr != nil {
		return 0, f.startErr
	}
	return 42, nil
}

func (f *fakeGC) Runs(context.Context, int) ([]meta.GCRun, error) { return f.runs, f.listErr }

func (f *fakeGC) ReleasePins(context.Context, string, string) (int64, error) { return 0, nil }

func (f *fakeGC) RunByID(_ context.Context, id int64) (meta.GCRun, error) {
	if f.getErr != nil {
		return meta.GCRun{}, f.getErr
	}
	for _, r := range f.runs {
		if r.ID == id {
			return r, nil
		}
	}
	return meta.GCRun{}, fmt.Errorf("fake: run %d: %w", id, meta.ErrNotFound)
}

func (f *fakeGC) requests() []gc.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]gc.Request(nil), f.started...)
}

// fakeRetention is api.Retention over fixed runs and items.
type fakeRetention struct {
	mu                                  sync.Mutex
	runs                                []meta.RetentionRun
	items                               []meta.RetentionItem
	startErr, listErr, getErr, itemsErr error
	started                             []retention.Request
	filters                             []meta.RetentionItemFilter
}

func (f *fakeRetention) StartBackground(req retention.Request) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, req)
	if f.startErr != nil {
		return 0, f.startErr
	}
	return 7, nil
}

func (f *fakeRetention) Runs(context.Context, int) ([]meta.RetentionRun, error) {
	return f.runs, f.listErr
}

func (f *fakeRetention) RunByID(_ context.Context, id int64) (meta.RetentionRun, error) {
	if f.getErr != nil {
		return meta.RetentionRun{}, f.getErr
	}
	for _, r := range f.runs {
		if r.ID == id {
			return r, nil
		}
	}
	return meta.RetentionRun{}, fmt.Errorf("fake: run %d: %w", id, meta.ErrNotFound)
}

// Items filters and pages like the store: Seq is the item's index + 1.
func (f *fakeRetention) Items(_ context.Context, flt meta.RetentionItemFilter) (meta.RetentionItemPage, error) {
	f.mu.Lock()
	f.filters = append(f.filters, flt)
	f.mu.Unlock()
	if f.itemsErr != nil {
		return meta.RetentionItemPage{}, f.itemsErr
	}
	var p meta.RetentionItemPage
	for i, it := range f.items {
		seq := int64(i + 1)
		if it.RunID != flt.RunID || seq <= flt.After || (flt.Repo != "" && it.Repo != flt.Repo) || (flt.Action != "" && it.Action != flt.Action) {
			continue
		}
		if len(p.Items) == flt.Limit {
			break
		}
		p.Items, p.Seqs = append(p.Items, it), append(p.Seqs, seq)
	}
	return p, nil
}

func (f *fakeRetention) requests() []retention.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]retention.Request(nil), f.started...)
}

func (f *fakeRetention) lastFilter() meta.RetentionItemFilter {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.filters[len(f.filters)-1]
}

// fakeUsage is api.Usage over fixed entries.
type fakeUsage struct {
	mu                    sync.Mutex
	entries               []usage.Entry
	listErr, reconcileErr error
	report                usage.Report
	reconciles            int
}

func (f *fakeUsage) List(context.Context) ([]usage.Entry, error) { return f.entries, f.listErr }

func (f *fakeUsage) Namespaces(context.Context, string) ([]usage.NamespaceEntry, error) {
	return nil, f.listErr
}

func (f *fakeUsage) Reconcile(context.Context) (usage.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconciles++
	return f.report, f.reconcileErr
}

func (f *fakeUsage) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reconciles
}

// opsEnv is a UI handler over the fakes, signed in through a real
// server's sessions: the handler is served on its own listener, and the
// requests carry the server's Origin, which the CSRF check compares with
// base_url.
type opsEnv struct {
	*env
	base                  string
	admin, viewer         *http.Cookie
	adminCSRF, viewerCSRF string
}

func newOpsEnv(t *testing.T, g api.GC, r api.Retention, u api.Usage) *opsEnv {
	t.Helper()
	e := newEnv(t, true)
	cfg, err := config.Parse(strings.NewReader(testConfig(t, e.url, e.idp.URL, true)))
	if err != nil {
		t.Fatal(err)
	}
	h, err := ui.New(ui.Options{Config: cfg, API: e.srv.API(), Sessions: e.srv.Sessions(), GC: g, RetentionRuns: r, UsageList: u})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Mount(mux.Handle)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	o := &opsEnv{env: e, base: ts.URL}
	o.admin, o.adminCSRF = e.signIn(t, "alice", "admins")
	o.viewer, o.viewerCSRF = e.signIn(t, "victor", "viewers")
	return o
}

func (o *opsEnv) get(t *testing.T, path string, c *http.Cookie) reply {
	t.Helper()
	return o.send(t, http.MethodGet, o.base+path, nil, nil, c)
}

func (o *opsEnv) post(t *testing.T, path string, form url.Values, c *http.Cookie) reply {
	t.Helper()
	return o.send(t, http.MethodPost, o.base+path, form, nil, c)
}

func opsRedirect(t *testing.T, what string, r reply, location string) {
	t.Helper()
	if r.code != http.StatusSeeOther || r.header.Get("Location") != location {
		t.Errorf("%s: %d to %q, want 303 to %q\n%s", what, r.code, r.header.Get("Location"), location, r.body)
	}
}

func opsLacks(t *testing.T, what string, r reply, absent ...string) {
	t.Helper()
	for _, s := range absent {
		if strings.Contains(r.body, s) {
			t.Errorf("%s: body has %q", what, s)
		}
	}
}

// TestOperationsNotEnabled checks every page on a server without the
// services: the lists say so, a run page or a start is a 404 that says so.
func TestOperationsNotEnabled(t *testing.T) {
	o := newOpsEnv(t, nil, nil, nil)
	for path, want := range map[string]string{
		"/ui/storage":   "Storage usage is not enabled on this server.",
		"/ui/retention": "Retention is not enabled on this server.",
		"/ui/gc":        "Garbage collection is not enabled on this server.",
	} {
		r := o.get(t, path, o.admin)
		expect(t, path, r, http.StatusOK, want)
		opsLacks(t, path, r, "<form method=\"post\" action=\""+path)
	}
	for path, want := range map[string]string{
		"/ui/retention/1": "Retention is not enabled on this server.",
		"/ui/gc/1":        "Garbage collection is not enabled on this server.",
	} {
		expect(t, path, o.get(t, path, o.admin), http.StatusNotFound, want)
	}
	for path, want := range map[string]string{
		"/ui/storage/reconcile": "Storage usage is not enabled on this server.",
		"/ui/retention":         "Retention is not enabled on this server.",
		"/ui/gc":                "Garbage collection is not enabled on this server.",
	} {
		expect(t, "POST "+path, o.post(t, path, url.Values{"csrf": {o.adminCSRF}}, o.admin), http.StatusNotFound, want)
	}
}

// TestStoragePage checks the usage list: sorted by bytes, plates and links
// for configured repositories, meters and over badges against limits,
// totals, and the recount button for admins only.
func TestStoragePage(t *testing.T) {
	reconciled := time.Now().Add(-2 * time.Hour)
	older := reconciled.Add(-time.Hour)
	u := &fakeUsage{entries: []usage.Entry{
		{Repo: "npm", Bytes: 150, Files: 1, LimitBytes: 100, LimitKind: usage.KindCache, ReconciledAt: &older},
		{Repo: "gone", Bytes: 2048, Files: 3, ReconciledAt: &reconciled},
		{Repo: "quiet", Bytes: 150, Files: 2, LimitBytes: 1000, LimitKind: usage.KindQuota},
	}}
	o := newOpsEnv(t, nil, nil, u)

	r := o.get(t, "/ui/storage", o.viewer)
	expect(t, "viewer", r, http.StatusOK, `aria-current="page">Usage`, "<dt>Stored</dt><dd>2.3 KiB</dd>", "<dt>Files</dt><dd>6</dd>",
		"<dt>Repositories</dt><dd>3</dd>", "<dt>Over their limit</dt><dd>1</dd>", "2h 0m ago",
		`<span class="plate" title="npm format">npm</span><a href="/ui/repositories/npm">npm</a>`,
		`gone <span class="badge muted">not configured</span>`,
		`<meter min="0" max="100" high="90" optimum="0" value="150">150%</meter>`, "150% of 100 B", "cache budget",
		`<span class="badge warn">over</span>`, "15% of 1000 B", "quota", "no limit")
	opsLacks(t, "viewer", r, "Recount usage", `href="/ui/repositories/gone"`)
	body := mainContent(t, r.body)
	gone, npm, quiet := strings.Index(body, "gone"), strings.Index(body, `href="/ui/repositories/npm"`), strings.Index(body, "quiet")
	if gone < 0 || npm < 0 || quiet < 0 || gone > npm || npm > quiet {
		t.Errorf("rows not by bytes, then name: gone %d npm %d quiet %d", gone, npm, quiet)
	}

	expect(t, "admin", o.get(t, "/ui/storage", o.admin), http.StatusOK, `action="/ui/storage/reconcile"`, "Recount usage")
	expect(t, "notice", o.get(t, "/ui/storage?done=recounted&fixed=2", o.admin), http.StatusOK,
		"Usage recounted. 2 repositories had drifted")
	expect(t, "notice, one fixed", o.get(t, "/ui/storage?done=recounted&fixed=1", o.admin), http.StatusOK, "1 repository had drifted")
	r = o.get(t, "/ui/storage?done=recounted&fixed=0", o.admin)
	expect(t, "notice, none fixed", r, http.StatusOK, "Usage recounted.")
	opsLacks(t, "notice, none fixed", r, "had drifted")

	u.entries = nil
	r = o.get(t, "/ui/storage", o.viewer)
	expect(t, "empty", r, http.StatusOK, "No repository stores anything yet", "<dt>Last recount</dt><dd>never</dd>")

	u.listErr = errors.New(faultText)
	expectInternal(t, "list fails", o.get(t, "/ui/storage", o.viewer))
}

// TestStoragePageNamespaces checks the storage page names a repository's
// namespace limits (ADR 0044, amendment), links to them and counts a
// repository with a full namespace as over its limit.
func TestStoragePageNamespaces(t *testing.T) {
	u := &fakeUsage{entries: []usage.Entry{
		{Repo: "npm", Bytes: 150, Files: 3, LimitBytes: 1000, LimitKind: usage.KindQuota, Namespaces: []usage.NamespaceEntry{
			{Namespace: "@acme", Bytes: 100, Files: 2, LimitBytes: 100}, {Namespace: "@tools", Bytes: 5, Files: 1, LimitBytes: 50}}},
		{Repo: "other", Bytes: 10, Files: 1, Namespaces: []usage.NamespaceEntry{{Namespace: "team", Bytes: 10, Files: 1, LimitBytes: 50}}},
		{Repo: "plain", Bytes: 1, Files: 1, Namespaces: []usage.NamespaceEntry{}},
	}}
	o := newOpsEnv(t, nil, nil, u)
	r := o.get(t, "/ui/storage", o.viewer)
	expect(t, "namespaces", r, http.StatusOK, "<dt>Over their limit</dt><dd>1</dd>", "15% of 1000 B",
		`<br><a href="/ui/repositories/npm#namespaces">2 namespace limits</a> <span class="badge bad">1 over</span>`,
		`<a href="/ui/repositories/other#namespaces">1 namespace limit</a></td>`, `<span class="muted">no limit</span>`,
		"the limit of a namespace")
	if n := strings.Count(mainContent(t, r.body), `<span class="muted">no limit</span>`); n != 1 {
		t.Errorf("%d rows say no limit, want only the repository without any", n)
	}
}

// TestStorageReconcile checks the recount: admins only, CSRF-checked, a
// notice naming the corrections, and a clear 409 while another runs.
func TestStorageReconcile(t *testing.T) {
	u := &fakeUsage{entries: []usage.Entry{{Repo: "npm", Bytes: 1}}, report: usage.Report{Corrections: []usage.Correction{{Repo: "npm"}}}}
	o := newOpsEnv(t, nil, nil, u)

	expect(t, "viewer", o.post(t, "/ui/storage/reconcile", url.Values{"csrf": {o.viewerCSRF}}, o.viewer), http.StatusForbidden, "Forbidden")
	expect(t, "no CSRF", o.post(t, "/ui/storage/reconcile", url.Values{}, o.admin), http.StatusForbidden, "Request refused")
	if n := u.count(); n != 0 {
		t.Fatalf("refused posts reconciled %d times", n)
	}
	opsRedirect(t, "admin", o.post(t, "/ui/storage/reconcile", url.Values{"csrf": {o.adminCSRF}}, o.admin), "/ui/storage?done=recounted&fixed=1")

	u.reconcileErr = usage.ErrBusy
	expect(t, "busy", o.post(t, "/ui/storage/reconcile", url.Values{"csrf": {o.adminCSRF}}, o.admin), http.StatusConflict,
		"Usage not recounted.", "Another replica is recounting usage right now")
	u.reconcileErr = errors.New(faultText)
	expectInternal(t, "fails", o.post(t, "/ui/storage/reconcile", url.Values{"csrf": {o.adminCSRF}}, o.admin))
	if n := u.count(); n != 3 {
		t.Errorf("reconciled %d times, want 3", n)
	}
}

func retentionFixture() *fakeRetention {
	start := time.Now().Add(-time.Hour)
	f := &fakeRetention{runs: []meta.RetentionRun{
		{ID: 3, StartedAt: start, Mode: meta.RetentionModeDryRun, Trigger: "api", Principal: "alice", State: meta.RetentionRunning},
		{ID: 2, StartedAt: start, FinishedAt: start.Add(time.Minute), Mode: meta.RetentionModeDelete, Trigger: "schedule", Principal: "system",
			State: meta.RetentionFailed, Forced: true, Error: "pq: secret database detail",
			Summary: meta.RetentionSummary{Refused: "the session is untagged", Repos: []meta.RetentionRepoSummary{
				{Repo: "npm", Armed: true, Considered: 60, Delete: 51, Deleted: 50, Protected: 4, KeptOnRecheck: 1, Bytes: 2048},
				{Repo: "other", DryRun: true, Brake: "would delete 9 of 10", Considered: 10, Delete: 9},
				{Repo: "broken", Error: "pq: repo detail"},
			}}},
	}}
	for i := range 150 {
		action := meta.RetentionWouldDelete
		if i%2 == 1 {
			action = meta.RetentionProtected
		}
		f.items = append(f.items, meta.RetentionItem{RunID: 2, Repo: "npm", Ecosystem: "npm", Kind: meta.RetentionKindCached, Name: "left-pad",
			Version: fmt.Sprintf("1.0.%d", i), Action: action, Reason: "unused_for 720h", Bytes: 10, Age: start, LastUsed: start})
	}
	f.items = append(f.items,
		meta.RetentionItem{RunID: 2, Repo: "other", Kind: "file", Name: "a.txt", Action: meta.RetentionDeleted},
		meta.RetentionItem{RunID: 2, Repo: "other", Kind: "file", Name: "b.txt", Action: meta.RetentionKeptOnRecheck})
	return f
}

// TestRetentionRunsPage checks the run list for a viewer (read only,
// errors hidden) and an admin (the start form, errors shown).
func TestRetentionRunsPage(t *testing.T) {
	f := retentionFixture()
	o := newOpsEnv(t, nil, f, nil)

	r := o.get(t, "/ui/retention", o.viewer)
	expect(t, "viewer", r, http.StatusOK, `aria-current="page">Retention runs`, `href="/ui/retention/3"`, `href="/ui/retention/2"`,
		`<span class="badge muted">dry run</span>`, `<span class="badge warn">delete</span> <span class="badge bad">forced</span>`,
		`<span class="badge accent">running</span>`, `<span class="badge bad">failed</span>`, "system <span class=\"muted\">schedule</span>",
		`<td class="num">70</td>`, `<td class="num">60</td>`)
	opsLacks(t, "viewer", r, "Start retention run", "secret database detail")
	if strings.Index(r.body, `href="/ui/retention/3"`) > strings.Index(r.body, `href="/ui/retention/2"`) {
		t.Error("runs are not newest first")
	}

	r = o.get(t, "/ui/retention", o.admin)
	expect(t, "admin", r, http.StatusOK, "Start retention run", `id="dry_run" name="dry_run" checked`, `<option value="npm">npm</option>`,
		"Force: override the brake and arming")

	f.runs = nil
	expect(t, "empty, admin", o.get(t, "/ui/retention", o.admin), http.StatusOK, "No retention runs yet. Start a dry run")
	expect(t, "empty, viewer", o.get(t, "/ui/retention", o.viewer), http.StatusOK, "No retention runs yet. Scheduled runs")
	f.listErr = errors.New(faultText)
	expectInternal(t, "list fails", o.get(t, "/ui/retention", o.viewer))
}

// TestStartRetention checks starting a run: admins only, a dry run starts
// at once, a deleting run asks first, and the service's refusals come back
// as field errors or a 409.
func TestStartRetention(t *testing.T) {
	f := retentionFixture()
	o := newOpsEnv(t, nil, f, nil)
	form := func(kv ...string) url.Values {
		v := url.Values{"csrf": {o.adminCSRF}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}

	expect(t, "viewer", o.post(t, "/ui/retention", url.Values{"csrf": {o.viewerCSRF}, "dry_run": {"on"}}, o.viewer), http.StatusForbidden, "Forbidden")
	expect(t, "no CSRF", o.post(t, "/ui/retention", url.Values{"dry_run": {"on"}}, o.admin), http.StatusForbidden, "Request refused")
	if n := len(f.requests()); n != 0 {
		t.Fatalf("refused posts started %d runs", n)
	}

	opsRedirect(t, "dry run", o.post(t, "/ui/retention", form("dry_run", "on", "repo", "npm"), o.admin), "/ui/retention/7?done=started")
	r := o.post(t, "/ui/retention", form("force", "on", "repo", "npm"), o.admin)
	expect(t, "delete asks", r, http.StatusOK, "Start a deleting retention run?", "Force is on", `name="confirm" value="yes"`,
		`name="force" value="on"`, `name="repo" value="npm"`, "<code>npm</code>")
	r = o.post(t, "/ui/retention", form(), o.admin)
	expect(t, "delete asks, every repository", r, http.StatusOK, "every repository", "only reported on")
	opsLacks(t, "delete asks, every repository", r, `name="force"`)
	opsRedirect(t, "delete confirmed", o.post(t, "/ui/retention", form("confirm", "yes", "force", "on", "repo", "npm"), o.admin),
		"/ui/retention/7?done=started")
	got := f.requests()
	want := []retention.Request{
		{Mode: meta.RetentionModeDryRun, Repo: "npm", Trigger: retention.TriggerAPI, Principal: got[0].Principal},
		{Mode: meta.RetentionModeDelete, Force: true, Repo: "npm", Trigger: retention.TriggerAPI, Principal: got[0].Principal},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) || got[0].Principal == "" {
		t.Errorf("started %+v, want %+v", got, want)
	}

	for _, tc := range []struct {
		name string
		err  error
		form url.Values
		code int
		want []string
	}{
		{"busy", retention.ErrBusy, form("dry_run", "on"), http.StatusConflict, []string{"A retention run is in progress"}},
		{"unknown repo", fmt.Errorf("%w: %q", retention.ErrUnknownRepo, "nope"), form("dry_run", "on", "repo", "nope"), http.StatusBadRequest,
			[]string{`id="repo-error"`, "Retention does not touch nope"}},
		{"force on a dry run", fmt.Errorf("retention: force needs delete mode: %w", meta.ErrInvalid), form("dry_run", "on", "force", "on"),
			http.StatusBadRequest, []string{`id="force-error"`, "Force only applies to a run that deletes", `id="force" name="force" checked`}},
		{"other invalid", fmt.Errorf("retention: bad: %w", meta.ErrInvalid), form("dry_run", "on"), http.StatusBadRequest,
			[]string{"The run did not start: retention: bad"}},
	} {
		f.startErr = tc.err
		expect(t, tc.name, o.post(t, "/ui/retention", tc.form, o.admin), tc.code, tc.want...)
	}
	f.startErr = errors.New(faultText)
	expectInternal(t, "fails", o.post(t, "/ui/retention", form("dry_run", "on"), o.admin))
}

// TestRetentionRunPage checks a run's report: the summary per repository,
// the items filtered and paged, the running state and the 404s.
func TestRetentionRunPage(t *testing.T) {
	f := retentionFixture()
	o := newOpsEnv(t, nil, f, nil)

	r := o.get(t, "/ui/retention/2?done=started", o.admin)
	expect(t, "admin", r, http.StatusOK, "Retention run started.", "Retention run #2", "pq: secret database detail", "pq: repo detail",
		"the session is untagged", `<span class="plate" title="npm format">npm</span><a href="/ui/repositories/npm">npm</a>`,
		`<span class="badge good">armed</span>`, `<span class="badge muted">not armed</span> <span class="badge muted">reported only</span>`,
		`<span class="badge warn">braked</span>`, "60 of 70", "left-pad", "1.0.0", "1.0.99", `<span class="badge warn">would delete</span>`,
		`<span class="badge good">protected</span>`, `href="/ui/retention/2?after=100" rel="next"`)
	opsLacks(t, "admin", r, "1.0.100<", "First page", "Refresh", "still running")
	if flt := f.lastFilter(); flt.RunID != 2 || flt.Limit != 100 || flt.After != 0 {
		t.Errorf("filter %+v", flt)
	}

	r = o.get(t, "/ui/retention/2", o.viewer)
	expect(t, "viewer", r, http.StatusOK, "The run failed; an admin can see why.")
	opsLacks(t, "viewer", r, "secret database detail", "pq: repo detail", "Retention run started.")

	r = o.get(t, "/ui/retention/2?after=100", o.viewer)
	expect(t, "second page", r, http.StatusOK, "1.0.100", "1.0.149", "a.txt", `href="/ui/retention/2?">First page`)
	opsLacks(t, "second page", r, "Next page", "1.0.99<")

	r = o.get(t, "/ui/retention/2?repo=other&action=kept", o.viewer)
	expect(t, "filtered", r, http.StatusOK, "b.txt", `<span class="badge muted">kept on recheck</span>`, `<option value="other" selected>`,
		`<option value="kept" selected>`, `href="/ui/retention/2">Clear</a>`)
	opsLacks(t, "filtered", r, "a.txt", "left-pad")
	if flt := f.lastFilter(); flt.Repo != "other" || flt.Action != "kept" {
		t.Errorf("filter %+v", flt)
	}
	r = o.get(t, "/ui/retention/2?repo=other&action=deleted", o.viewer)
	expect(t, "deleted", r, http.StatusOK, "a.txt", `<span class="badge bad">deleted</span>`)
	expect(t, "no match", o.get(t, "/ui/retention/2?repo=nope", o.viewer), http.StatusOK, "No items match this filter.")

	r = o.get(t, "/ui/retention/2?action=would_delete&after=2", o.viewer)
	expect(t, "later page keeps the filter", r, http.StatusOK, `href="/ui/retention/2?action=would_delete">First page`)

	r = o.get(t, "/ui/retention/3?done=started&repo=npm", o.viewer)
	expect(t, "running", r, http.StatusOK, "This run is still running", `href="/ui/retention/3?repo=npm">Refresh`, "No repository reported yet.", "No items match this filter.")
	opsLacks(t, "running", r, `done=started">Refresh`)
	expect(t, "running, no items", o.get(t, "/ui/retention/3", o.viewer), http.StatusOK, "This run recorded no items")

	expect(t, "bad after", o.get(t, "/ui/retention/2?after=x", o.viewer), http.StatusBadRequest, "The page position is not one this report gave")
	expect(t, "negative after", o.get(t, "/ui/retention/2?after=-1", o.viewer), http.StatusBadRequest, "The page position")
	expect(t, "unknown", o.get(t, "/ui/retention/9", o.viewer), http.StatusNotFound, "There is no such retention run.")
	expect(t, "not a number", o.get(t, "/ui/retention/x", o.viewer), http.StatusNotFound, "There is no such retention run.")
	expect(t, "zero", o.get(t, "/ui/retention/0", o.viewer), http.StatusNotFound, "There is no such retention run.")
	f.itemsErr = errors.New(faultText)
	expectInternal(t, "items fail", o.get(t, "/ui/retention/2", o.viewer))
	f.getErr = errors.New(faultText)
	expectInternal(t, "run fails", o.get(t, "/ui/retention/2", o.viewer))
}

func gcFixture() *fakeGC {
	start := time.Now().Add(-time.Hour)
	return &fakeGC{runs: []meta.GCRun{
		{ID: 5, StartedAt: start, Mode: meta.GCModeDelete, Trigger: "api", Principal: "alice"},
		{ID: 4, StartedAt: start, FinishedAt: start.Add(time.Minute), Mode: meta.GCModeDryRun, Trigger: "schedule", Principal: "system",
			Listed: 100, ListedBytes: 4096, Eligible: 12, EligibleBytes: 1024, Marked: 3,
			Skipped: map[string]int64{"young": 2, "referenced": 1, "pinned": 1, "changed": 1, "busy": 1, "deadline": 1, "missing": 1, "failed": 1, "root": 1, "other": 1}},
		{ID: 3, StartedAt: start, FinishedAt: start.Add(time.Minute), Mode: meta.GCModeDelete, Trigger: "api", Principal: "alice",
			Forced: true, Deleted: 12, DeletedBytes: 2048, Error: "gc: secret marker identity"},
	}}
}

// TestGCRunsPage checks the run list for a viewer and an admin.
func TestGCRunsPage(t *testing.T) {
	g := gcFixture()
	o := newOpsEnv(t, g, nil, nil)

	r := o.get(t, "/ui/gc", o.viewer)
	expect(t, "viewer", r, http.StatusOK, `aria-current="page">Garbage collection`, `href="/ui/gc/5"`, `href="/ui/gc/4"`,
		`<span class="badge accent">running</span>`, `<span class="badge good">done</span>`, `<span class="badge bad">failed</span>`,
		`<span class="badge bad">forced</span>`, "2.0 KiB")
	opsLacks(t, "viewer", r, "Start garbage collection</h2>", "secret marker identity")

	r = o.get(t, "/ui/gc", o.admin)
	expect(t, "admin", r, http.StatusOK, "Start garbage collection", `value="dry-run" checked`, "enter the eligible count a dry run just reported")

	g.runs = nil
	expect(t, "empty, admin", o.get(t, "/ui/gc", o.admin), http.StatusOK, "No garbage collection runs yet. Start a dry run")
	expect(t, "empty, viewer", o.get(t, "/ui/gc", o.viewer), http.StatusOK, "No garbage collection runs yet. Scheduled runs")
	g.listErr = errors.New(faultText)
	expectInternal(t, "list fails", o.get(t, "/ui/gc", o.viewer))
}

// TestStartGC checks starting a run: admins only, a dry run at once, a
// delete run after a confirmation, force validated, the service's
// refusals as field errors or a 409.
func TestStartGC(t *testing.T) {
	g := gcFixture()
	o := newOpsEnv(t, g, nil, nil)
	form := func(kv ...string) url.Values {
		v := url.Values{"csrf": {o.adminCSRF}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}

	expect(t, "viewer", o.post(t, "/ui/gc", url.Values{"csrf": {o.viewerCSRF}, "mode": {"dry-run"}}, o.viewer), http.StatusForbidden, "Forbidden")
	expect(t, "no CSRF", o.post(t, "/ui/gc", url.Values{"mode": {"dry-run"}}, o.admin), http.StatusForbidden, "Request refused")
	if n := len(g.requests()); n != 0 {
		t.Fatalf("refused posts started %d runs", n)
	}

	opsRedirect(t, "dry run", o.post(t, "/ui/gc", form("mode", "dry-run"), o.admin), "/ui/gc/42?done=started")
	expect(t, "delete asks", o.post(t, "/ui/gc", form("mode", "delete", "force", " 12 "), o.admin), http.StatusOK,
		"Start a deleting garbage collection?", "Force 12:", `name="force" value="12"`, `name="confirm" value="yes"`)
	expect(t, "delete asks, no force", o.post(t, "/ui/gc", form("mode", "delete"), o.admin), http.StatusOK,
		"The brake refuses the run")
	opsRedirect(t, "delete confirmed", o.post(t, "/ui/gc", form("mode", "delete", "force", "12", "confirm", "yes"), o.admin), "/ui/gc/42?done=started")
	got := g.requests()
	if len(got) != 2 || got[0].Mode != "dry-run" || got[0].Force != 0 || got[1].Mode != "delete" || got[1].Force != 12 ||
		got[0].Trigger != gc.TriggerAPI || got[0].Principal == "" {
		t.Errorf("started %+v", got)
	}

	for _, force := range []string{"x", "-1", "1.5"} {
		expect(t, "force "+force, o.post(t, "/ui/gc", form("mode", "delete", "force", force), o.admin), http.StatusBadRequest,
			`id="force-error"`, "Enter a whole number", `value="`+force+`"`)
	}
	if n := len(g.requests()); n != 2 {
		t.Errorf("invalid force started runs: %d", n)
	}
	for _, tc := range []struct {
		name string
		err  error
		form url.Values
		code int
		want []string
	}{
		{"busy", gc.ErrBusy, form("mode", "dry-run"), http.StatusConflict, []string{"A garbage collection run is in progress"}},
		{"unsupported", gc.ErrUnsupported, form("mode", "dry-run"), http.StatusConflict, []string{"cannot list blobs"}},
		{"force on a dry run", fmt.Errorf("gc: force needs delete mode: %w", meta.ErrInvalid), form("mode", "dry-run", "force", "3"),
			http.StatusBadRequest, []string{`id="force-error"`, "Force only applies to a delete run"}},
		{"bad mode", fmt.Errorf("gc: mode: %w", meta.ErrInvalid), form("mode", "bogus"), http.StatusBadRequest,
			[]string{`id="mode-error"`, "Choose dry run or delete."}},
	} {
		g.startErr = tc.err
		expect(t, tc.name, o.post(t, "/ui/gc", tc.form, o.admin), tc.code, tc.want...)
	}
	g.startErr = errors.New(faultText)
	expectInternal(t, "fails", o.post(t, "/ui/gc", form("mode", "dry-run"), o.admin))
}

// TestGCRunPage checks a run's report: counts, skip reasons in order, the
// force hint after a dry run, the running state, errors per role, 404s.
func TestGCRunPage(t *testing.T) {
	g := gcFixture()
	o := newOpsEnv(t, g, nil, nil)

	r := o.get(t, "/ui/gc/4?done=started", o.viewer)
	expect(t, "dry run", r, http.StatusOK, "Garbage collection started.", "Garbage collection run #4", "100 blobs, 4.0 KiB", "12 blobs, 1.0 KiB",
		"1 busy: another writer held it", "1 changed: its record changed", "1 deadline", "1 failed", "1 missing", "1 other</li>",
		"1 pinned: held by a pin", "1 referenced: linked again", "1 root: always kept", "2 young: not old enough yet",
		"start a delete run with Force 12")
	opsLacks(t, "dry run", r, "Refresh", "still running")
	body := mainContent(t, r.body)
	if strings.Index(body, "1 busy") > strings.Index(body, "2 young") {
		t.Error("skip reasons are not in order")
	}

	r = o.get(t, "/ui/gc/5", o.viewer)
	expect(t, "running", r, http.StatusOK, "This run is still running", `href="/ui/gc/5">Refresh`, "<span class=\"muted\">none</span>")
	opsLacks(t, "running", r, "with Force")

	r = o.get(t, "/ui/gc/3", o.viewer)
	expect(t, "failed, viewer", r, http.StatusOK, "The run failed; an admin can see why.")
	opsLacks(t, "failed, viewer", r, "secret marker identity")
	expect(t, "failed, admin", o.get(t, "/ui/gc/3", o.admin), http.StatusOK, "gc: secret marker identity", `<span class="badge bad">forced</span>`)

	expect(t, "unknown", o.get(t, "/ui/gc/9", o.viewer), http.StatusNotFound, "There is no such garbage collection run.")
	expect(t, "not a number", o.get(t, "/ui/gc/x", o.viewer), http.StatusNotFound, "There is no such garbage collection run.")
	g.getErr = errors.New(faultText)
	expectInternal(t, "run fails", o.get(t, "/ui/gc/4", o.viewer))
}

// TestOperationsWired checks the server hands the UI the same services as
// the API: the pages work against the real usage, retention and GC.
func TestOperationsWired(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "storage", e.get(t, "/ui/storage", admin), http.StatusOK, `<a href="/ui/repositories/npm">npm</a>`, "Recount usage")
	opsRedirect(t, "recount", e.post(t, "/ui/storage/reconcile", url.Values{"csrf": {csrf}}, admin), "/ui/storage?done=recounted&fixed=0")
	expect(t, "gc", e.get(t, "/ui/gc", admin), http.StatusOK, "Start garbage collection")

	r := e.post(t, "/ui/retention", url.Values{"csrf": {csrf}, "dry_run": {"on"}, "repo": {"npm"}}, admin)
	loc := r.header.Get("Location")
	if r.code != http.StatusSeeOther || !strings.HasPrefix(loc, "/ui/retention/") || !strings.HasSuffix(loc, "?done=started") {
		t.Fatalf("start = %d to %q\n%s", r.code, loc, r.body)
	}
	expect(t, "run", e.get(t, loc, admin), http.StatusOK, "Retention run started.")
	expect(t, "runs", e.get(t, "/ui/retention", admin), http.StatusOK, `<option value="npm">npm</option>`, `href="`+strings.TrimSuffix(loc, "?done=started")+`"`)
}

// TestOperationsRepositoryFaults checks the pages that read the
// repositories for their plates and choices fail cleanly when they cannot.
func TestOperationsRepositoryFaults(t *testing.T) {
	e, fs := newFaultEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	r := e.post(t, "/ui/retention", url.Values{"csrf": {csrf}, "dry_run": {"on"}}, admin)
	run := strings.TrimSuffix(r.header.Get("Location"), "?done=started")
	if r.code != http.StatusSeeOther || run == "" {
		t.Fatalf("start = %d\n%s", r.code, r.body)
	}
	fs.set(true, "RuntimeSnapshot")
	for _, path := range []string{"/ui/storage", "/ui/retention", run} {
		expectInternal(t, path, e.get(t, path, admin))
	}
}

package ui_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/ui"
)

// faultText is in every injected error, so a test can check that no page
// shows a store error.
const faultText = "injected store fault"

// faultStore is the in-memory store with failures injected on demand: a
// method named in fail returns an error instead of calling the store.
type faultStore struct {
	*testutil.Store
	mu   sync.Mutex
	fail map[string]bool
	// skip counts the calls of a failing method that still work first.
	skip map[string]int
}

func newFaultStore(s *testutil.Store) *faultStore {
	return &faultStore{Store: s, fail: map[string]bool{}, skip: map[string]int{}}
}

// set makes the methods named fail (true) or work (false).
func (f *faultStore) set(on bool, methods ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range methods {
		f.fail[m] = on
	}
}

// failAfter makes method fail after its next n calls.
func (f *faultStore) failAfter(method string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[method], f.skip[method] = true, n
}

func (f *faultStore) fault(method string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[method] && f.skip[method] > 0 {
		f.skip[method]--
		return nil
	}
	if f.fail[method] {
		return errors.New(faultText + ": " + method)
	}
	return nil
}

func (f *faultStore) Ping(ctx context.Context) error {
	if err := f.fault("Ping"); err != nil {
		return err
	}
	return f.Store.Ping(ctx)
}

func (f *faultStore) CreateRobotToken(ctx context.Context, t meta.RobotToken) (meta.RobotToken, error) {
	if err := f.fault("CreateRobotToken"); err != nil {
		return meta.RobotToken{}, err
	}
	return f.Store.CreateRobotToken(ctx, t)
}

func (f *faultStore) ListRobotTokens(ctx context.Context) ([]meta.RobotToken, int64, error) {
	if err := f.fault("ListRobotTokens"); err != nil {
		return nil, 0, err
	}
	return f.Store.ListRobotTokens(ctx)
}

func (f *faultStore) GetRobotToken(ctx context.Context, name string) (meta.RobotToken, error) {
	if err := f.fault("GetRobotToken"); err != nil {
		return meta.RobotToken{}, err
	}
	return f.Store.GetRobotToken(ctx, name)
}

func (f *faultStore) RevokeRobotToken(ctx context.Context, name string, at time.Time) (meta.RobotToken, error) {
	if err := f.fault("RevokeRobotToken"); err != nil {
		return meta.RobotToken{}, err
	}
	return f.Store.RevokeRobotToken(ctx, name, at)
}

func (f *faultStore) ListAudit(ctx context.Context, filter meta.AuditFilter) ([]meta.AuditEvent, error) {
	if err := f.fault("ListAudit"); err != nil {
		return nil, err
	}
	return f.Store.ListAudit(ctx, filter)
}

func (f *faultStore) GetFeedState(ctx context.Context, ecosystem string) (meta.FeedState, error) {
	if err := f.fault("GetFeedState"); err != nil {
		return meta.FeedState{}, err
	}
	return f.Store.GetFeedState(ctx, ecosystem)
}

func (f *faultStore) ListPackages(ctx context.Context, filter meta.PackageFilter) ([]string, error) {
	if err := f.fault("ListPackages"); err != nil {
		return nil, err
	}
	return f.Store.ListPackages(ctx, filter)
}

func (f *faultStore) PackageDownloads(ctx context.Context, repo, name string, limit int) ([]meta.Downloads, error) {
	if err := f.fault("PackageDownloads"); err != nil {
		return nil, err
	}
	return f.Store.PackageDownloads(ctx, repo, name, limit)
}

func (f *faultStore) DownloadsSince(ctx context.Context) (time.Time, error) {
	if err := f.fault("DownloadsSince"); err != nil {
		return time.Time{}, err
	}
	return f.Store.DownloadsSince(ctx)
}

func (f *faultStore) ListPackageArtifacts(ctx context.Context, repo, name string, limit int) ([]meta.Artifact, error) {
	if err := f.fault("ListPackageArtifacts"); err != nil {
		return nil, err
	}
	return f.Store.ListPackageArtifacts(ctx, repo, name, limit)
}

func (f *faultStore) RuntimeSnapshot(ctx context.Context) (meta.RuntimeState, error) {
	if err := f.fault("RuntimeSnapshot"); err != nil {
		return meta.RuntimeState{}, err
	}
	return f.Store.RuntimeSnapshot(ctx)
}

func (f *faultStore) GetRuntimeRepository(ctx context.Context, name string) (meta.RuntimeRepository, error) {
	if err := f.fault("GetRuntimeRepository"); err != nil {
		return meta.RuntimeRepository{}, err
	}
	return f.Store.GetRuntimeRepository(ctx, name)
}

func (f *faultStore) ListRuntimeRepositoryChanges(ctx context.Context, name string, limit int) ([]meta.RuntimeRepositoryChange, error) {
	if err := f.fault("ListRuntimeRepositoryChanges"); err != nil {
		return nil, err
	}
	return f.Store.ListRuntimeRepositoryChanges(ctx, name, limit)
}

func (f *faultStore) ListRuntimeRuleChanges(ctx context.Context, name string, limit int) ([]meta.RuntimeChange, error) {
	if err := f.fault("ListRuntimeRuleChanges"); err != nil {
		return nil, err
	}
	return f.Store.ListRuntimeRuleChanges(ctx, name, limit)
}

func (f *faultStore) ListRuntimeChanges(ctx context.Context, filter meta.RuntimeChangeFilter) ([]meta.RuntimeChange, error) {
	if err := f.fault("ListRuntimeChanges"); err != nil {
		return nil, err
	}
	return f.Store.ListRuntimeChanges(ctx, filter)
}

func (f *faultStore) GetRuntimeChange(ctx context.Context, kind string, id int64) (meta.RuntimeChange, meta.RuntimeChange, error) {
	if err := f.fault("GetRuntimeChange"); err != nil {
		return meta.RuntimeChange{}, meta.RuntimeChange{}, err
	}
	return f.Store.GetRuntimeChange(ctx, kind, id)
}

// newFaultEnv is newEnv on a faultStore.
func newFaultEnv(t *testing.T) (*env, *faultStore) {
	t.Helper()
	var fs *faultStore
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		fs = newFaultStore(s)
		return fs
	})
	return e, fs
}

// expectInternal checks a 500 page: generic, in the layout, with none of
// the store's error.
func expectInternal(t *testing.T, what string, r reply) {
	t.Helper()
	expect(t, what, r, http.StatusInternalServerError, "Internal Server Error", "the server log has the details")
	if strings.Contains(r.body, faultText) {
		t.Errorf("%s: the page shows the store's error:\n%s", what, r.body)
	}
}

// TestTokenStoreFaults fails each robot token store call under the page
// that makes it: a generic 500 that names nothing of the error, which the
// server log has; a failed create shows no secret and audits nothing.
func TestTokenStoreFaults(t *testing.T) {
	e, fs := newFaultEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	e.createToken(t, admin, tokenForm(csrf, "deployer"))

	fs.set(true, "ListRobotTokens")
	expectInternal(t, "list, viewer", e.get(t, "/ui/tokens", viewer))
	fs.set(false, "ListRobotTokens")

	fs.set(true, "GetRobotToken")
	expectInternal(t, "token page", e.get(t, "/ui/tokens/deployer", viewer))
	expectInternal(t, "revoke page", e.get(t, "/ui/tokens/deployer/revoke", admin))
	expectInternal(t, "revoke, get fails", e.post(t, "/ui/tokens/deployer/revoke", url.Values{"csrf": {csrf}}, admin))
	fs.set(false, "GetRobotToken")

	fs.set(true, "RevokeRobotToken")
	expectInternal(t, "revoke, revoke fails", e.post(t, "/ui/tokens/deployer/revoke", url.Values{"csrf": {csrf}}, admin))
	fs.set(false, "RevokeRobotToken")
	if got, err := e.srv.Admin().GetToken(t.Context(), "deployer"); err != nil || !got.RevokedAt.IsZero() {
		t.Errorf("after the failed revokes: %+v %v", got, err)
	}

	fs.set(true, "CreateRobotToken")
	r := e.post(t, "/ui/robots/new", tokenForm(csrf, "ci"), admin)
	fs.set(false, "CreateRobotToken")
	expectInternal(t, "create", r)
	if strings.Contains(r.body, "stw_") || strings.Contains(r.body, `class="secret"`) {
		t.Errorf("a failed create shows a secret:\n%s", r.body)
	}
	if !strings.Contains(e.logs.String(), faultText+": CreateRobotToken") {
		t.Errorf("the server log lacks the create's error:\n%s", e.logs.String())
	}
	if strings.Contains(e.logs.String(), "stw_") || strings.Contains(e.audit.String(), "stw_") {
		t.Errorf("the log or audit output has a token:\n%s\n%s", e.logs.String(), e.audit.String())
	}
	if got := e.tokenEvents(t); strings.Join(got, " ") != "token_create/alice/deployer" {
		t.Errorf("audited %v; the failed create and revokes must not be", got)
	}
	if _, err := e.srv.Admin().GetToken(t.Context(), "ci"); err == nil {
		t.Error("the failed create stored a token")
	}
}

// TestTokenCreatedRenderFails breaks the page that shows a new token's
// secret: the token exists, so the answer says it was created, that its
// secret is lost and that it must be revoked, by name, and links there.
func TestTokenCreatedRenderFails(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	ui.BreakPage(t, "tokencreated.html")
	r := e.post(t, "/ui/robots/new", tokenForm(csrf, "deployer"), admin)
	expect(t, "create with a broken page", r, http.StatusInternalServerError,
		"Token deployer was created, but its secret could not be shown", "Revoke deployer and create another token", `href="/ui/tokens/deployer/revoke"`)
	if strings.Contains(r.body, "stw_") {
		t.Errorf("the failure page has a token:\n%s", r.body)
	}
	if strings.Contains(e.logs.String(), "stw_") {
		t.Errorf("the server log has a token:\n%s", e.logs.String())
	}
	if !strings.Contains(e.logs.String(), "tokencreated.html") {
		t.Errorf("the server log lacks the render failure:\n%s", e.logs.String())
	}
	if _, err := e.srv.Admin().GetToken(t.Context(), "deployer"); err != nil {
		t.Errorf("the token was not created: %v", err)
	}

	// Any other page that fails to render is a generic 500.
	ui.BreakPage(t, "tokens.html")
	expect(t, "broken list page", e.get(t, "/ui/tokens", admin), http.StatusInternalServerError, "The page could not be shown.")
}

// TestPageStoreFaults fails the store read behind each other page: every
// one answers a generic 500 that shows none of the error.
func TestPageStoreFaults(t *testing.T) {
	e, fs := newFaultEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	e.createRule(t, admin, csrf, "fresh")
	e.createRemote(t, admin, csrf)
	putArtifact(t, e.store, "left-pad", "1.3.0", time.Now().Add(-time.Hour))
	ruleChange := e.changeIDs(t, meta.ChangeKindRule, "fresh")[0]

	for _, tc := range []struct {
		method, path string
		admin        bool
	}{
		{"GetFeedState", "/ui/", false},
		{"RuntimeSnapshot", "/ui/", false},
		{"RuntimeSnapshot", "/ui/repositories", false},
		{"GetRuntimeRepository", "/ui/repositories/npm2", false},
		{"ListRuntimeRepositoryChanges", "/ui/repositories/npm2", false},
		{"ListPackages", "/ui/repositories/npm", false},
		{"ListPackageArtifacts", "/ui/repositories/npm/versions?package=left-pad", false},
		{"PackageDownloads", "/ui/repositories/npm/versions?package=left-pad", false},
		{"DownloadsSince", "/ui/repositories/npm/versions?package=left-pad", false},
		{"ListAudit", "/ui/audit", false},
		{"RuntimeSnapshot", "/ui/policies", false},
		{"RuntimeSnapshot", "/ui/repositories/npm", false},
		{"ListRuntimeRuleChanges", "/ui/rules/fresh", false},
		{"ListRuntimeChanges", "/ui/changes", false},
		{"GetRuntimeChange", "/ui/rules/fresh/history/" + id(ruleChange), false},
		{"GetRuntimeRepository", "/ui/repositories/npm2/edit", true},
		{"GetRuntimeRepository", "/ui/repositories/npm2/delete", true},
		{"RuntimeSnapshot", "/ui/rules/fresh/edit", true},
		{"RuntimeSnapshot", "/ui/remotes/new", true},
	} {
		c := viewer
		if tc.admin {
			c = admin
		}
		fs.set(true, tc.method)
		expectInternal(t, tc.method+" under "+tc.path, e.get(t, tc.path, c))
		fs.set(false, tc.method)
	}
}

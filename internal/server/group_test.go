package server

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// groupRepo is a generic group of members, writable through writable.
func groupRepo(name, writable string, members ...string) config.Repository {
	return config.Repository{Name: name, Format: config.FormatGeneric, Type: config.TypeGroup,
		Group: &config.Group{Members: members, WritableMember: writable}}
}

// TestGroupFile serves a generic group from the file: a publish through it
// lands in the writable member, reads come through it, the member requests
// are counted and the access log names the group.
func TestGroupFile(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	cfg.Repositories = append(cfg.Repositories, filesRepo("files"), filesRepo("more"), groupRepo("allfiles", "files", "files", "more"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)

	if code, body := r.send(t, http.MethodPut, "/repository/allfiles/dist/app.tgz", "app", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT through the group = %d %s", code, body)
	}
	if code, body := r.send(t, http.MethodPut, "/repository/more/dist/extra.tgz", "extra", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT to more = %d %s", code, body)
	}
	if code, body := r.get(t, "/repository/files/dist/app.tgz"); code != http.StatusOK || body != "app" {
		t.Errorf("the writable member = %d %q", code, body)
	}
	for path, want := range map[string]string{"/repository/allfiles/dist/app.tgz": "app", "/repository/allfiles/dist/extra.tgz": "extra"} {
		if code, body := r.get(t, path); code != http.StatusOK || body != want {
			t.Errorf("GET %s = %d %q", path, code, body)
		}
	}
	if code, body := r.get(t, "/repository/allfiles/dist/"); code != http.StatusOK || !strings.Contains(body, "app.tgz") || !strings.Contains(body, "extra.tgz") {
		t.Errorf("merged listing = %d %s", code, body)
	}
	_, body := r.get(t, "/metrics")
	for _, want := range []string{
		`stowhouse_group_member_requests_total{group="allfiles",member="files",result="hit"}`,
		`stowhouse_group_member_requests_total{group="allfiles",member="files",result="miss"}`,
		`stowhouse_group_member_requests_total{group="allfiles",member="more",result="hit"}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	for _, line := range strings.Split(r.logs.String(), "\n") {
		if strings.Contains(line, `"path":"/repository/allfiles/dist/extra.tgz"`) && !strings.Contains(line, `"repo":"allfiles"`) {
			t.Errorf("access log names another repository: %s", line)
		}
	}
	if !strings.Contains(r.logs.String(), `"repo":"allfiles"`) {
		t.Error("no access log line for the group")
	}
}

// TestGroupRuntimeAcrossReplicas creates a runtime group of a runtime and
// a file member through the admin layer on one replica and serves it on
// the other; a rebuilt member is used at once, a member cannot be deleted
// while the group names it, and a group naming a missing member is not
// served.
func TestGroupRuntimeAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth()+runtimeBlock(false))
	cfg.Repositories = append(cfg.Repositories, filesRepo("files"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()

	member, err := a.srv.Admin().Create(ctx, "alice", filesRepo("rfiles"))
	if err != nil {
		t.Fatal(err)
	}
	group, err := a.srv.Admin().Create(ctx, "alice", groupRepo("rgroup", "rfiles", "rfiles", "files"))
	if err != nil {
		t.Fatalf("runtime group of a runtime member: %v", err)
	}
	if group.Problem != "" {
		t.Fatalf("group problem: %s", group.Problem)
	}
	const path = "/repository/rgroup/notes.txt"
	if code, body := a.send(t, http.MethodPut, path, "v1", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT through the runtime group = %d %s", code, body)
	}
	b.waitFor(t, path, http.StatusOK)
	if code, body := b.get(t, "/repository/rfiles/notes.txt"); code != http.StatusOK || body != "v1" {
		t.Errorf("member on the other replica = %d %q", code, body)
	}
	if code, _ := b.send(t, http.MethodPut, path, "v2", bearer(tokenWriter)...); code != http.StatusConflict {
		t.Errorf("redeploy before the member allows it = %d, want 409", code)
	}

	// The member is rebuilt with allow_redeploy: the groups on both
	// replicas use the new member handler.
	updated := filesRepo("rfiles")
	updated.Hosted.Deployment = config.DeployAllowRedeploy
	if _, err := a.srv.Admin().Update(ctx, "alice", "rfiles", member.Version, updated); err != nil {
		t.Fatal(err)
	}
	waitPut(t, b, path, "v2", http.StatusOK)
	if code, body := a.get(t, path); code != http.StatusOK || body != "v2" {
		t.Errorf("after the redeploy = %d %q", code, body)
	}

	// The member cannot be deleted while the group names it.
	m, err := a.srv.Admin().Get(ctx, "rfiles")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.srv.Admin().Delete(ctx, "carol", "rfiles", m.Version); !errors.Is(err, admin.ErrMemberInUse) {
		t.Errorf("delete of a member: %v", err)
	}

	// A group naming a member that does not exist (stored around the
	// admin layer) is not served, and the others are.
	if _, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "broken",
		Spec: []byte(`{"name": "broken", "format": "generic", "type": "group", "group": {"members": ["gone"]}}`), Actor: "bob", Time: m.UpdatedAt}); err != nil {
		t.Fatal(err)
	}
	if err := b.srv.ApplyRuntimeRepositories(ctx); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.get(t, "/repository/broken/x"); code != http.StatusNotFound {
		t.Errorf("group of a missing member = %d, want 404", code)
	}
	if code, _ := b.get(t, path); code != http.StatusOK {
		t.Errorf("valid group after an invalid one = %d", code)
	}
	if !strings.Contains(b.logs.String(), `no repository named \"gone\"`) {
		t.Errorf("invalid group not logged: %s", b.logs.String())
	}
}

// waitPut PUTs body to path on r until it answers want.
func waitPut(t *testing.T, r *running, path, body string, want int) {
	t.Helper()
	for range 50 {
		if code, _ := r.send(t, http.MethodPut, path, body, bearer(tokenWriter)...); code == want {
			return
		}
		time.Sleep(runtimePoll / 5)
	}
	t.Fatalf("PUT %s never answered %d", path, want)
}

// TestGroupMemberResolution: the router resolves members, never a group,
// and a member that is not served is reported missing.
func TestGroupMemberResolution(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	cfg.Repositories = append(cfg.Repositories, filesRepo("files"), groupRepo("allfiles", "", "files"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	res := routerMembers{r.srv}
	if m, ok := res.Member("files"); !ok || m.Type != config.TypeHosted || m.Format != config.FormatGeneric || m.Handler == nil {
		t.Errorf("files: %+v %t", m, ok)
	}
	if _, ok := res.Member("allfiles"); ok {
		t.Error("a group resolved as a member")
	}
	if _, ok := res.Member("nope"); ok {
		t.Error("a missing repository resolved")
	}
	if code, _ := r.send(t, http.MethodPut, "/repository/allfiles/x", "x", bearer(tokenWriter)...); code != http.StatusMethodNotAllowed {
		t.Errorf("PUT to a group without a writable member = %d", code)
	}
}

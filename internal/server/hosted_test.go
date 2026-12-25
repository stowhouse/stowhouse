package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const tokenWriter = "stw_server_writer" //nolint:gosec // Test token.

// writerAuth reads anonymously and has one token, "writer", that may read
// and write every repository.
func writerAuth() string {
	return `auth:
  anonymous_read: true
  tokens:
    - {name: writer, sha256: ` + auth.Hash(tokenWriter) + `, repositories: ["*"], scopes: [read, write]}
`
}

// filesRepo is a generic hosted repository with the default deployment
// policy and the min-age rule, which has nothing to judge there.
func filesRepo(name string) config.Repository {
	h := config.DefaultHosted()
	return config.Repository{Name: name, Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h, Policy: []string{"min-age"}}
}

// send sends method to path on r with body and header pairs.
func (r *running) send(t *testing.T, method, path, body string, hdr ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, r.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// TestHostedGeneric serves a generic hosted repository from the file:
// anonymous clients read but cannot write, the writer token publishes
// once, and the publish shows in the audit log and metrics.
func TestHostedGeneric(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	cfg.Repositories = append(cfg.Repositories, filesRepo("files"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)

	const path = "/repository/files/dist/app.tar.gz"
	if code, _ := r.send(t, http.MethodPut, path, "app"); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT = %d, want 401", code)
	}
	if code, body := r.send(t, http.MethodPut, path, "app", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT = %d %s", code, body)
	}
	if code, _ := r.send(t, http.MethodPut, path, "again", bearer(tokenWriter)...); code != http.StatusConflict {
		t.Errorf("second PUT = %d, want 409", code)
	}
	if code, body := r.get(t, path); code != http.StatusOK || body != "app" {
		t.Errorf("anonymous GET = %d %q", code, body)
	}
	if code, body := r.get(t, "/repository/files/"); code != http.StatusOK || !strings.Contains(body, `"dist/"`) {
		t.Errorf("listing = %d %s", code, body)
	}
	if code, _ := r.send(t, http.MethodDelete, path, "", bearer(tokenWriter)...); code != http.StatusForbidden {
		t.Errorf("DELETE without the delete scope = %d, want 403", code)
	}
	if !strings.Contains(r.audit.String(), `"action":"hosted_publish"`) || !strings.Contains(r.audit.String(), `"principal":"writer"`) {
		t.Errorf("audit log lacks the publish: %s", r.audit.String())
	}
	if !strings.Contains(r.logs.String(), "rules on a generic repository have nothing to judge") {
		t.Error("no startup warning about the generic repository's rules")
	}
	_, body := r.get(t, "/metrics")
	for _, want := range []string{
		`stowhouse_hosted_uploads_total{repo="files",format="generic",result="created"} 1`,
		`stowhouse_hosted_uploads_total{repo="files",format="generic",result="conflict"} 1`,
		`stowhouse_hosted_upload_bytes_total{repo="files"} 3`,
		`stowhouse_http_requests_total{repo="files",code_class="2xx",method="PUT"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	if strings.Contains(body, `stowhouse_upstream_breaker_state{repo="files"}`) {
		t.Error("a hosted repository has a breaker gauge")
	}
}

// TestHostedRuntimeAcrossReplicas creates a generic hosted repository
// through the admin layer on one replica, publishes to it there and reads
// it on the other; a runtime group naming it keeps it from being deleted.
func TestHostedRuntimeAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", writerAuth()+runtimeBlock(false))
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()

	created, err := a.srv.Admin().Create(ctx, "alice", filesRepo("files2"))
	if err != nil {
		t.Fatal(err)
	}
	if created.Problem != "" || created.Config.Hosted == nil || created.Config.Hosted.Deployment != config.DeployDisableRedeploy {
		t.Fatalf("created = %+v", created)
	}
	const path = "/repository/files2/notes.txt"
	if code, body := a.send(t, http.MethodPut, path, "hello", bearer(tokenWriter)...); code != http.StatusCreated {
		t.Fatalf("PUT on the writer replica = %d %s", code, body)
	}
	b.waitFor(t, path, http.StatusOK)
	if code, body := b.get(t, path); body != "hello" {
		t.Errorf("GET on the other replica = %d %q", code, body)
	}
	if code, _ := b.send(t, http.MethodPut, path, "x"); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT on the other replica = %d, want 401", code)
	}

	// A group naming it (stored directly, without the admin layer's
	// validation) keeps it.
	group, err := store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "all",
		Spec: []byte(`{"name": "all", "format": "generic", "type": "group", "group": {"members": ["files2"]}}`), Actor: "bob", Time: created.UpdatedAt})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.srv.Admin().Delete(ctx, "carol", "files2", created.Version); !errors.Is(err, admin.ErrMemberInUse) {
		t.Fatalf("delete of a group member: %v, want ErrMemberInUse", err)
	}
	if err := store.DeleteRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{Name: "all", Version: group.Version, Actor: "bob", Time: created.UpdatedAt}); err != nil {
		t.Fatal(err)
	}
	if err := a.srv.Admin().Delete(ctx, "carol", "files2", created.Version); err != nil {
		t.Fatal(err)
	}
	b.waitFor(t, path, http.StatusNotFound)
	// Its content stays in the store: created again, it serves it again.
	if _, err := a.srv.Admin().Create(ctx, "alice", filesRepo("files2")); err != nil {
		t.Fatal(err)
	}
	b.waitFor(t, path, http.StatusOK)
}

// TestRepositoryHandlerRefusesUnserved checks that a repository that
// reaches the server without passing validation (a stored runtime
// repository written by another version, say) is refused with a reason
// rather than served half-built.
func TestRepositoryHandlerRefusesUnserved(t *testing.T) {
	w := newWorld(t)
	cfg := w.config(t, "public")
	srv, err := New(t.Context(), fakeOptions(cfg, newFakeStore()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	up := config.DefaultUpstream()
	up.URL = "https://proxy.golang.org"
	for _, tc := range []struct {
		name string
		repo config.Repository
		want string
	}{
		{"group go", config.Repository{Name: "g", Format: config.FormatGo, Type: config.TypeGroup}, "not a group with members"}, // Served since ADR 0154; still refused without its block.
		{"group cargo", config.Repository{Name: "c", Format: config.FormatCargo, Type: config.TypeGroup}, "not a group with members"},
		{"unknown type", config.Repository{Name: "u", Format: config.FormatNPM, Type: "mirror"}, `type "mirror" is not served yet`},
		{"group without members", config.Repository{Name: "e", Format: config.FormatNPM, Type: config.TypeGroup}, "not a group with members"},
		{"hosted without its block", config.Repository{Name: "h", Format: config.FormatGeneric, Type: config.TypeHosted}, "not a hosted repository"},
		{"proxy with a broken upstream", config.Repository{Name: "p", Format: config.FormatNPM, Type: config.TypeProxy, Upstream: config.Upstream{URL: "https://registry.npmjs.org"}}, "timeout must be positive"},
		{"go proxy without its go block", config.Repository{Name: "n", Format: config.FormatGo, Type: config.TypeProxy, Upstream: up}, `repository "n"`},
		{"go proxy with a broken checksum database", config.Repository{Name: "s", Format: config.FormatGo, Type: config.TypeProxy, Upstream: up,
			Go: &config.GoSettings{SumDB: config.GoSumDB{URL: "::not a url"}}}, "s/sumdb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, err := srv.repositoryHandler(cfg, tc.repo, http.DefaultClient, nil)
			if err == nil || h != nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("repositoryHandler = %v, %v; want an error containing %q", h, err, tc.want)
			}
		})
	}
}

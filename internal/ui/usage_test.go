package ui_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestRepositoryUsage checks a repository page shows its storage usage
// against its cache budget, and marks it over (ADR 0044).
func TestRepositoryUsage(t *testing.T) {
	e := newEnv(t, true)
	c, _ := e.signIn(t, "alice", "admins")
	r := e.get(t, "/ui/repositories/npm", c)
	if r.code != http.StatusOK || !strings.Contains(r.body, "<dt>Storage</dt><dd>0 B in 0 files of 100 B (0%)") ||
		!strings.Contains(r.body, "cache.max_bytes: retention evicts") || !strings.Contains(r.body, `<a href="/ui/storage">Usage of every repository</a>`) || strings.Contains(r.body, ">over<") {
		t.Fatalf("empty: %d\n%s", r.code, r.body)
	}
	d := blob.Sum([]byte("cached"))
	if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm",
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, Filename: "a-1.0.0.tgz"},
		Digest: d, Size: 150, CreatedAt: time.Now(), Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
		t.Fatal(err)
	}
	r = e.get(t, "/ui/repositories/npm", c)
	if !strings.Contains(r.body, "150 B in 1 file of 100 B (150%)") || !strings.Contains(r.body, ">over<") {
		t.Fatalf("over budget:\n%s", r.body)
	}
}

// failingUsage is a store whose usage cannot be read.
type failingUsage struct{ *testutil.Store }

func (failingUsage) GetUsage(context.Context, string) (meta.RepoUsage, error) {
	return meta.RepoUsage{}, errors.New("usage down")
}

// TestRepositoryUsageReadFailure checks a repository page renders without
// its Storage row when usage cannot be read, and logs why.
func TestRepositoryUsageReadFailure(t *testing.T) {
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store { return failingUsage{s} })
	c, _ := e.signIn(t, "alice", "admins")
	r := e.get(t, "/ui/repositories/npm", c)
	if r.code != http.StatusOK || strings.Contains(r.body, "<dt>Storage</dt>") || !strings.Contains(r.body, `id="retention-h"`) {
		t.Fatalf("page: %d\n%s", r.code, r.body)
	}
	if !strings.Contains(e.logs.String(), "usage down") {
		t.Errorf("logs: %s", e.logs.String())
	}
}

// TestRepositoryNamespaces checks a hosted repository's page lists its
// namespaces (ADR 0044, amendment): those with a limit first, with a
// meter and an over badge, then the others by size, and no section for a
// repository without namespaces.
func TestRepositoryNamespaces(t *testing.T) {
	e := newEnv(t, true)
	c, _ := e.signIn(t, "alice", "admins")
	createHosted(t, e, "npm-ns", config.FormatNPM, func(r *config.Repository) {
		r.Quota = &config.RepositoryQuota{MaxBytes: 1000, Namespaces: map[string]int64{"@acme": 10, "@tools": 100}}
	})
	r := e.get(t, "/ui/repositories/npm-ns", c)
	if r.code != http.StatusOK || !strings.Contains(r.body, `<h2 id="namespaces-h">Namespaces</h2>`) || !strings.Contains(r.body, "an npm scope") ||
		!strings.Contains(r.body, `<meter min="0" max="10" high="9" optimum="0" value="0">0%</meter>`) || strings.Contains(r.body, ">over<") {
		t.Fatalf("limits without content: %d\n%s", r.code, r.body)
	}
	for name, content := range map[string]string{"@acme/a": "0123456789", "@big/a": strings.Repeat("b", 40), "@small/a": "s", "plain": "pp"} {
		d := blob.Sum([]byte(content))
		if _, err := e.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-ns", Name: name, Version: &meta.HostedVersion{Version: "1.0.0"},
			Files: []meta.HostedFile{{Path: name + "/-/a-1.0.0.tgz", Digest: d, Size: int64(len(content)), ContentType: "application/octet-stream",
				SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, e.store, d)}},
			Actor: "ci", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	r = e.get(t, "/ui/repositories/npm-ns", c)
	for _, want := range []string{
		"<dt>Storage</dt><dd>53 B in 4 files of 1000 B (5%)",
		`<th scope="row"><code>@acme</code></th>`,
		`<meter min="0" max="10" high="9" optimum="0" value="10">100%</meter>`, "100% of 10 B <span class=\"badge bad\">over</span>",
		"0% of 100 B", `<td class="num">40 B</td>`, `<span class="muted">no limit</span>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("page lacks %q:\n%s", want, r.body)
		}
	}
	// With a limit first, by name; then the largest. The unscoped package
	// is in no namespace.
	var at []int
	for _, ns := range []string{"@acme", "@tools", "@big", "@small"} {
		at = append(at, strings.Index(r.body, "<code>"+ns+"</code>"))
	}
	if at[0] < 0 || at[0] > at[1] || at[1] > at[2] || at[2] > at[3] {
		t.Errorf("namespace rows at %v, want @acme, @tools, @big, @small in order", at)
	}
	if strings.Contains(r.body, "<code>plain</code></th>") || strings.Contains(r.body, "not shown") {
		t.Errorf("page:\n%s", r.body)
	}
	// A proxy has no namespaces and no section.
	if r := e.get(t, "/ui/repositories/npm", c); strings.Contains(r.body, `id="namespaces"`) {
		t.Errorf("a proxy's page has a namespaces section:\n%s", r.body)
	}
}

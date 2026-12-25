package usage

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

type fakeProjects struct {
	projects []meta.Project
	repos    []meta.ProjectRepository
	usage    []meta.RepoUsage
	err      error
}

func (f *fakeProjects) ListProjects(context.Context) ([]meta.Project, error) {
	return f.projects, f.err
}
func (f *fakeProjects) ListProjectRepositories(context.Context, string) ([]meta.ProjectRepository, error) {
	return f.repos, f.err
}
func (f *fakeProjects) ListUsage(context.Context) ([]meta.RepoUsage, error) { return f.usage, f.err }

// TestProjectsCap: a project's quota leaves each of its repositories what
// it holds plus what the project has left, never more than the
// repository's own quota and never "no limit"; a repository of no project
// or of a project without a quota keeps its own.
func TestProjectsCap(t *testing.T) {
	ctx := context.Background()
	f := &fakeProjects{
		projects: []meta.Project{{Key: "free"}, {Key: "full", QuotaBytes: 100}, {Key: "pay", QuotaBytes: 1000}},
		repos: []meta.ProjectRepository{
			{Project: "free", Repository: "free-a", Source: meta.RepositoryAtRuntime},
			{Project: "full", Repository: "full-a", Source: meta.RepositoryAtRuntime},
			{Project: "full", Repository: "full-b", Source: meta.RepositoryAtRuntime},
			{Project: "pay", Repository: "pay-a", Source: meta.RepositoryAtRuntime},
			{Project: "pay", Repository: "pay-b", Source: meta.RepositoryInFile},
			// Assigned from the file, and no entry of the file any more:
			// neither counted nor limited.
			{Project: "pay", Repository: "pay-gone", Source: meta.RepositoryInFile},
			// A runtime repository whose name the file has taken.
			{Project: "pay", Repository: "shadowed", Source: meta.RepositoryAtRuntime},
		},
		usage: []meta.RepoUsage{{Repo: "full-a", Bytes: 150, Files: 1}, {Repo: "pay-a", Bytes: 300, Files: 3}, {Repo: "pay-b", Bytes: 100, Files: 1},
			{Repo: "pay-gone", Bytes: 5000}, {Repo: "shadowed", Bytes: 5000}, {Repo: "other", Bytes: 7}},
	}
	inFile := func(repo string) bool { return repo == "pay-b" || repo == "shadowed" }
	reg := metrics.NewRegistry()
	p, err := NewProjects(f, inFile, reg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Cap("pay-a", 50); got != 50 {
		t.Errorf("before the first refresh = %d, want the repository's own", got)
	}
	if err := p.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		repo      string
		own, want int64
	}{
		{"pay-a", 0, 900}, // 300 held, 600 left
		{"pay-b", 0, 700}, // 100 held, 600 left
		{"pay-a", 500, 500},
		{"pay-a", 5000, 900},
		{"full-a", 0, 150}, // over its quota: what it holds, nothing more
		{"full-b", 0, 1},   // holds nothing: the smallest limit, not none
		{"full-b", 10, 1},
		{"free-a", 0, 0},
		{"free-a", 9, 9},
		{"other", 0, 0},
		{"pay-gone", 0, 0},
		{"shadowed", 0, 0},
	} {
		if got := p.Cap(tt.repo, tt.own); got != tt.want {
			t.Errorf("Cap(%s, %d) = %d, want %d", tt.repo, tt.own, got, tt.want)
		}
	}
	e, err := p.Get(ctx, "pay")
	if err != nil || e.Bytes != 400 || e.Files != 4 || e.QuotaBytes != 1000 || len(e.Repositories) != 2 {
		t.Errorf("usage of pay = %+v, %v", e, err)
	}
	if _, err := p.Get(ctx, "nope"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("usage of a missing project: %v", err)
	}
	var b bytes.Buffer
	reg.WriteTo(&b)
	for _, line := range []string{`stowhouse_project_usage_bytes{project="pay"} 400`, `stowhouse_project_quota_bytes{project="pay"} 1000`,
		`stowhouse_project_repositories{project="pay"} 2`, `stowhouse_project_usage_bytes{project="free"} 0`} {
		if !strings.Contains(b.String(), line) {
			t.Errorf("metrics lack %s", line)
		}
	}
	if strings.Contains(b.String(), `stowhouse_project_quota_bytes{project="free"}`) {
		t.Error("a project without a quota has a quota series")
	}
	// A deleted project's series go, and a failed read keeps the limits.
	f.projects = f.projects[1:]
	if err := p.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	reg.WriteTo(&b)
	if strings.Contains(b.String(), `project="free"`) {
		t.Error("a deleted project keeps its series")
	}
	f.err = errors.New("down")
	if err := p.Refresh(ctx); err == nil {
		t.Error("Refresh hides the store's error")
	}
	if got := p.Cap("pay-a", 0); got != 900 {
		t.Errorf("after a failed refresh = %d, want the last limit", got)
	}
}

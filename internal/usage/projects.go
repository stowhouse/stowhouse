package usage

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// ProjectRefreshInterval is how often the usage of projects is read from
// the store. A project's quota is enforced against that reading (ADR
// 0156), so publishes within one interval can together pass it.
const ProjectRefreshInterval = 15 * time.Second

// ProjectStore is the metadata store Projects needs.
type ProjectStore interface {
	ListProjects(ctx context.Context) ([]meta.Project, error)
	ListProjectRepositories(ctx context.Context, key string) ([]meta.ProjectRepository, error)
	ListUsage(ctx context.Context) ([]meta.RepoUsage, error)
}

// ProjectEntry is the usage of one project: the sum over its repositories,
// whatever their type.
type ProjectEntry struct {
	Project string `json:"project"`
	Bytes   int64  `json:"bytes"`
	Files   int64  `json:"files"`
	// QuotaBytes is the project's quota, or 0 for none.
	QuotaBytes int64 `json:"quota_bytes"`
	// Repositories are the project's repositories that count now, by
	// name, each with what it holds. Never nil.
	Repositories []ProjectRepositoryEntry `json:"repositories"`
}

// ProjectRepositoryEntry is one repository's part of a ProjectEntry.
type ProjectRepositoryEntry struct {
	Repo  string `json:"repo"`
	Bytes int64  `json:"bytes"`
	Files int64  `json:"files"`
}

// Projects reads the usage of projects (ADR 0156), shows it as gauges and
// says what a project's quota leaves a repository. It is safe for
// concurrent use.
type Projects struct {
	store  ProjectStore
	inFile func(repo string) bool
	log    *slog.Logger
	bytes  *metrics.GaugeVec
	quota  *metrics.GaugeVec
	repos  *metrics.GaugeVec

	mu sync.RWMutex
	// limits is what the last Refresh read, by repository: only
	// repositories of a project that has a quota.
	limits map[string]projectLimit
	shown  map[string]bool // the gauges' series, by project
}

// projectLimit is what a project's quota left one of its repositories at
// the last Refresh: the repository's own usage and what the project had
// left then.
type projectLimit struct{ used, left int64 }

// NewProjects returns a Projects over store. inFile tells the repositories
// the configuration file declares (meta.ProjectRepository.Counts). r
// registers the gauges; nil records none.
func NewProjects(store ProjectStore, inFile func(repo string) bool, r *metrics.Registry, log *slog.Logger) (*Projects, error) {
	if store == nil || inFile == nil {
		return nil, errors.New("usage: NewProjects needs a store and the file's repositories")
	}
	p := &Projects{store: store, inFile: inFile, log: log, shown: map[string]bool{}}
	if p.log == nil {
		p.log = slog.New(slog.DiscardHandler)
	}
	if r != nil {
		p.bytes = r.NewGaugeVec("stowhouse_project_usage_bytes",
			"Logical bytes the repositories of a project hold together (ADR 0156).", "project")
		p.quota = r.NewGaugeVec("stowhouse_project_quota_bytes",
			"Storage quota of a project across its repositories; no series for a project without one.", "project")
		p.repos = r.NewGaugeVec("stowhouse_project_repositories",
			"Repositories assigned to a project that exist now.", "project")
	}
	return p, nil
}

// List returns the usage of every project, by key.
func (p *Projects) List(ctx context.Context) ([]ProjectEntry, error) {
	projects, err := p.store.ListProjects(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := p.store.ListProjectRepositories(ctx, "")
	if err != nil {
		return nil, err
	}
	used, err := p.store.ListUsage(ctx)
	if err != nil {
		return nil, err
	}
	byRepo := make(map[string]meta.RepoUsage, len(used))
	for _, u := range used {
		byRepo[u.Repo] = u
	}
	at := make(map[string]int, len(projects))
	out := make([]ProjectEntry, len(projects))
	for i, pr := range projects {
		at[pr.Key] = i
		out[i] = ProjectEntry{Project: pr.Key, QuotaBytes: pr.QuotaBytes, Repositories: []ProjectRepositoryEntry{}}
	}
	for _, r := range rows {
		i, ok := at[r.Project]
		if !ok || !r.Counts(p.inFile) {
			continue
		}
		u := byRepo[r.Repository]
		e := &out[i]
		e.Bytes += u.Bytes
		e.Files += u.Files
		e.Repositories = append(e.Repositories, ProjectRepositoryEntry{Repo: r.Repository, Bytes: u.Bytes, Files: u.Files})
	}
	return out, nil
}

// Get returns the usage of the project key, or meta.ErrNotFound.
func (p *Projects) Get(ctx context.Context, key string) (ProjectEntry, error) {
	es, err := p.List(ctx)
	if err != nil {
		return ProjectEntry{}, err
	}
	for _, e := range es {
		if e.Project == key {
			return e, nil
		}
	}
	return ProjectEntry{}, meta.ErrNotFound
}

// Refresh reads the projects' usage, for Cap and the gauges.
func (p *Projects) Refresh(ctx context.Context) error {
	es, err := p.List(ctx)
	if err != nil {
		return err
	}
	limits, now := map[string]projectLimit{}, map[string]bool{}
	for _, e := range es {
		now[e.Project] = true
		if p.bytes != nil {
			p.bytes.With(e.Project).Set(float64(e.Bytes))
			p.repos.With(e.Project).Set(float64(len(e.Repositories)))
			if e.QuotaBytes > 0 {
				p.quota.With(e.Project).Set(float64(e.QuotaBytes))
			} else {
				p.quota.Delete(e.Project)
			}
		}
		if e.QuotaBytes <= 0 {
			continue
		}
		left := max(e.QuotaBytes-e.Bytes, 0)
		for _, r := range e.Repositories {
			limits[r.Repo] = projectLimit{used: r.Bytes, left: left}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bytes != nil {
		for key := range p.shown {
			if !now[key] {
				p.bytes.Delete(key)
				p.repos.Delete(key)
				p.quota.Delete(key)
			}
		}
	}
	p.limits, p.shown = limits, now
	return nil
}

// Run refreshes every ProjectRefreshInterval until ctx ends.
func (p *Projects) Run(ctx context.Context) {
	t := time.NewTicker(ProjectRefreshInterval)
	defer t.Stop()
	for {
		if err := p.Refresh(ctx); err != nil && ctx.Err() == nil {
			p.log.LogAttrs(ctx, slog.LevelWarn, "usage: reading the usage of projects; their quotas stay as last read",
				slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Cap returns the most bytes the repository repo may hold, given its own
// quota own (0 for none) and the quota of the project it is in: the
// smaller of own and what the repository held at the last Refresh plus
// what its project had left then; 0 for no limit. A project that had
// nothing left gives the repository what it held, and never 0. The store
// checks a write against the result as against any repository quota, so
// what the project's quota refuses is refused as a quota is; and what was
// published since the last Refresh into other repositories of the project
// is not counted, so the project can pass its quota by that much.
func (p *Projects) Cap(repo string, own int64) int64 {
	p.mu.RLock()
	l, ok := p.limits[repo]
	p.mu.RUnlock()
	if !ok {
		return own
	}
	limit := max(l.used+l.left, 1)
	if own > 0 && own < limit {
		return own
	}
	return limit
}

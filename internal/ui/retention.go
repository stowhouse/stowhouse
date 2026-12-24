package ui

import (
	"context"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Retention is what a repository page reads of retention (ADR 0040).
type Retention interface {
	// LastReport returns the newest run that reported on repo, with its
	// summary of repo; found is false when no recent run did.
	LastReport(ctx context.Context, repo string) (run meta.RetentionRun, sum meta.RetentionRepoSummary, found bool, err error)
	// LastEviction is LastReport for the eviction runs of a proxy with
	// cache.evict_interval: its summary's arming is eviction's own.
	LastEviction(ctx context.Context, repo string) (run meta.RetentionRun, sum meta.RetentionRepoSummary, found bool, err error)
	// Items returns a page of a run's items.
	Items(ctx context.Context, f meta.RetentionItemFilter) (meta.RetentionItemPage, error)
}

// retentionItemsShown is how many of the last report's items a repository
// page lists; the API pages through the rest.
const retentionItemsShown = 50

// retentionView is a repository's retention block and its last report.
type retentionView struct {
	// Block is the block as YAML.
	Block string
	// Found says whether a recent run reported on the repository; Run,
	// Summary and Items are its report.
	Found   bool
	Run     meta.RetentionRun
	Summary meta.RetentionRepoSummary
	Items   []meta.RetentionItem
	// More says the report has more items than Items.
	More bool
	// Scheduled says the proxy is evicted on its own schedule
	// (cache.evict_interval); EvictFound, EvictRun and EvictSummary are
	// its last eviction run's report, whose arming is eviction's own and
	// not the block's.
	Scheduled    bool
	EvictFound   bool
	EvictRun     meta.RetentionRun
	EvictSummary meta.RetentionRepoSummary
}

// retentionView returns repo's block and last report, or nil when
// retention never touches it: it has no block, and is not a proxy with a
// cache budget, which retention evicts down to (ADR 0044).
func (h *Handler) retentionView(ctx context.Context, repo config.Repository) (*retentionView, error) {
	evicts := repo.Type == config.TypeProxy && repo.CacheBytes() > 0
	if repo.Retention == nil && !evicts {
		return nil, nil
	}
	v := &retentionView{}
	if repo.Retention != nil {
		b, err := yaml.Marshal(repo.Retention)
		if err != nil {
			return nil, fmt.Errorf("ui: retention block: %w", err)
		}
		v.Block = strings.TrimSpace(string(b))
	}
	var err error
	if h.ret == nil {
		return v, nil
	}
	if v.Scheduled = repo.CacheEvictInterval() > 0; v.Scheduled {
		if v.EvictRun, v.EvictSummary, v.EvictFound, err = h.ret.LastEviction(ctx, repo.Name); err != nil {
			return nil, err
		}
	}
	if v.Run, v.Summary, v.Found, err = h.ret.LastReport(ctx, repo.Name); err != nil || !v.Found {
		return v, err
	}
	page, err := h.ret.Items(ctx, meta.RetentionItemFilter{RunID: v.Run.ID, Repo: repo.Name, Limit: retentionItemsShown + 1})
	if err != nil {
		return nil, err
	}
	v.Items = page.Items
	if len(v.Items) > retentionItemsShown {
		v.Items, v.More = v.Items[:retentionItemsShown], true
	}
	return v, nil
}

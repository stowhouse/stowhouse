package retention

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// Decisions a unit can get, as Explain reports them.
const (
	DecisionKeep    = "keep"
	DecisionProtect = "protected"
	DecisionDelete  = "delete"
)

// Explanation is one unit of a package with the decision a run would make
// now.
type Explanation struct {
	Kind    string    `json:"kind"`
	Name    string    `json:"name"`
	Version string    `json:"version,omitempty"`
	Rank    int       `json:"rank,omitempty"`
	Age     time.Time `json:"age"`
	LastUse time.Time `json:"last_use"`
	Bytes   int64     `json:"bytes"`
	// Decision is DecisionKeep, DecisionProtect or DecisionDelete;
	// Reason the criteria's reason to delete, or why the block's
	// release_type or versions leaves a kept unit out, and Protection what
	// keeps a protected unit.
	Decision   string `json:"decision"`
	Reason     string `json:"reason,omitempty"`
	Protection string `json:"protection,omitempty"`
}

// Explain plans one package (an image of an oci repository, a path of a
// generic one, whose directory is ranked with it) of repo and returns each
// of its units with its rank, age, last use, protections and decision.
// It writes nothing and takes no lock. version, when set, keeps only that
// unit (version, tag or "sha256:<hex>").
func (r *Retention) Explain(ctx context.Context, repo, name, version string) ([]Explanation, error) {
	rp, ok := r.repository(repo)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownRepo, repo)
	}
	asOf, err := r.store.GCClock(ctx)
	if err != nil {
		return nil, fmt.Errorf("retention: reading the database clock: %w", err)
	}
	since, err := r.store.AccessTrackingSince(ctx)
	if err != nil {
		return nil, fmt.Errorf("retention: reading the access tracking start: %w", err)
	}
	run := &Run{r: r, ctx: ctx, asOf: asOf, since: since}
	p := run.planner(rp)
	if err := p.loadBuilds(ctx); err != nil {
		return nil, err
	}
	var units []unit
	switch {
	case !p.inScope(name):
		return []Explanation{}, nil
	default:
		switch unitKind(rp) {
		case meta.RetentionKindVersion:
			units, err = p.planHostedPackage(ctx, name)
		case meta.RetentionKindCached:
			units, err = p.planCachedPackage(ctx, name)
		case meta.RetentionKindFile:
			units, err = r.explainGeneric(ctx, p, name)
		default:
			if prot := p.protectedPackage(name); prot != "" {
				return []Explanation{{Kind: meta.RetentionKindManifest, Name: name, Decision: DecisionProtect, Protection: prot}}, nil
			}
			var img meta.RetentionOCIImage
			if img, err = r.store.RetentionOCIImage(ctx, repo, name); err == nil {
				units = p.planOCIImage(name, img)
				units = append(units, p.keptOCI(name, img, units)...)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if rp.Retention == nil {
		// A proxy with only a cache budget has no criteria: each unit is
		// kept by them, and eviction ranks it by its last use (shown).
		for i := range units {
			units[i].deleteReason = ""
		}
	}
	out := make([]Explanation, 0, len(units))
	for _, u := range units {
		if version != "" && u.version != version {
			continue
		}
		e := Explanation{Kind: u.kind, Name: u.name, Version: u.version, Rank: u.rank, Age: u.age, LastUse: u.lastUse,
			Bytes: u.bytes, Decision: DecisionKeep, Reason: u.deleteReason, Protection: u.protectedBy}
		switch {
		case u.nominated():
			e.Decision = DecisionDelete
		case u.protected():
			e.Decision = DecisionProtect
		default:
			e.Reason, e.Protection = u.keptBecause, ""
		}
		out = append(out, e)
	}
	return out, nil
}

// explainGeneric plans the directory of path and keeps path's units.
func (r *Retention) explainGeneric(ctx context.Context, p *planner, path string) ([]unit, error) {
	dir := meta.Dir(path)
	var files []meta.RetentionHostedFile
	after := strings.TrimSuffix(dir, "/")
	for {
		page, err := r.store.RetentionHostedFiles(ctx, p.repo.Name, after, r.cfg.Batch)
		if err != nil {
			return nil, err
		}
		done := len(page) < r.cfg.Batch
		for _, f := range page {
			if f.Path < dir {
				continue
			}
			if !strings.HasPrefix(f.Path, dir) {
				done = true
				break
			}
			files = append(files, f)
		}
		if done {
			break
		}
		after = page[len(page)-1].Path
	}
	var out []unit
	for _, u := range p.planGeneric(files) {
		if u.name == path {
			out = append(out, u)
		}
	}
	return out, nil
}

// keptOCI returns the tags and manifests of img that planned holds no
// unit for: those a run keeps.
func (p *planner) keptOCI(name string, img meta.RetentionOCIImage, planned []unit) []unit {
	have := map[string]bool{}
	for _, u := range planned {
		have[u.kind+"\x00"+u.version] = true
	}
	var out []unit
	for _, t := range img.Tags {
		if !have[meta.RetentionKindTag+"\x00"+t.Tag] {
			u := unit{kind: meta.RetentionKindTag, name: name, version: t.Tag, age: t.UpdatedAt, lastUse: t.UpdatedAt}
			if !meta.IsFallbackTag(t.Tag) {
				u.keptBecause = p.leavesOut(t.Tag)
			}
			out = append(out, u)
		}
	}
	for _, m := range img.Manifests {
		v := meta.OCIDigestVersion(m.Digest)
		if !have[meta.RetentionKindManifest+"\x00"+v] {
			out = append(out, unit{kind: meta.RetentionKindManifest, name: name, version: v, bytes: m.Size, age: m.CreatedAt,
				lastUse: meta.LastUse(m.LastAccessed, m.CreatedAt, p.since)})
		}
	}
	return out
}

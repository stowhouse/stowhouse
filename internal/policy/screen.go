package policy

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/osv"
)

// A catalog is a document that lists every version of every package of a
// registry (the compact index's /versions, two million versions of
// 200,000 gems). Screen finds what such a document must leave out without
// judging each: most rules that need nothing but coordinates say of most
// names alone that they let all versions pass (ADR 0100).

// nameScreen is what a rule says of a name before it sees a version.
type nameScreen int

const (
	screenPass     nameScreen = iota // allows every version
	screenVersions                   // has to be asked about each version
	screenRefused                    // refuses every version, unless one is approved
)

// screener is a rule whose answer depends on nothing but the coordinates
// and state the servers of a deployment share.
type screener interface {
	// screen returns what the rule says of names of ecosystem.
	screen(ctx context.Context, ecosystem string) (func(name string) nameScreen, error)
}

// Screened is what a catalog must leave out.
type Screened struct {
	// Names are packages of which every version is refused.
	Names map[string]bool
	// Versions are the refused versions of other packages, which may be
	// all there are.
	Versions map[string]map[string]bool
}

// Screen returns which of the packages names of ecosystem, and which of
// their versions, the repository's package-list, osv-malicious,
// osv-vulnerability and dependency-confusion rules refuse. The verdicts of
// other rules need facts a catalog does not state, and are left to the
// listing of the one package and to the download.
//
// versions returns the versions of the packages it is given; Screen calls
// it at most once. Nothing is recorded or cached. A rule that cannot decide
// is an error unless its on_error lets everything pass.
func (e *Engine) Screen(ctx context.Context, ecosystem string, names []string, versions func(names map[string]bool) map[string][]string) (*Screened, error) {
	out := &Screened{Names: map[string]bool{}, Versions: map[string]map[string]bool{}}
	if e.dryRun {
		return out, nil
	}
	// An inquiry is a request that leaves no trace: a name nobody asked for
	// must not be held in the queue.
	ctx, _ = inquiry.With(ctx, inquiry.Options{})
	var rules []boundRule
	var screens []func(string) nameScreen
	for _, r := range e.byStage[StageMetadata] {
		s, ok := r.impl.(screener)
		if !ok || r.cfg.DryRun {
			continue
		}
		covers := func(name string) bool {
			return r.scope.covers(coord.Coordinates{Ecosystem: ecosystem, Name: name})
		}
		if len(r.cfg.Packages) > 0 && !slices.ContainsFunc(names, covers) {
			// Whether it can decide does not matter either.
			continue
		}
		fn, err := s.screen(ctx, ecosystem)
		switch {
		case err == nil:
		case ctx.Err() == nil && r.cfg.OnError == config.FailOpen:
			continue
		default:
			return nil, fmt.Errorf("policy: rule %s: %w", r.cfg.Name, err)
		}
		rules = append(rules, r)
		screens = append(screens, func(name string) nameScreen {
			if !covers(name) {
				return screenPass
			}
			return fn(name)
		})
	}
	if len(rules) == 0 {
		return out, nil
	}
	now := e.now()
	var approvals []Approval
	if e.approvals != nil {
		approvals = e.approvals.Approvals()
	}
	ask := map[string]bool{}
	for _, name := range names {
		worst := screenPass
		for _, fn := range screens {
			worst = max(worst, fn(name))
		}
		if worst == screenRefused && len(approvals) == 0 {
			out.Names[name] = true
		} else if worst != screenPass {
			ask[name] = true
		}
	}
	if len(ask) == 0 {
		return out, nil
	}
	listed := versions(ask)
	asked := make([]string, 0, len(ask))
	for name := range ask {
		asked = append(asked, name)
	}
	slices.Sort(asked)
	idx := make([]int, len(asked))
	for i := range idx {
		idx[i] = i
	}
	var mu sync.Mutex
	err := e.forEach(ctx, idx, func(ctx context.Context, i int) error {
		name := asked[i]
		refused := map[string]bool{}
		for _, v := range listed[name] {
			c := coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: v}
			if err := CheckCoordinates(c); err != nil {
				return err
			}
			res, _, err := e.run(ctx, rules, &Input{
				Coordinates: c, Now: now, Stage: StageMetadata, facts: &versionFacts{done: true, info: VersionInfo{Coordinates: c}},
				stored: e.facts, approvals: e.approvalsAmong(approvals, c, now), engine: e,
			})
			if err != nil {
				return err
			}
			if res.Refused() {
				refused[v] = true
			}
		}
		if len(refused) > 0 {
			mu.Lock()
			out.Versions[name] = refused
			mu.Unlock()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *packageList) screen(_ context.Context, ecosystem string) (func(string) nameScreen, error) { //nolint:unparam // screener's signature.
	return func(name string) nameScreen {
		names := r.names(coord.Coordinates{Ecosystem: ecosystem, Name: name})
		s := screenPass
		for _, e := range r.deny {
			if _, ok := e.match(ecosystem, names, packagePattern.matchesFolded); ok {
				if len(e.ranges) == 0 {
					return screenRefused
				}
				s = screenVersions
			}
		}
		if len(r.allow) == 0 {
			return s
		}
		allow := screenRefused
		for _, e := range r.allow {
			if _, ok := e.match(ecosystem, names, packagePattern.matches); ok {
				if len(e.ranges) == 0 {
					return s
				}
				allow = screenVersions
			}
		}
		return max(s, allow)
	}, nil
}

func (r *depConf) screen(ctx context.Context, ecosystem string) (func(string) nameScreen, error) {
	if r.claims != nil {
		if _, err := r.claims.get(ctx, ecosystem); err != nil {
			return nil, err
		}
	}
	return func(name string) nameScreen {
		m, err := r.match(ctx, coord.Coordinates{Ecosystem: ecosystem, Name: name})
		switch {
		case err != nil:
			return screenVersions
		case m.outcome.Verdict != Allow:
			return screenRefused
		}
		return screenPass
	}, nil
}

func (r *osvMalicious) screen(ctx context.Context, ecosystem string) (func(string) nameScreen, error) {
	return screenOSV(ctx, ecosystem, r.feeds, r.store.MaliciousNames)
}

func (r *osvVulnerability) screen(ctx context.Context, ecosystem string) (func(string) nameScreen, error) {
	return screenOSV(ctx, ecosystem, r.advisories.feeds, r.advisories.store.VulnerableNames)
}

// screenOSV has every version of a package with a record judged.
func screenOSV(ctx context.Context, ecosystem string, feeds *feedCache, names func(ctx context.Context, eco string) ([]string, error)) (func(string) nameScreen, error) {
	eco := config.OSVEcosystem(ecosystem)
	if eco == "" {
		return nil, fmt.Errorf("%w: OSV has no ecosystem for %q", osv.ErrUnsupported, ecosystem)
	}
	st, err := feeds.get(ctx, eco)
	if err != nil {
		return nil, err
	}
	if st.LastSuccess.IsZero() {
		return nil, fmt.Errorf("%w: %s", ErrFeedNotSynced, eco)
	}
	list, err := names(ctx, eco)
	if err != nil {
		return nil, fmt.Errorf("list the packages with OSV records: %w", err)
	}
	has := make(map[string]bool, len(list))
	for _, n := range list {
		has[n] = true
	}
	return func(name string) nameScreen {
		if has[osv.NormalizeName(eco, name)] {
			return screenVersions
		}
		return screenPass
	}, nil
}

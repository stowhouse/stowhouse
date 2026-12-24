package rubygems

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// screenTTL is how long the versions a catalog leaves out are taken for
	// the ones policy refuses, while neither the catalog nor the rules
	// change: advisories come in, and claims of internal names.
	screenTTL = 10 * time.Minute
	// judgeChunk is how many versions are judged at once.
	judgeChunk = 5000

	// patience is how long a request waits for a newer catalog when there
	// is an older one to serve, and catalogs is how many are read or
	// written at once.
	patience = 10 * time.Second
	catalogs = 2
)

// builds are the catalogs being read or written. hostedBuilds are those of
// hosted repositories, which are small and read straight after a push: they
// do not queue behind the time a large public one takes.
var (
	builds       = make(chan struct{}, catalogs)
	hostedBuilds = make(chan struct{}, catalogs)
)

// building runs fn as one of slots, builds or hostedBuilds.
func building(ctx context.Context, slots chan struct{}, fn func() error) error {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
		return fn()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// errUndecided is wrapped by the error of a catalog that policy cannot be
// asked about. One of what is certain would make clients drop what they
// have.
var errUndecided = errors.New("policy cannot decide which gems to leave out")

// judge asks the policy of a repository.
type judge struct {
	repo    string
	deps    format.Deps
	log     *slog.Logger
	now     func() time.Time
	audited format.AuditMemory
}

// rules identifies the rules and approvals that decide now.
func (j *judge) rules() string {
	return j.deps.Policy.RuleSetHash() + "\x00" + j.deps.Policy.ApprovalState(ecosystem, "")
}

// period changes when verdicts may have changed with time alone.
func (j *judge) period() int64 { return j.now().Unix() / int64(screenTTL/time.Second) }

// facts is the Provider of versions whose facts are at hand.
type facts map[coord.Coordinates]policy.VersionInfo

func (f facts) VersionInfo(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
	return f[c], nil
}

// undatedFacts are facts of versions min-age counts from first sight.
type undatedFacts struct{ facts }

func (undatedFacts) CountsFromFirstSeen() {}

// many judges the versions infos and returns their results in that order.
func (j *judge) many(ctx context.Context, infos []policy.VersionInfo) ([]policy.Result, error) {
	out := make([]policy.Result, len(infos))
	for _, undated := range []bool{false, true} {
		var at []int
		for i := range infos {
			if infos[i].CountFromFirstSeen == undated {
				at = append(at, i)
			}
		}
		for len(at) > 0 {
			chunk := at[:min(len(at), judgeChunk)]
			at = at[len(chunk):]
			f := facts{}
			cs := make([]coord.Coordinates, 0, len(chunk))
			for _, i := range chunk {
				f[infos[i].Coordinates] = infos[i]
				cs = append(cs, infos[i].Coordinates)
			}
			var p policy.Provider = f
			if undated {
				p = undatedFacts{f}
			}
			results, err := j.deps.Policy.EvaluateMany(ctx, cs, p)
			if err != nil {
				return nil, fmt.Errorf("rubygems: judging versions: %w", err)
			}
			for n, i := range chunk {
				out[i] = results[n]
			}
		}
	}
	return out, nil
}

// versions judges versions an index lists. It returns those that are
// refused, and how many would be but for the repository's dry run.
func (j *judge) versions(ctx context.Context, req audit.Request, infos []policy.VersionInfo) (refused map[coord.Coordinates]policy.Result, would int, err error) {
	results, err := j.many(ctx, infos)
	if err != nil {
		return nil, 0, err
	}
	refused = map[coord.Coordinates]policy.Result{}
	for _, res := range results {
		switch {
		case res.Refused():
			refused[res.Coordinates] = res
		case j.deps.Policy.DryRun() && res.WouldRefuse():
			would++
		case !format.DryRunWouldRefuse(res):
			continue
		}
		// Bundler asks for the file on every run. An inquiry, which records
		// nothing, must not be taken for a record.
		if !inquiry.Active(ctx) && j.audited.First(res, j.deps.Policy.RuleSetHash(), j.now()) {
			j.audit(ctx, req, res)
		}
	}
	return refused, would, nil
}

func (j *judge) audit(ctx context.Context, req audit.Request, res policy.Result) {
	if err := j.deps.Audit.Decision(ctx, req, res); err != nil {
		j.log.ErrorContext(ctx, "rubygems: audit decision", "repo", j.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

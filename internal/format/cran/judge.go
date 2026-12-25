package cran

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// viewTTL is how long a judged index is served before it is judged
	// again: a version a rule holds back for its age appears that long
	// after it is old enough, at the latest.
	viewTTL = 10 * time.Minute
	// judgeChunk is how many versions are judged in one call, and
	// maxAudited how many refusals of one index are audited each: past
	// that one line of the log says so, and the refused downloads are
	// audited.
	judgeChunk = 5000
	maxAudited = 10000
)

// judge evaluates the entries of an index.
type judge struct {
	repo    string
	deps    format.Deps
	log     *slog.Logger
	now     func() time.Time
	audited format.AuditMemory
}

func newJudge(repo string, deps format.Deps) *judge {
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &judge{repo: repo, deps: deps, log: log, now: time.Now}
}

// rules changes when the rules or the approvals that decide an index do.
func (j *judge) rules() string {
	return j.deps.Policy.RuleSetHash() + "\x00" + j.deps.Policy.ApprovalState(ecosystem, "")
}

func (j *judge) period() int64 { return j.now().Unix() / int64(viewTTL/time.Second) }

type facts map[coord.Coordinates]policy.VersionInfo

func (f facts) VersionInfo(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
	return f[c], nil
}

// firstSeenFacts are facts of versions that all count from their first
// sight, which the engine then reads at once.
type firstSeenFacts struct{ facts }

func (firstSeenFacts) CountsFromFirstSeen() {}

type verdicts struct {
	keep     []*record
	withheld []string
	would    int
}

// evaluate judges records at the metadata stage, each with the facts info
// returns of it, and audits the refusals. skip leaves a record out unjudged.
func (j *judge) evaluate(ctx context.Context, req audit.Request, records []*record, skip func(*record) bool, info func(*record) policy.VersionInfo) (*verdicts, error) {
	v := &verdicts{keep: make([]*record, 0, len(records))}
	judges := j.deps.Policy.JudgesMetadata()
	listed, refused := map[string]bool{}, map[string]bool{}
	var (
		chunk    []*record
		cs       []coord.Coordinates
		infos    = facts{}
		found    []policy.Result
		refusals int
	)
	flush := func() error {
		if len(cs) == 0 {
			return nil
		}
		var p policy.Provider = infos
		if infos[cs[0]].CountFromFirstSeen {
			p = firstSeenFacts{infos}
		}
		results, err := j.deps.Policy.EvaluateMany(ctx, cs, p)
		if err != nil {
			return fmt.Errorf("cran: judging the index: %w", err)
		}
		for i, res := range results {
			if res.Refused() || format.DryRunWouldRefuse(res) {
				if refusals++; refusals <= maxAudited {
					found = append(found, res)
				}
			}
			if j.deps.Policy.DryRun() && res.WouldRefuse() {
				v.would++
			}
			if res.Refused() {
				refused[chunk[i].name] = true
				continue
			}
			listed[chunk[i].name] = true
			v.keep = append(v.keep, chunk[i])
		}
		chunk, cs = chunk[:0], cs[:0]
		clear(infos)
		return nil
	}
	for _, r := range records {
		if skip != nil && skip(r) {
			continue
		}
		if !judges {
			v.keep = append(v.keep, r)
			continue
		}
		vi := info(r)
		if _, twice := infos[vi.Coordinates]; twice {
			// One version twice in a chunk would be judged once.
			if err := flush(); err != nil {
				return nil, err
			}
		}
		chunk, cs = append(chunk, r), append(cs, vi.Coordinates)
		infos[vi.Coordinates] = vi
		if len(cs) == judgeChunk {
			if err := flush(); err != nil {
				return nil, err
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	for name := range refused {
		if !listed[name] {
			v.withheld = append(v.withheld, name)
		}
	}
	slices.Sort(v.withheld)
	j.audit(ctx, req, found, refusals)
	return v, nil
}

func (j *judge) audit(ctx context.Context, req audit.Request, found []policy.Result, n int) {
	if n > maxAudited {
		j.log.WarnContext(ctx, "cran: too many packages refused to audit each; refused downloads are audited",
			"repo", j.repo, "refused", n, "example", found[0].Coordinates.String(), "reason", found[0].Reason)
		return
	}
	for _, res := range found {
		if !j.audited.First(res, j.deps.Policy.RuleSetHash(), j.now()) {
			continue
		}
		j.decision(ctx, req, res)
	}
}

func (j *judge) decision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := j.deps.Audit.Decision(ctx, req, res); err != nil {
		j.log.ErrorContext(ctx, "cran: audit decision", "repo", j.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// setGroupHeaders tells a group what an index left out that the group must
// not take from a later member: the packages policy withheld and, for a
// proxy, its upstream patterns. It returns what the answer's ETag adds.
func setGroupHeaders(hdr http.Header, withheld []string, up *config.Upstream) string {
	var patterns []string
	if up != nil {
		for _, p := range up.Include {
			patterns = append(patterns, "+"+p)
		}
		for _, p := range up.Exclude {
			patterns = append(patterns, "-"+p)
		}
	}
	format.SetList(hdr, format.HeaderRefusedPackages, withheld)
	format.SetList(hdr, format.HeaderUpstreamPatterns, patterns)
	return "\x00" + strings.Join(append(slices.Clone(withheld), patterns...), "\x00")
}

func refusedMessage(f ref, res policy.Result) string {
	return fmt.Sprintf("%s %s is refused by policy rule %s: %s", f.name, f.version, res.Rule, res.Reason)
}

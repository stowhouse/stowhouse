package scan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/vex"
)

const (
	// GenerationTTL is how long a vulnerability rule reuses the scan
	// generation it read for its state token: a scan that changes findings
	// misses the cached decisions it affects within this long.
	GenerationTTL = 30 * time.Second
)

// The vulnerability rule (ADR 0042) is judged where a version's bytes are
// about to be served or stored, never on a metadata listing, which would
// cost a scan lookup per version listed.
func init() {
	policy.RegisterRule(config.RuleVulnerability, policy.RuleType{
		New:        newRule,
		Stages:     []policy.Stage{policy.StageArtifact, policy.StagePublish, policy.StagePromote},
		NeedsFacts: true,
		Waivable:   true,
	})
}

// Gate is the threshold of a vulnerability rule: which findings it
// refuses. The rule judges with it, and the findings listing (ADR 0055)
// asks it which findings a rule that refused a version refuses.
type Gate = policy.VulnerabilityGate

// NewGate returns the Gate of a vulnerability rule's parameters.
func NewGate(p *config.VulnerabilityParams) (Gate, error) {
	if p == nil {
		return Gate{}, fmt.Errorf("type %s needs a vulnerability block", config.RuleVulnerability)
	}
	g, err := policy.NewVulnerabilityGate(p.Conditions())
	if err != nil {
		return Gate{}, fmt.Errorf("vulnerability.%w", err)
	}
	return g, nil
}

// rule is a configured vulnerability rule.
type rule struct {
	ev Evidence
	Gate
	onUnscanned string
	// scanners are the configured scanners' names, sorted and joined by
	// ",", for the state token.
	scanners string
	gen      *generationCache
	// exploits reads the feeds the gate has a condition on.
	exploits *policy.ExploitSource
	// known says since when advisories are known; set with a grace period.
	known KnownAdvisories
	// vexFrom are the principals whose VEX documents count.
	vexFrom []string
}

// KnownAdvisories is the part of meta.Scans a vulnerability rule with a
// grace period reads. A policy.Options.Store that implements it can judge
// with one; meta.Store does.
type KnownAdvisories interface {
	ScanAdvisoriesKnownSince(ctx context.Context, ids []string) (map[string]time.Time, error)
}

func newRule(cfg config.Rule, deps policy.RuleDeps) (policy.Rule, error) {
	ev, ok := deps.Facts.(Evidence)
	if !ok {
		return nil, fmt.Errorf("type %s needs scan results (scan.enabled), which this server does not provide", config.RuleVulnerability)
	}
	p, _ := cfg.Params.(*config.VulnerabilityParams)
	gate, err := NewGate(p)
	if err != nil {
		return nil, err
	}
	names := ev.Scanners()
	slices.Sort(names)
	r := &rule{ev: ev, Gate: gate, onUnscanned: p.EffectiveOnUnscanned(), scanners: strings.Join(names, ","),
		gen: &generationCache{ev: ev, now: deps.Now}, exploits: deps.Exploits, vexFrom: p.VEXFrom}
	if gate.NeedsExploits() && r.exploits == nil {
		return nil, fmt.Errorf("type %s with kev or epss_above needs a store of exploit feeds, which this server does not provide", config.RuleVulnerability)
	}
	if gate.Grace() > 0 {
		if r.known, ok = deps.Store.(KnownAdvisories); !ok {
			return nil, fmt.Errorf("type %s with grace needs a store that knows since when an advisory is known, which this server does not provide", config.RuleVulnerability)
		}
	}
	return r, nil
}

// StateToken implements policy.Rule: the scan generation, which moves when
// any result's findings change or a result goes, read at most once per
// GenerationTTL, and the configured scanners, so that adding or removing
// one (a restart with another configuration) misses decisions cached, in
// the shared store, under the old set. A condition on an exploit feed adds
// the feed's token.
func (r *rule) StateToken(ctx context.Context, _ coord.Coordinates) (string, error) {
	g, err := r.gen.get(ctx)
	if err != nil {
		return "", err
	}
	x, err := r.exploits.Token(ctx, r.Gate)
	if err != nil {
		return "", err
	}
	return "scan=" + strconv.FormatInt(g, 10) + ";scanners=" + r.scanners + x, nil
}

// Evaluate implements policy.Rule: the union of the latest findings of
// every configured scanner over the version's SBOMs, less those a
// VEX document that counts clears (vex_from), the ignored, the waived and,
// with fixable_only, the unfixable ones, must hold nothing that meets a
// condition of the gate and is past its grace period. A version without a
// scanned SBOM gets on_unscanned, and so does one where some (SBOM,
// configured scanner) pair has no successful scan yet and the scans that did
// succeed found nothing to refuse: a partial scan is not a clean one.
//
// An SBOM that an upstream sent along (ADR 0131) is no evidence of what the
// version contains: whoever made the image wrote it. So the version is judged
// as if there were none, and only where that lets it through without a full
// scan are the findings in such an SBOM looked at, which can refuse it.
func (r *rule) Evaluate(ctx context.Context, in *policy.Input) (policy.Outcome, error) {
	if in.Coordinates.Version == "" {
		return r.unscanned(in.Coordinates.String() + " has no version, so no SBOM can be stored for it"), nil
	}
	info, err := in.VersionInfo(ctx)
	if err != nil && !errors.Is(err, policy.ErrNoProvider) {
		return policy.Outcome{}, fmt.Errorf("version facts: %w", err)
	}
	a, err := r.ev.Assess(ctx, in.Coordinates, info.ArtifactDigest)
	if err != nil {
		return policy.Outcome{}, err
	}
	out, err := r.judge(ctx, in, a)
	if err != nil || out.Verdict != policy.Allow || len(a.Upstream) == 0 || a.SBOMs > 0 && a.Missing == 0 {
		return out, err
	}
	up, err := r.findings(ctx, in, a.Upstream, a.Artifacts)
	if err != nil {
		return policy.Outcome{}, err
	}
	if up.Refusals() > 0 {
		refused := r.refused(up, " in the SBOM its upstream sent")
		refused.Waivers = union(out.Waivers, refused.Waivers)
		return refused, nil
	}
	if err := up.Err(); err != nil {
		return policy.Outcome{}, fmt.Errorf("cannot judge the vulnerabilities of %s: %w", in.Coordinates, err)
	}
	out.Reason += fmt.Sprintf("; the SBOM its upstream sent, which does not count as a scan, shows nothing %s (%s)%s", r.Conditions(), up.scanned, up.Notes()+up.cleared)
	out.Waivers = union(out.Waivers, up.Waivers())
	if t := up.ValidUntil(); !t.IsZero() && (out.ValidUntil.IsZero() || t.Before(out.ValidUntil)) {
		out.ValidUntil = t
	}
	return out, nil
}

// union returns the strings of a and b, once each.
func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// judge judges a version by a.Results, the scans of the SBOMs that count.
func (r *rule) judge(ctx context.Context, in *policy.Input, a Assessment) (policy.Outcome, error) {
	switch {
	case a.SBOMs == 0:
		return r.unscanned("no SBOM is stored for " + in.Coordinates.String()), nil
	case len(a.Results) == 0:
		return r.unscanned(fmt.Sprintf("%s has %d SBOM(s), not scanned yet", in.Coordinates, a.SBOMs)), nil
	}
	t, err := r.findings(ctx, in, a.Results, a.Artifacts)
	if err != nil {
		return policy.Outcome{}, err
	}
	if t.Refusals() > 0 {
		return r.refused(t, ""), nil
	}
	if err := t.Err(); err != nil {
		return policy.Outcome{}, fmt.Errorf("cannot judge the vulnerabilities of %s: %w", in.Coordinates, err)
	}
	if a.Missing > 0 {
		out := r.unscanned(fmt.Sprintf("%d of %d SBOM scan(s) of %s have not succeeded yet; the others found nothing %s (%s)%s",
			a.Missing, a.Missing+len(a.Results), in.Coordinates, r.Conditions(), t.scanned, t.Notes()+t.cleared))
		out.ValidUntil, out.Waivers = t.ValidUntil(), t.Waivers()
		return out, nil
	}
	reason := fmt.Sprintf("no vulnerability %s in the latest scans of %d SBOM(s) (%s)", r.Conditions(), a.SBOMs, t.scanned)
	if t.Ignored > 0 {
		reason += fmt.Sprintf("; %d ignored", t.Ignored)
	}
	return policy.Outcome{Verdict: policy.Allow, Reason: reason + t.Notes() + t.cleared, ValidUntil: t.ValidUntil(), Waivers: t.Waivers()}, nil
}

// tally is what the gate makes of the findings of some scans.
type tally struct {
	*policy.VulnerabilityTally
	// scanned names the scanners and feeds, and cleared what a VEX document
	// takes away, both for a reason.
	scanned, cleared string
}

// findings judges the findings of results, scans of SBOMs of artifacts.
func (r *rule) findings(ctx context.Context, in *policy.Input, results []meta.ScanResult, artifacts map[int64]blob.Digest) (tally, error) {
	a := Assessment{Results: results, Artifacts: artifacts}
	cleared, err := r.clear(ctx, in.Coordinates, &a)
	if err != nil {
		return tally{}, err
	}
	fs, x, err := r.facts(ctx, a.Results)
	if err != nil {
		return tally{}, err
	}
	t := tally{r.Tally(x, in.Waivers(), in.Now), scannedBy(a.Results) + x.Synced(r.Gate), cleared}
	for i, res := range a.Results {
		for _, f := range fs[i] {
			t.Add(f, f.ID+"\x00"+f.Package+"\x00"+f.Version, func(why string) string { return describe(f, res.Scanner, why) })
		}
	}
	return t, nil
}

// refused is the outcome for a version with t's refusals, found where.
func (r *rule) refused(t tally, where string) policy.Outcome {
	n := t.Refusals()
	return policy.Outcome{Verdict: policy.Deny, Reason: fmt.Sprintf("%d %s %s%s: %s (%s)", n, plural(n, "vulnerability", "vulnerabilities"),
		r.Conditions(), where, t.Refused(), t.scanned) + t.Waived() + t.cleared, Waivers: t.Waivers(), Advisories: t.Advisories()}
}

// maxClearedNamed is how many advisories a reason names as cleared.
const maxClearedNamed = 5

// clear takes from a's results the findings that a VEX document of one of
// vexFrom clears (vex.Clears), and returns a note that names them.
func (r *rule) clear(ctx context.Context, c coord.Coordinates, a *Assessment) (string, error) {
	if len(r.vexFrom) == 0 {
		return "", nil
	}
	docs, err := r.ev.VEX(ctx, c, r.vexFrom)
	if err != nil {
		return "", fmt.Errorf("vex documents of %s: %w", c, err)
	}
	if len(docs) == 0 {
		return "", nil
	}
	var ids []string
	results := slices.Clone(a.Results)
	for i, res := range results {
		results[i].Findings = slices.DeleteFunc(slices.Clone(res.Findings), func(f meta.ScanFinding) bool {
			_, st := vex.Match(docs, a.Artifacts[res.SBOMID], f)
			if !vex.Clears(st) {
				return false
			}
			if !slices.Contains(ids, f.ID) {
				ids = append(ids, f.ID)
			}
			return true
		})
	}
	a.Results = results
	if len(ids) == 0 {
		return "", nil
	}
	slices.Sort(ids)
	more := ""
	if n := len(ids) - maxClearedNamed; n > 0 {
		ids, more = ids[:maxClearedNamed], fmt.Sprintf(" and %d more", n)
	}
	return "; not affected or fixed by a VEX document: " + strings.Join(ids, ", ") + more, nil
}

// facts returns the findings of each of results with what the gate needs
// besides them: since when they are known and what the exploit feeds say.
func (r *rule) facts(ctx context.Context, results []meta.ScanResult) ([][]meta.ScanFinding, policy.Exploits, error) {
	fs := make([][]meta.ScanFinding, len(results))
	var all []meta.ScanFinding
	for i, res := range results {
		fs[i] = res.Findings
		all = append(all, res.Findings...)
	}
	x, err := r.exploits.Load(ctx, r.Gate, all)
	if err != nil || r.known == nil {
		return fs, x, err
	}
	var ids []string
	for _, f := range all {
		// Only a finding that would refuse without the grace period, or
		// might, is looked up.
		if j := r.Judge(f, x, nil, time.Time{}); j.Refused || j.Err != nil {
			ids = append(ids, f.Identifiers()...)
		}
	}
	if len(ids) == 0 {
		return fs, x, nil
	}
	slices.Sort(ids)
	since, err := r.known.ScanAdvisoriesKnownSince(ctx, slices.Compact(ids))
	if err != nil {
		return nil, x, fmt.Errorf("since when advisories are known: %w", err)
	}
	for i := range fs {
		fs[i] = slices.Clone(fs[i])
		for k := range fs[i] {
			f := &fs[i][k]
			for _, id := range f.Identifiers() {
				if at, ok := since[strings.ToLower(id)]; ok && (f.KnownSince.IsZero() || at.Before(f.KnownSince)) {
					f.KnownSince = at
				}
			}
		}
	}
	return fs, x, nil
}

// unscanned is the outcome for a version without scan results.
func (r *rule) unscanned(why string) policy.Outcome {
	switch r.onUnscanned {
	case config.OnUnknownDeny:
		return policy.Outcome{Verdict: policy.Deny, Reason: why + "; refused by on_unscanned: deny"}
	case config.OnUnknownAllow:
		return policy.Outcome{Verdict: policy.Allow, Reason: why + "; allowed by on_unscanned: allow"}
	}
	return policy.Outcome{Verdict: policy.Allow, Reason: "warning: " + why + "; allowed by on_unscanned: warn"}
}

// describe names a finding for a reason: "CVE-2024-1 (critical, lodash
// 4.17.20, fixed in 4.17.21) [trivy]"; with why, what the gate found, before
// the closing parenthesis.
func describe(f meta.ScanFinding, scanner, why string) string {
	what := f.Package
	if f.Version != "" {
		what += " " + f.Version
	}
	fix := "no fix"
	if f.Fixable() {
		fix = "fixed in " + strings.Join(f.FixedVersions, ", ")
	}
	if why != "" {
		fix += "; " + why
	}
	return fmt.Sprintf("%s (%s, %s, %s) [%s]", f.ID, f.Severity, what, fix, scanner)
}

// scannedBy names the scanners and databases of results, once each:
// "trivy db 2@2026-11-20T00:00:00Z, grype".
func scannedBy(rs []meta.ScanResult) string {
	var parts []string
	for _, r := range rs {
		p := r.Scanner
		if r.DBVersion != "" {
			p += " db " + r.DBVersion
		}
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// generationCache keeps the scan generation read from the store for
// GenerationTTL. Failed reads are not kept, and what an inquiry read is kept
// for that inquiry alone.
type generationCache struct {
	ev  Evidence
	now func() time.Time

	mu  sync.Mutex
	gen int64
	at  time.Time
	ok  bool
}

func (c *generationCache) get(ctx context.Context) (int64, error) {
	now := c.now()
	c.mu.Lock()
	if c.ok && now.Sub(c.at) < GenerationTTL && !now.Before(c.at) {
		g := c.gen
		c.mu.Unlock()
		return g, nil
	}
	c.mu.Unlock()
	if q := inquiry.From(ctx); q != nil {
		v, err := q.Once(c, func() (any, error) { return c.ev.ScanGeneration(ctx) })
		if err != nil {
			return 0, fmt.Errorf("scan generation: %w", err)
		}
		g, _ := v.(int64)
		return g, nil
	}
	g, err := c.ev.ScanGeneration(ctx)
	if err != nil {
		return 0, fmt.Errorf("scan generation: %w", err)
	}
	c.mu.Lock()
	c.gen, c.at, c.ok = g, now, true
	c.mu.Unlock()
	return g, nil
}

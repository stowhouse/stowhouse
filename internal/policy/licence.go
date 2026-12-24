package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/licence"
)

// The licence rule (ADR 0031) refuses versions whose declared licence its
// allow and deny lists do not allow. It is judged at every stage, from the
// licences the format handler supplies: VersionInfo.Licences when the
// metadata in hand states them (an npm packument, a hosted version's
// stored metadata, a publish), or a LicenceProvider when finding them
// costs a fetch (a crate's Cargo.toml, PyPI's JSON API), asked only when
// a licence rule needs them and the decision is not cached.
//
// For a version that states none there, licence.sources adds the POM of a
// Maven version and the SBOMs stored for the version (ADR 0090,
// licencesource.go).
//
// A version whose licence is unknown (none declared, or not a valid SPDX
// expression) gets on_unknown. At the metadata stage an unknown licence is
// never refused: most formats state no licence in their listings, so a
// refusal there would empty them; the download that follows applies
// on_unknown. The rule therefore answers differently per stage and is not
// stage-invariant.
func init() {
	RegisterRule(config.RuleLicence, RuleType{New: newLicenceRule})
}

// LicenceProvider is a Provider that can also find a version's declared
// licences when its VersionInfo does not carry them, because doing so
// costs a fetch (a crate's Cargo.toml, PyPI's JSON API). The licence rule
// calls Licences only when VersionInfo.Licences is nil, so other rules
// never pay for it. A nil result with a nil error means the licence is
// unknown; an error means the rule could not decide, and its on_error
// applies.
type LicenceProvider interface {
	Provider
	Licences(ctx context.Context, c coord.Coordinates) ([]string, error)
}

// WithLicences returns a LicenceProvider whose VersionInfo is p's and
// whose Licences calls find, at most once per version for the provider's
// lifetime (a provider is made for one request).
func WithLicences(p Provider, find func(ctx context.Context, c coord.Coordinates) ([]string, error)) LicenceProvider {
	return &licenceProvider{Provider: p, find: find, done: map[coord.Coordinates]licenceAnswer{}}
}

type licenceProvider struct {
	Provider
	find func(ctx context.Context, c coord.Coordinates) ([]string, error)

	mu   sync.Mutex
	done map[coord.Coordinates]licenceAnswer
}

type licenceAnswer struct {
	licences []string
	err      error
}

func (p *licenceProvider) Licences(ctx context.Context, c coord.Coordinates) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a, ok := p.done[c]; ok {
		return a.licences, a.err
	}
	l, err := p.find(ctx, c)
	p.done[c] = licenceAnswer{licences: l, err: err}
	return l, err
}

// Licences returns the version's declared licences: VersionInfo.Licences,
// or when that is nil and the caller's Provider is a LicenceProvider, what
// its Licences finds. Nil means unknown.
func (in *Input) Licences(ctx context.Context) ([]string, error) {
	info, err := in.VersionInfo(ctx)
	if err != nil || info.Licences != nil {
		return info.Licences, err
	}
	if lp, ok := in.facts.p.(LicenceProvider); ok {
		return lp.Licences(ctx, in.Coordinates)
	}
	return nil, nil
}

// licenceRule is a configured licence rule.
type licenceRule struct {
	lists      licence.Lists
	onUnknown  string
	exceptions []licenceException
	// pom and sbom are the configured sources beside the metadata, and
	// components says to judge the components of the SBOMs too. sboms is
	// set when sbom is.
	pom, sbom, components bool
	sboms                 SBOMLicences
}

type licenceException struct {
	packages []string
	// grants are the licences allowed for the packages whatever the
	// lists say; none means the packages are exempt.
	grants []licence.Licence
	reason string
}

func newLicenceRule(cfg config.Rule, deps RuleDeps) (Rule, error) {
	p, ok := cfg.Params.(*config.LicenceParams)
	if !ok || p == nil {
		return nil, fmt.Errorf("type %s needs a licence block", config.RuleLicence)
	}
	r := &licenceRule{onUnknown: p.EffectiveOnUnknown(), pom: slices.Contains(p.Sources, config.LicenceSourcePOM),
		sbom: slices.Contains(p.Sources, config.LicenceSourceSBOM), components: p.SBOMComponents}
	if r.sbom {
		if r.sboms = deps.sboms; r.sboms == nil {
			return nil, fmt.Errorf("licence.sources: %s needs the stored SBOMs, which this server does not provide", config.LicenceSourceSBOM)
		}
	}
	var err error
	if r.lists.Allow, err = parseLicences(p.Allow); err != nil {
		return nil, fmt.Errorf("licence.allow: %w", err)
	}
	if r.lists.Deny, err = parseLicences(p.Deny); err != nil {
		return nil, fmt.Errorf("licence.deny: %w", err)
	}
	for i, x := range p.Exceptions {
		grants, err := parseLicences(x.Licences)
		if err != nil {
			return nil, fmt.Errorf("licence.exceptions[%d].licences: %w", i, err)
		}
		r.exceptions = append(r.exceptions, licenceException{packages: x.Packages, grants: grants, reason: x.Reason})
	}
	return r, nil
}

func parseLicences(ss []string) ([]licence.Licence, error) {
	out := make([]licence.Licence, 0, len(ss))
	for _, s := range ss {
		l, err := licence.ParseLicence(s)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// Evaluate judges the version's declared licences, from its metadata or,
// when that states none, from the configured sources (declaration), and
// with sbom_components those of the components in its SBOMs.
func (r *licenceRule) Evaluate(ctx context.Context, in *Input) (Outcome, error) {
	x, exempt := r.exceptionsFor(in.Coordinates.Name)
	if exempt != "" {
		return Outcome{Verdict: Allow, Reason: exempt}, nil
	}
	licences, err := in.Licences(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("licence facts: %w", err)
	}
	d := LicenceDeclaration{Licences: licences}
	if in.Stage == StageMetadata || !r.pom && !r.sbom {
		// A listing never reads another source: that would cost a read or
		// a fetch for every version it lists.
		if d.none() && in.Stage != StageMetadata {
			if d.Unknown, err = r.unread(ctx, in); err != nil {
				return Outcome{}, err
			}
		}
		return r.outcome(in.Stage, r.judge(d, x), time.Time{}), nil
	}
	return r.evaluateSources(ctx, in, d, x)
}

// exceptionsFor returns what the exceptions for the package name allow, or
// in exempt the reason why the rule does not judge it at all.
func (r *licenceRule) exceptionsFor(name string) (x grants, exempt string) {
	for _, e := range r.exceptions {
		pat, ok := matchAny(e.packages, name)
		if !ok {
			continue
		}
		if len(e.grants) == 0 {
			return grants{}, "exempt by the licence exception for " + pat + reasonSuffix(e.reason)
		}
		x.licences = append(x.licences, e.grants...)
		x.reasons = append(x.reasons, e.reason)
	}
	return x, ""
}

// grants are what the exceptions for a package allow.
type grants struct {
	licences []licence.Licence
	reasons  []string
}

// finding is what the rule makes of one declaration: allowed or refused,
// or unknown when neither is set.
type finding struct {
	allowed, refused bool
	reason           string
	// pending says that the declaration is still to come (at a publish).
	pending bool
}

// judge judges one declaration. Its licences must all be allowed, or with
// Choice one of them. One that is not an SPDX expression is unknown: it
// never makes a refused declaration allowed, and it leaves an allowed one
// unknown unless there is a choice.
func (r *licenceRule) judge(d LicenceDeclaration, x grants) finding {
	read := licence.ReadDeclared(d.Licences)
	var invalid []string
	for _, l := range read.Invalid {
		invalid = append(invalid, fmt.Sprintf("%q is %v", l.Text, l.Err))
	}
	invalid = append(invalid, d.Unreadable...)
	what := describeDeclared(d.Licences) + d.from()
	if len(read.Exprs) > 0 {
		op := licence.OpAnd
		if d.Choice {
			op = licence.OpOr
		}
		j := r.lists.Judge(licence.Expr{Op: op, Args: read.Exprs}, x.licences)
		switch {
		case !j.Allowed:
			reason := fmt.Sprintf("%s refused: %s", what, strings.Join(j.Why, ", "))
			if d.Choice && len(invalid) > 0 {
				reason += "; the other choice is unknown (" + strings.Join(invalid, "; ") + ")"
			}
			return finding{refused: true, reason: reason}
		case len(invalid) == 0 || d.Choice:
			return finding{allowed: true, reason: fmt.Sprintf("%s allowed under %s%s", what, strings.Join(j.Why, ", "), grantNote(x.reasons))}
		}
	}
	switch {
	case len(invalid) > 0:
		return finding{reason: strings.Join(invalid, "; ") + d.from()}
	case d.Unknown != "":
		return finding{reason: d.Unknown, pending: d.Pending}
	}
	return finding{reason: "no licence declared", pending: d.Pending}
}

// outcome is the rule's outcome for f at stage. A non-zero until is when
// the facts behind it may have changed.
func (r *licenceRule) outcome(stage Stage, f finding, until time.Time) Outcome {
	var out Outcome
	switch {
	case f.refused:
		out = Outcome{Verdict: Deny, Reason: f.reason}
	case f.allowed:
		out = Outcome{Verdict: Allow, Reason: f.reason}
	case f.pending && stage == StagePublish && r.onUnknown == config.OnUnknownDeny:
		out = Outcome{Verdict: Allow, Reason: "licence not known yet (" + f.reason + "); published, and refused by on_unknown: deny when downloaded until it is"}
	default:
		out = r.unknown(stage, f.reason)
	}
	out.ValidUntil = until
	return out
}

// unknown is the outcome for a licence the rule cannot tell.
func (r *licenceRule) unknown(stage Stage, why string) Outcome {
	what := "licence unknown (" + why + ")"
	switch {
	case stage == StageMetadata && r.onUnknown == config.OnUnknownDeny:
		return Outcome{Verdict: Allow, Reason: what + "; listed, and refused by on_unknown: deny when downloaded"}
	case r.onUnknown == config.OnUnknownDeny:
		return Outcome{Verdict: Deny, Reason: what + "; refused by on_unknown: deny"}
	case r.onUnknown == config.OnUnknownAllow:
		return Outcome{Verdict: Allow, Reason: what + "; allowed by on_unknown: allow"}
	}
	return Outcome{Verdict: Allow, Reason: "warning: " + what + "; allowed by on_unknown: warn"}
}

// StateToken is empty: the answer depends only on the version's licences
// and the rule's configuration, which the rule set hash covers. SBOMs
// and parent POMs, which may arrive at any time, bound the outcome instead
// (licenceFactsTTL).
func (*licenceRule) StateToken(context.Context, coord.Coordinates) (string, error) { return "", nil }

func matchAny(patterns []string, name string) (string, bool) {
	for _, p := range patterns {
		if config.MatchPathPattern(p, name) {
			return p, true
		}
	}
	return "", false
}

func reasonSuffix(reason string) string {
	if reason == "" {
		return ""
	}
	return " (" + reason + ")"
}

// grantNote names the reasons of the exceptions whose licences applied.
func grantNote(reasons []string) string {
	var out []string
	for _, r := range reasons {
		if r != "" {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return " (exception: " + strings.Join(out, "; ") + ")"
}

// describeDeclared names the declared licences for a reason:
// licence "MIT OR ISC", or licences "MIT", "ISC".
func describeDeclared(declared []string) string {
	q := make([]string, len(declared))
	for i, d := range declared {
		q[i] = fmt.Sprintf("%q", d)
	}
	if len(q) == 1 {
		return "licence " + q[0]
	}
	return "licences " + strings.Join(q, ", ")
}

// LicenceGate is a licence rule as the licence report asks it (ADR 0089).
type LicenceGate struct{ rule *licenceRule }

// noSBOMs stands for the stored SBOMs, which a LicenceGate does not read.
type noSBOMs struct{}

func (noSBOMs) SBOMLicences(context.Context, coord.Coordinates, string) ([]SBOMLicenceFacts, error) {
	return nil, nil
}

// NewLicenceGate returns the gate of the licence rule cfg.
func NewLicenceGate(cfg config.Rule) (LicenceGate, error) {
	r, err := newLicenceRule(cfg, RuleDeps{sboms: noSBOMs{}})
	if err != nil {
		return LicenceGate{}, err
	}
	return LicenceGate{rule: r.(*licenceRule)}, nil
}

// Outcomes of LicenceGate.Judge.
const (
	LicenceAllowed = "allowed"
	LicenceRefused = "refused"
	// LicenceUndecided is for a version the rule judges by its SBOMs.
	LicenceUndecided = "undecided"
)

// Judge says what the rule makes of a download of a version of the package
// name with the declared licences: LicenceAllowed, also with a warning,
// LicenceRefused, or LicenceUndecided when the SBOMs stored for the version
// decide. With no name it answers for a package none of the rule's
// exceptions names.
func (g LicenceGate) Judge(name string, declared []string) string {
	r, x := g.rule, grants{}
	if name != "" {
		var exempt string
		if x, exempt = r.exceptionsFor(name); exempt != "" {
			return LicenceAllowed
		}
	}
	f := r.judge(LicenceDeclaration{Licences: declared}, x)
	switch {
	case !f.refused && r.sbom && (len(declared) == 0 || r.components):
		return LicenceUndecided
	case r.outcome(StageArtifact, f, time.Time{}).Verdict != Allow:
		return LicenceRefused
	}
	return LicenceAllowed
}

// Exceptions reports whether the rule treats some packages differently.
func (g LicenceGate) Exceptions() bool { return len(g.rule.exceptions) > 0 }

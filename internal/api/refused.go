package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/session"
)

// This file is the view of refused versions (ADR 0105): the refusals of the
// audit log added up by version, and for one of them what policy says of it
// now and which approval or waiver would let it through.

// refusedWindow is how far back a RefusedQuery without Since looks, and
// refusedTimeout bounds its query.
const (
	refusedWindow  = 7 * 24 * time.Hour
	refusedTimeout = 15 * time.Second
)

// ErrRefusalNotFound is wrapped by the error for a refusal that does not
// exist, or that the caller may not read.
var ErrRefusalNotFound = errors.New("there is no such refusal")

// What refused a version (RefusedVersion.Cause).
const (
	// RefusedByRule: a rule of policy.rules judged it.
	RefusedByRule = "rule"
	// RefusedByError: a rule could not decide and on_error is fail-closed.
	RefusedByError = "error"
	// RefusedHeldName: the name is one for the held names queue (ADR 0032).
	RefusedHeldName = "held_name"
	// RefusedBuiltIn: a check of stowhouse's own that no approval bypasses.
	RefusedBuiltIn = "built_in"
)

// RefusedQuery selects a page of refused versions.
type RefusedQuery struct {
	// Repo, Package and Rule filter. Names that the upstream patterns of a
	// proxy refuse are returned only to a Rule that asks for them. A caller without a global role must
	// name a repository it maintains, as for the audit log.
	Repo, Package, Rule string
	// Since is the start of the window; zero is a week ago.
	Since time.Time
	// Listings also returns versions no client is known to have asked for
	// (meta.RefusedFilter).
	Listings bool
	// After is the cursor of the previous page (its Next), or "".
	After string
	// Limit is the page size; 0 means DefaultPageLimit.
	Limit int
}

// RefusedVersion is a refused version and what refused it last.
type RefusedVersion struct {
	meta.RefusedVersion
	Cause string
}

// RefusedPage is a page of refused versions, the last refused first.
type RefusedPage struct {
	Versions []RefusedVersion
	// Since is the start of the window counted: the query's, or the time
	// of the oldest event read when Truncated.
	Since time.Time
	// Truncated is whether older events of the window were not read
	// (meta.MaxRefusedScan).
	Truncated bool
	// Next is the cursor of the next page, or "" on the last page.
	Next string
}

// RefusedVersions returns a page of the versions clients were refused, to
// whom may read the audit log they are in.
func (s *Service) RefusedVersions(ctx context.Context, id session.Identity, q RefusedQuery) (RefusedPage, error) {
	if err := authorizeAudit(id, q.Repo); err != nil {
		return RefusedPage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return RefusedPage{}, err
	}
	f := meta.RefusedFilter{Repo: q.Repo, Name: q.Package, Rule: q.Rule, Since: q.Since, Listings: q.Listings, Limit: limit + 1}
	if q.Rule == "" {
		// Whoever may read a proxy can ask it for any number of names that
		// its patterns leave out, and nothing here is to be done about them.
		f.ExceptRule = config.RuleUpstreamPatterns
	}
	if f.Since.IsZero() {
		f.Since = time.Now().Add(-refusedWindow)
	}
	if q.After != "" {
		top, before, _ := strings.Cut(q.After, ".")
		var err1, err2 error
		f.Top, err1 = strconv.ParseInt(top, 10, 64)
		f.Before, err2 = strconv.ParseInt(before, 10, 64)
		if err1 != nil || err2 != nil || f.Before <= 0 || f.Top < f.Before {
			return RefusedPage{}, &InvalidError{Field: "after", Msg: "must be the next_after of a previous page"}
		}
	}
	types, err := s.ruleTypes(ctx)
	if err != nil {
		return RefusedPage{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, refusedTimeout)
	defer cancel()
	found, err := s.store.ListRefused(ctx, f)
	if err != nil {
		return RefusedPage{}, fmt.Errorf("api: refused versions: %w", err)
	}
	page := RefusedPage{Versions: []RefusedVersion{}, Since: f.Since}
	if !found.ReadFrom.IsZero() {
		page.Since, page.Truncated = found.ReadFrom, true
	}
	if len(found.Versions) > limit {
		found.Versions = found.Versions[:limit]
		page.Next = fmt.Sprintf("%d.%d", found.Top, found.Versions[limit-1].Last.ID)
	}
	for _, v := range found.Versions {
		cause := refusedCause(v.Last, types)
		v.Last = visibleEvent(id, v.Last)
		page.Versions = append(page.Versions, RefusedVersion{v, cause})
	}
	return page, nil
}

// ruleTypes returns the type of every rule by name.
func (s *Service) ruleTypes(ctx context.Context) (map[string]string, error) {
	rules, err := s.admin.ListRuleConfigs(ctx)
	if err != nil {
		return nil, err
	}
	types := make(map[string]string, len(rules))
	for _, r := range rules {
		types[r.Name] = r.Config.Type
	}
	return types, nil
}

// refusedCause returns what kind of refusal e, not yet redacted, is.
func refusedCause(e meta.AuditEvent, types map[string]string) string {
	switch {
	case e.Rule == "" || config.IsBuiltInRuleName(e.Rule):
		return RefusedBuiltIn
	case policy.FailedClosed(e.Rule, e.Reason):
		return RefusedByError
	case policy.HeldName(types[e.Rule], policy.Verdict(e.Decision), e.Reason):
		return RefusedHeldName
	}
	return RefusedByRule
}

// Evaluator says what a repository's policy would answer a download of a
// version now, asking no upstream and recording nothing (ADR 0091). id may
// read the repository.
type Evaluator interface {
	EvaluateVersion(ctx context.Context, id session.Identity, repo string, c coord.Coordinates) (CurrentVerdict, error)
}

// ErrEvaluatorBusy is wrapped by the error of an Evaluator with too much to
// do.
var ErrEvaluatorBusy = errors.New("too many evaluations at once; retry later")

// Values of CurrentVerdict.Outcome the API acts on; the evaluation
// (package evaluate) has more, for a version it cannot judge.
const (
	verdictAllowed = "allowed"
	verdictRefused = "refused"
	verdictUnknown = "unknown"
)

// CurrentVerdict is what an Evaluator answers.
type CurrentVerdict struct {
	Outcome string
	Rule    string
	Reason  string
	// Refusing are the enforced rules that refuse the version, in
	// evaluation order. Others may when Outcome is unknown.
	Refusing []RefusingRule
	// Missing names the facts an unknown outcome lacks.
	Missing []string
}

// RefusingRule is a rule that refuses a version.
type RefusingRule struct {
	Name, Type string
	Verdict    policy.Verdict
	Reason     string
	// Failed is whether it could not decide, so that on_error refused.
	Failed bool
	// Advisories are policy.RuleResult.Advisories.
	Advisories []policy.RefusedAdvisory
}

// SetEvaluator sets what Refusal asks. Without one it does not know what
// policy says now. It must be called before the Service is used.
func (s *Service) SetEvaluator(e Evaluator) { s.evaluator = e }

// Kinds of Proposal.
const (
	ProposalApproval = "approval"
	ProposalWaiver   = "waiver"
)

// Proposal is an approval or waiver that would let a refused version
// through, short of what only a person can give: the reason and the expiry.
type Proposal struct {
	Kind string
	// Approval has the repository, ecosystem, package, the one version, and
	// the rules or the advisory. Its KnownExploited says that a waiver
	// without that acceptance would not hold.
	Approval config.Approval
}

// Refusal is one recorded refusal and what could be done about it.
type Refusal struct {
	Event meta.AuditEvent
	Cause string
	// Now is what policy says of the version now.
	Now CurrentVerdict
	// Proposals are what would let it through, the narrowest first. Empty
	// when nothing is needed or would help; Note says which.
	Proposals []Proposal
	Note      string
	// HeldName is whether the held names queue decides on the version.
	HeldName bool
}

// Refusal returns the refusal recorded as the audit event eventID, evaluated
// again. A caller that may not read the event is told there is none.
func (s *Service) Refusal(ctx context.Context, id session.Identity, eventID int64) (Refusal, error) {
	if err := authorizeSome(id); err != nil {
		return Refusal{}, err
	}
	missing := fmt.Errorf("api: %w", ErrRefusalNotFound)
	if eventID <= 0 {
		return Refusal{}, missing
	}
	es, err := s.store.ListAudit(ctx, meta.AuditFilter{AfterID: eventID - 1, Limit: 1})
	if err != nil {
		return Refusal{}, fmt.Errorf("api: refusal: %w", err)
	}
	if len(es) == 0 || es[0].ID != eventID || es[0].Action != meta.ActionDecision || authorizeAudit(id, es[0].Repo) != nil {
		return Refusal{}, missing
	}
	e := es[0]
	if v := policy.Verdict(e.Decision); v != policy.Deny && v != policy.Hold {
		return Refusal{}, missing
	}
	types, err := s.ruleTypes(ctx)
	if err != nil {
		return Refusal{}, err
	}
	out := Refusal{Cause: refusedCause(e, types), Now: CurrentVerdict{Outcome: verdictUnknown, Reason: "this server cannot evaluate"}}
	if s.evaluator != nil {
		if out.Now, err = s.evaluator.EvaluateVersion(ctx, id, e.Repo, e.Coordinates); err != nil {
			return Refusal{}, err
		}
	}
	out.Proposals, out.Note = propose(e, out.Cause, out.Now, types)
	out.HeldName = out.Note == noteHeldName
	// Principal and client are the audit log's to show.
	e.Principal, e.ClientIP, e.OwnerUserID = "", "", 0
	e.AgentRun, e.AgentName, e.RunID = 0, "", ""
	out.Event = visibleEvent(id, e)
	return out, nil
}

const (
	noteAllowed  = "Policy allows this version now: nothing is needed."
	noteContent  = "Policy allows this version, but the refusal came from a check of the content itself, which only a download repeats and no approval bypasses."
	noteBuiltIn  = "One of stowhouse's own checks refuses this version. No approval bypasses it."
	noteHeldName = "The name is held as a possible typosquat. Decide on it in the held names queue."
	noteFailed   = "A rule could not decide and refused to be safe. An approval would hide the error: fix its cause, and the rule decides again."
	noteStale    = "The rules no longer refuse this version. The refusal is a cached decision and ends with it."
	noteNoName   = "The refusal is not of one version, so there is none to approve."
	noteGone     = "The rule that refused this version is not configured any more."
	noteUnsure   = "Whether this is enough is not certain: policy could not be asked again about everything it needs, and another rule may refuse the version too."
)

// propose returns what would let the version of the refusal e through, given
// what policy says now, and what a person should know about it. An approval
// must name every rule that refuses, so they are all in it; it always names
// the exact version, the narrowest scope there is.
func propose(e meta.AuditEvent, cause string, now CurrentVerdict, types map[string]string) ([]Proposal, string) {
	c := e.Coordinates
	refusing, note := now.Refusing, ""
	switch {
	case now.Outcome == verdictAllowed && cause == RefusedBuiltIn && e.Rule != config.RuleUpstreamPatterns:
		return nil, noteContent
	case now.Outcome == verdictAllowed:
		return nil, noteAllowed
	case cause == RefusedBuiltIn:
		return nil, noteBuiltIn
	case now.Outcome == verdictRefused && config.IsBuiltInRuleName(now.Rule):
		return nil, noteBuiltIn
	case now.Outcome == verdictRefused && len(refusing) == 0:
		return nil, noteStale
	case now.Outcome != verdictRefused:
		note = noteUnsure
		if len(refusing) > 0 {
			break
		}
		// Nothing current to go by: the rule that was recorded.
		switch {
		case cause == RefusedHeldName:
			return nil, noteHeldName
		case cause == RefusedByError:
			return nil, noteFailed
		case types[e.Rule] == "":
			return nil, noteGone
		}
		refusing = []RefusingRule{{Name: e.Rule, Type: types[e.Rule], Verdict: policy.Verdict(e.Decision), Reason: e.Reason}}
	}
	for _, r := range refusing {
		if policy.HeldName(r.Type, r.Verdict, r.Reason) {
			return nil, noteHeldName
		}
	}
	if slices.ContainsFunc(refusing, func(r RefusingRule) bool { return r.Failed }) {
		return nil, noteFailed
	}
	if c.Name == "" || c.Version == "" {
		return nil, noteNoName
	}
	base := config.Approval{Repository: e.Repo, Ecosystem: c.Ecosystem, Package: c.Name, Versions: []string{c.Version}}
	if strings.ContainsAny(c.Name, `*?[\`) || config.ValidatePathPattern(c.Name) != nil {
		return nil, "The package's name cannot be written as the pattern an approval needs."
	}
	var out []Proposal
	if adv, ok := oneAdvisory(refusing); ok {
		w := base
		w.Advisory, w.KnownExploited = adv.ID, adv.KnownExploited
		out = append(out, Proposal{ProposalWaiver, w})
	}
	a := base
	for _, r := range refusing {
		a.Rules = append(a.Rules, r.Name)
	}
	return append(out, Proposal{ProposalApproval, a}), note
}

// oneAdvisory returns the one advisory that every rule of rs refuses for:
// with it waived, none would.
func oneAdvisory(rs []RefusingRule) (policy.RefusedAdvisory, bool) {
	var one policy.RefusedAdvisory
	for i, r := range rs {
		if !policy.Waivable(r.Type) || len(r.Advisories) != 1 || i > 0 && !strings.EqualFold(r.Advisories[0].ID, one.ID) {
			return policy.RefusedAdvisory{}, false
		}
		one.ID = r.Advisories[0].ID
		one.KnownExploited = one.KnownExploited || r.Advisories[0].KnownExploited
	}
	return one, len(rs) > 0
}

// refusedVersionJSON is a refused version.
type refusedVersionJSON struct {
	// ID is the audit event of the last refusal, and the name of the
	// version's detail.
	ID         int64    `json:"id"`
	Repository string   `json:"repository"`
	Ecosystem  string   `json:"ecosystem"`
	Package    string   `json:"package"`
	Version    string   `json:"version"`
	Cause      string   `json:"cause"`
	Decision   string   `json:"decision"`
	Rule       string   `json:"rule"`
	Reason     string   `json:"reason"`
	Rules      []string `json:"rules"`
	// Requests, Listings and Unrecorded count the refusals by what was
	// asked for.
	Requests       int64     `json:"requests"`
	Listings       int64     `json:"listings"`
	Unrecorded     int64     `json:"unrecorded"`
	FirstRefusedAt time.Time `json:"first_refused_at"`
	LastRefusedAt  time.Time `json:"last_refused_at"`
}

// proposalJSON is the body of POST /api/v1/approvals, without the reason
// and the expiry.
type proposalJSON struct {
	Kind           string   `json:"kind"`
	Repository     string   `json:"repository"`
	Ecosystem      string   `json:"ecosystem"`
	Package        string   `json:"package"`
	Versions       []string `json:"versions"`
	Rules          []string `json:"rules,omitempty"`
	Advisory       string   `json:"advisory,omitempty"`
	KnownExploited bool     `json:"known_exploited,omitempty"`
}

type currentVerdictJSON struct {
	Outcome string   `json:"outcome"`
	Rule    string   `json:"rule,omitempty"`
	Reason  string   `json:"reason"`
	Rules   []string `json:"rules"`
	Missing []string `json:"missing,omitempty"`
}

type refusalJSON struct {
	ID         int64              `json:"id"`
	Repository string             `json:"repository"`
	Ecosystem  string             `json:"ecosystem"`
	Package    string             `json:"package"`
	Version    string             `json:"version"`
	Cause      string             `json:"cause"`
	Decision   string             `json:"decision"`
	Rule       string             `json:"rule"`
	Reason     string             `json:"reason"`
	Asked      string             `json:"asked,omitempty"`
	RefusedAt  time.Time          `json:"refused_at"`
	Now        currentVerdictJSON `json:"now"`
	Proposals  []proposalJSON     `json:"proposals"`
	Note       string             `json:"note,omitempty"`
	HeldName   bool               `json:"held_name,omitempty"`
}

// listRefused answers GET /api/v1/refused: a page of refused versions, the
// last refused first (repo, package, rule, since, listings, after, limit).
func (h *Handler) listRefused(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	q := r.URL.Query()
	rq := RefusedQuery{Repo: q.Get("repo"), Package: q.Get("package"), Rule: q.Get("rule"), After: q.Get("after"), Limit: limit}
	if err == nil {
		rq.Since, err = ParseAuditTime("since", q.Get("since"))
	}
	if v := q.Get("listings"); err == nil && v != "" {
		if rq.Listings, err = strconv.ParseBool(v); err != nil {
			err = &InvalidError{Field: "listings", Msg: "must be true or false"}
		}
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.RefusedVersions(r.Context(), id, rq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Versions  []refusedVersionJSON `json:"versions"`
		Since     time.Time            `json:"since"`
		Truncated bool                 `json:"truncated"`
		NextAfter string               `json:"next_after,omitempty"`
	}{make([]refusedVersionJSON, len(page.Versions)), page.Since.UTC(), page.Truncated, page.Next}
	for i, v := range page.Versions {
		c := v.Coordinates
		out.Versions[i] = refusedVersionJSON{ID: v.Last.ID, Repository: v.Repo, Ecosystem: c.Ecosystem, Package: c.Name, Version: c.Version,
			Cause: v.Cause, Decision: v.Last.Decision, Rule: v.Last.Rule, Reason: v.Last.Reason, Rules: v.Rules,
			Requests: v.Asked, Listings: v.Listed, Unrecorded: v.Unrecorded, FirstRefusedAt: v.First, LastRefusedAt: v.Last.Time}
	}
	writeJSON(w, http.StatusOK, out)
}

// getRefused answers GET /api/v1/refused/{id}.
func (h *Handler) getRefused(w http.ResponseWriter, r *http.Request, id session.Identity) {
	x, err := h.svc.Refusal(r.Context(), id, changeID(r))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	e, c := x.Event, x.Event.Coordinates
	out := refusalJSON{ID: e.ID, Repository: e.Repo, Ecosystem: c.Ecosystem, Package: c.Name, Version: c.Version, Cause: x.Cause,
		Decision: e.Decision, Rule: e.Rule, Reason: e.Reason, Asked: e.Asked, RefusedAt: e.Time, Note: x.Note, HeldName: x.HeldName, Proposals: []proposalJSON{},
		Now: currentVerdictJSON{Outcome: x.Now.Outcome, Rule: x.Now.Rule, Reason: x.Now.Reason, Rules: []string{}, Missing: x.Now.Missing}}
	for _, r := range x.Now.Refusing {
		out.Now.Rules = append(out.Now.Rules, r.Name)
	}
	for _, p := range x.Proposals {
		a := p.Approval
		out.Proposals = append(out.Proposals, proposalJSON{p.Kind, a.Repository, a.Ecosystem, a.Package, a.Versions, a.Rules, a.Advisory, a.KnownExploited})
	}
	writeJSON(w, http.StatusOK, out)
}

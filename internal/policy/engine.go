package policy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// DefaultFeedStateTTL is how long the osv-malicious rule reuses an OSV feed
// state it read from the store when Options.FeedStateTTL is zero. It bounds
// how long after another replica stores new advisories this replica keeps
// answering from the decision cache built on the old ones.
const DefaultFeedStateTTL = 30 * time.Second

// DefaultConcurrency is how many cache misses EvaluateMany evaluates at once
// when Options.Concurrency is zero. A miss can read the OSV records from the
// metadata store, so this stays well under the store's default pool size.
const DefaultConcurrency = 8

// hashVersion is mixed into every rule set hash. Bump it when rule semantics
// change in a way that must invalidate cached decisions. v3 hashes each
// rule's canonical parameter JSON and may key decisions by stage (ADR
// 0024).
const hashVersion = "stowhouse-policy-v3"

// Store is the part of the metadata store the Engine uses. meta.Store
// satisfies it.
type Store interface {
	meta.Decisions
	meta.Malicious
	meta.FirstSeen
}

// Options configure an Engine.
type Options struct {
	// Repo is the repository name. It is part of the rule set hash,
	// because the version facts rules see come from the repository's
	// upstream, and it labels Observer events. Required.
	Repo string
	// Rules are the repository's rules in evaluation order
	// (config.Config.RulesFor), which must have passed config.Validate.
	// Empty means every version is allowed.
	Rules []config.Rule
	// DecisionCacheTTL is policy.decision_cache_ttl. Zero disables the
	// decision cache.
	DecisionCacheTTL time.Duration
	// Store holds the decision cache and the OSV data. Required.
	Store Store
	// Facts gives rules the stored facts about artifacts (attestations,
	// SBOMs, scans). Nil means none: a rule that asks fails with
	// ErrNoFacts and its on_error decides.
	Facts Facts
	// SBOMs gives licence rules what the stored SBOMs say about licences
	// (ADR 0090). Nil means none: New refuses a licence rule with
	// config.LicenceSourceSBOM.
	SBOMs SBOMLicences
	// Claims lists the names hosted repositories have claimed, for
	// dependency-confusion rules with hosted_claims (ADR 0032). Nil means
	// none: New refuses such a rule.
	Claims ClaimSource
	// Reviews is the approval queue of held names, for
	// dependency-confusion rules that hold possible typosquats (ADR 0032,
	// as amended). Nil means none: holds wait for allow_similar.
	Reviews ReviewSource
	// Approvals lets approved versions past the rules an approval names
	// (ADR 0024, as amended). Nil means none.
	Approvals ApprovalSource
	// Now is the clock for rule evaluation and cache expiry. Nil means
	// time.Now.
	Now func() time.Time
	// Observer receives per-rule results and every evaluation. Nil means
	// NopObserver.
	Observer Observer
	// FeedStateTTL is how long a read OSV feed state is reused; see
	// DefaultFeedStateTTL, used when it is zero.
	FeedStateTTL time.Duration
	// Concurrency bounds the cache misses one EvaluateMany call evaluates
	// in parallel. Zero means DefaultConcurrency.
	Concurrency int
	// DockerHub says the repository is an oci proxy of Docker Hub
	// (config.Repository.DockerHubProxy), where the image a client asks
	// for as "<name>" is judged as "library/<name>": its
	// dependency-confusion rules then compare such a name with the
	// internal names in both forms (ADR 0041, as amended). On any other
	// repository "library/<name>" is a name like any other. It is part
	// of the engine's rule set hash.
	DockerHub bool
	// DryRun puts the whole repository in dry-run mode
	// (config.Config.DryRunFor): every rule is evaluated as if its own
	// dry_run were set, so outcomes, including fail-closed errors, are
	// reported as would-refuse findings and nothing is refused. It is part
	// of the rule set hash, so toggling it misses every cached decision.
	DryRun bool
}

type boundRule struct {
	cfg  config.Rule
	impl Rule
	typ  RuleType
	// scope is what cfg's stages and packages leave the rule.
	scope scope
	// stageKeyed and licenceDocs say that the rule is why Engine's fields
	// of these names are set, for the packages it covers.
	stageKeyed, licenceDocs bool
}

// appliesAt reports whether the rule is evaluated at s, on the packages its
// scope covers: its type is judged there and its stages do not leave s out.
func (r boundRule) appliesAt(s Stage) bool { return r.typ.appliesAt(s) && r.scope.at(s) }

// Engine evaluates one repository's rules. It implements Evaluate for the
// repository's format handler and is safe for concurrent use.
type Engine struct {
	repo        string
	rules       []boundRule
	ttl         time.Duration
	store       meta.Decisions
	firstSeen   meta.FirstSeen
	facts       Facts
	now         func() time.Time
	obs         Observer
	ruleSetHash string
	concurrency int
	// dryRun is Options.DryRun; every rule in rules then has DryRun set.
	dryRun bool
	// uploadRules are the rules EvaluateUpload applies (RuleType.Uploads).
	uploadRules []boundRule
	// byStage holds, per stage, the rules evaluated at it.
	byStage map[Stage][]boundRule
	// stageKeyed is set when some rule is not RuleType.StageInvariant:
	// metadata and artifact decisions are then cached under different
	// keys.
	stageKeyed bool
	// licenceDocs is set when a licence rule reads licence sources: the
	// document that states a version's licence is then decided apart from
	// its other files.
	licenceDocs bool
	// approvals is Options.Approvals, or nil.
	approvals ApprovalSource
	// claims is the claim cache the rules share, or nil without
	// Options.Claims.
	claims    *claimCache
	closeOnce sync.Once
}

// New checks o and builds the Engine.
func New(o Options) (*Engine, error) {
	if o.Repo == "" {
		return nil, errors.New("policy: Options.Repo is required")
	}
	if o.Store == nil {
		return nil, errors.New("policy: Options.Store is required")
	}
	if o.DecisionCacheTTL < 0 {
		return nil, errors.New("policy: negative decision cache TTL")
	}
	if o.Concurrency < 0 {
		return nil, errors.New("policy: negative concurrency")
	}
	ttl := o.FeedStateTTL
	if ttl <= 0 {
		ttl = DefaultFeedStateTTL
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	o.Facts = nilIfTypedNil(o.Facts)
	deps := RuleDeps{Repo: o.Repo, Store: o.Store, Facts: o.Facts, Now: now, feeds: newFeedCache("OSV", o.Store.GetFeedState, ttl, now), DockerHub: o.DockerHub}
	if v, ok := o.Store.(VulnerabilityStore); ok {
		deps.advisories = newAdvisoryCache(v, ttl, now)
	}
	if x, ok := o.Store.(ExploitStore); ok {
		deps.Exploits = NewExploitSource(x, ttl, now)
		if deps.advisories != nil {
			deps.advisories.exploits = deps.Exploits
		}
	}
	if o.Claims != nil {
		deps.claims = newClaimCache(o.Claims, now)
	}
	deps.reviews, deps.sboms = o.Reviews, o.SBOMs
	rules := make([]boundRule, 0, len(o.Rules))
	built := false
	defer func() {
		if !built {
			// A rule that failed after others were built: release
			// theirs (a wasm rule's instance pool).
			closeRules(rules)
		}
	}()
	for _, rc := range o.Rules {
		if rc.OnError != config.FailOpen && rc.OnError != config.FailClosed {
			return nil, fmt.Errorf("policy: rule %q: on_error %q is neither %s nor %s", rc.Name, rc.OnError, config.FailOpen, config.FailClosed)
		}
		t, ok := lookupRule(rc.Type)
		if !ok {
			return nil, fmt.Errorf("policy: rule %q: unknown type %q", rc.Name, rc.Type)
		}
		if t.NeedsFacts && o.Facts == nil {
			return nil, fmt.Errorf("policy: rule %q: type %s needs stored facts (attestations, SBOMs, scans), which this server does not provide", rc.Name, rc.Type)
		}
		// The engine keeps a private copy of the parameter block, so the
		// rule set hash and the rule's behaviour come from one snapshot
		// even if the caller's block changes afterwards.
		rc, err := config.CloneRule(rc)
		if err != nil {
			return nil, fmt.Errorf("policy: rule %q: %w", rc.Name, err)
		}
		impl, err := t.New(rc, deps)
		if err != nil {
			return nil, fmt.Errorf("policy: rule %q: %w", rc.Name, err)
		}
		rules = append(rules, boundRule{cfg: rc, impl: impl, typ: t, scope: newScope(rc, o.DockerHub)})
	}
	built = true
	e := newEngine(o, rules, now)
	e.claims = deps.claims
	return e, nil
}

// Close releases what the engine's rules hold beyond memory (a wasm rule's
// share of its instance pool). Call it when the engine is replaced or its
// repository removed; evaluations still running finish, and the engine
// still answers afterwards, at the cost of fresh plugin instances. Close
// is idempotent.
func (e *Engine) Close() {
	e.closeOnce.Do(func() { closeRules(e.rules) })
}

// closeRules closes the rules that implement io.Closer.
func closeRules(rules []boundRule) {
	for _, r := range rules {
		if c, ok := r.impl.(io.Closer); ok {
			_ = c.Close()
		}
	}
}

func newEngine(o Options, rules []boundRule, now func() time.Time) *Engine {
	obs := o.Observer
	if obs == nil {
		obs = NopObserver{}
	}
	if o.DryRun {
		forced := make([]boundRule, len(rules))
		for i, r := range rules {
			r.cfg.DryRun = true
			forced[i] = r
		}
		rules = forced
	}
	cfgs := make([]config.Rule, len(rules))
	var upload []boundRule
	byStage := map[Stage][]boundRule{}
	stageKeyed, licenceDocs := false, false
	for i := range rules {
		r := &rules[i]
		cfgs[i] = r.cfg
		// Only a rule judged at the metadata or the artifact stage can make
		// those two stages' decisions differ.
		r.stageKeyed = !r.stageInvariant() && (r.appliesAt(StageMetadata) || r.appliesAt(StageArtifact))
		if lr, ok := r.impl.(*licenceRule); ok && (lr.pom || lr.sbom) {
			r.licenceDocs = r.scope.at(StageArtifact)
		}
		stageKeyed, licenceDocs = stageKeyed || r.stageKeyed, licenceDocs || r.licenceDocs
		if r.typ.Uploads && r.scope.at(StageArtifact) {
			upload = append(upload, *r)
		}
		for _, s := range []Stage{StageMetadata, StageArtifact, StagePublish, StagePromote} {
			if r.appliesAt(s) {
				byStage[s] = append(byStage[s], *r)
			}
		}
	}
	conc := o.Concurrency
	if conc <= 0 {
		conc = DefaultConcurrency
	}
	return &Engine{
		repo:        o.Repo,
		rules:       rules,
		ttl:         o.DecisionCacheTTL,
		store:       o.Store,
		firstSeen:   o.Store,
		facts:       nilIfTypedNil(o.Facts),
		now:         now,
		obs:         obs,
		ruleSetHash: engineHash(RuleSetHash(o.Repo, o.DryRun, cfgs), o.DockerHub),
		concurrency: conc,
		dryRun:      o.DryRun,
		uploadRules: upload,
		byStage:     byStage,
		stageKeyed:  stageKeyed,
		licenceDocs: licenceDocs,
		approvals:   o.Approvals,
	}
}

// keyedByStage is Engine.stageKeyed for c alone. A rule that does not cover
// c has no part in it, so that its facts are not read for a package it does
// not judge.
func (e *Engine) keyedByStage(c coord.Coordinates) bool {
	return e.stageKeyed && slices.ContainsFunc(e.rules, func(r boundRule) bool { return r.stageKeyed && r.scope.covers(c) })
}

// keyedByLicenceDoc is Engine.licenceDocs for c alone.
func (e *Engine) keyedByLicenceDoc(c coord.Coordinates) bool {
	return e.licenceDocs && slices.ContainsFunc(e.rules, func(r boundRule) bool { return r.licenceDocs && r.scope.covers(c) })
}

// RuleSetHash returns the hex SHA-256 digest identifying a repository's rule
// configuration: the repository name, whether the repository is in dry-run
// mode (repoDryRun) and, in order, each rule's name, type, on_error, dry_run
// parameters (config.RuleParamsJSON: min_age, stages, packages and the
// parameter block, as canonical JSON). Any change to any of them, or to
// their order, changes the hash. A rule whose parameters cannot be encoded
// hashes the encoding error instead; New refuses such a rule.
func RuleSetHash(repo string, repoDryRun bool, rules []config.Rule) string {
	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	field(hashVersion)
	field(repo)
	field(strconv.FormatBool(repoDryRun))
	field(strconv.Itoa(len(rules)))
	for _, r := range rules {
		field(r.Name)
		field(r.Type)
		field(r.OnError)
		field(strconv.FormatBool(r.DryRun))
		params, err := config.RuleParamsJSON(r)
		if err != nil {
			field("!" + err.Error())
			continue
		}
		field(string(params))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// engineHash is an engine's rule set hash: the hash of its rules, and for
// a proxy of Docker Hub one that differs from it, because its
// dependency-confusion rules answer differently for the same
// configuration (Options.DockerHub). Decisions cached before the rules
// compared both forms of an official image's name are so not served by
// the engine that does.
func engineHash(rules string, dockerHub bool) string {
	if !dockerHub {
		return rules
	}
	sum := sha256.Sum256([]byte(rules + "\x00docker-hub"))
	return hex.EncodeToString(sum[:])
}

// RuleSetHash returns the engine's rule set hash (see the package function).
func (e *Engine) RuleSetHash() string { return e.ruleSetHash }

// JudgesMetadata reports whether any rule is evaluated on the versions a
// metadata document lists (EvaluateMany). Without one every version is
// allowed, and a handler with very many need not ask.
func (e *Engine) JudgesMetadata() bool { return len(e.byStage[StageMetadata]) > 0 }

// DryRun reports whether the repository is in dry-run mode (Options.DryRun):
// the engine never refuses, and format handlers mark would-refuse responses
// for the operator.
func (e *Engine) DryRun() bool { return e.dryRun }

// NeedsContent reports whether a rule of the repository judges the
// artifacts of ecosystem by their bytes (ContentRule). The format handler
// must then have the bytes stored, and hand over what is published beside
// them, before it asks for the decision that lets them be served.
func (e *Engine) NeedsContent(ecosystem string) bool {
	for _, r := range e.rules {
		if c, ok := r.impl.(ContentRule); ok && c.NeedsContent(ecosystem) {
			return true
		}
	}
	return false
}

// Evaluate decides whether the version c may be served: the artifact stage
// (StageArtifact). c must be valid and have a version. p supplies version
// facts for rules that need them (min-age); it is consulted only on a
// cache miss and may be nil if no rule needs it, in which case such a rule
// fails with ErrNoProvider and its on_error applies. When some rule is not
// stage-invariant, p is consulted once before the cache lookup instead, and
// the artifact digest it gives is part of the cache key, so a decision
// about one file of a version never answers for another (artifactKey).
//
// Evaluate returns an error only for invalid coordinates or when ctx ends
// during evaluation; rule failures become verdicts through on_error, and
// decision-cache failures are worked around and reported to the Observer.
//
// Under an inquiry (package inquiry) the verdict is the same, a cached
// decision included, but nothing is written or observed, and the Result
// has every rule's own part also when the verdict came from the cache.
func (e *Engine) Evaluate(ctx context.Context, c coord.Coordinates, p Provider) (Result, error) {
	start := time.Now()
	if err := CheckCoordinates(c); err != nil {
		return Result{}, err
	}
	now := e.now()
	q := inquiry.From(ctx)
	defer q.Judge(e.repo, c.String())()

	facts := &versionFacts{p: p}
	// One snapshot of the approvals answers for the cache key and for the
	// rules: a decision is never stored under a key made from another set.
	approvals := e.approvalsFor(c, now)
	var key string
	var cacheErr error
	if e.ttl > 0 {
		key, cacheErr = e.cacheKey(ctx, c, StageArtifact, approvals)
		if cacheErr == nil {
			key = e.artifactKey(ctx, c, key, facts)
		}
		if cacheErr == nil && key != "" {
			res, hit, err := e.lookup(ctx, c, key, now)
			if hit && q != nil {
				return e.inquireCached(ctx, q, res, facts, now, approvals)
			}
			if hit {
				e.obs.ObserveEvaluation(EvaluationEvent{Repo: e.repo, Result: res, Duration: time.Since(start)})
				capture(ctx, e.repo, res, facts)
				return res, nil
			}
			cacheErr = err
		}
	}

	res, cacheable, err := e.evaluate(ctx, c, facts, now, StageArtifact, approvals)
	if err != nil {
		return Result{}, err
	}
	if q != nil {
		q.Conclude(e.repo, !res.Refused(), res)
		return res, nil
	}
	if key != "" && cacheable {
		if err := e.remember(ctx, &res, key, now); err != nil {
			cacheErr = errors.Join(cacheErr, err)
		}
	}
	e.obs.ObserveEvaluation(EvaluationEvent{Repo: e.repo, Result: res, CacheErr: cacheErr, Duration: time.Since(start)})
	capture(ctx, e.repo, res, facts)
	return res, nil
}

// inquireCached answers an inquiry about a version the decision cache
// holds res for: a download is answered with res, so that is the verdict,
// and the rules are evaluated only to say what each makes of the version
// now. What they lack does not make res uncertain.
func (e *Engine) inquireCached(ctx context.Context, q *inquiry.Inquiry, res Result, f *versionFacts, now time.Time, approvals []Approval) (Result, error) {
	mark := q.Mark()
	fresh, _, err := e.evaluate(ctx, res.Coordinates, f, now, StageArtifact, approvals)
	if err != nil {
		return Result{}, err
	}
	res.Rules = fresh.Rules
	q.Conclude(e.repo, !res.Refused(), res)
	if !res.Refused() && (f.err != nil || len(q.Since(mark)) > 0) {
		// A handler may fail the request for facts it could not read,
		// which a download answered from the cache never asks for.
		q.Reach(e.repo)
	}
	return res, nil
}

// EvaluatePublish decides whether a hosted repository may store the
// version info describes, which a client is publishing (StagePublish).
// info.Coordinates must be valid; the version may be empty (a generic
// file). The rules see info as the version facts.
//
// A publish is judged once, never from or into the decision cache: the
// version does not exist yet, and a later read must not be served a
// publish-time answer. The Observer gets ObserveRule per rule evaluated and
// one ObserveEvaluation. Like Evaluate, it fails only for invalid
// coordinates or when ctx ends.
func (e *Engine) EvaluatePublish(ctx context.Context, info VersionInfo) (Result, error) {
	c := info.Coordinates
	if err := c.Validate(); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return e.evaluateOnce(ctx, c, &versionFacts{done: true, info: info}, StagePublish)
}

// EvaluatePromote decides whether the version c may be promoted into this
// repository (StagePromote). Only a generic file has no version. p supplies the version facts as for Evaluate.
// Like EvaluatePublish it never uses the decision cache: a promotion is a
// write, judged on the current state.
func (e *Engine) EvaluatePromote(ctx context.Context, c coord.Coordinates, p Provider) (Result, error) {
	check := CheckCoordinates
	if c.Ecosystem == config.FormatGeneric {
		check = coord.Coordinates.Validate
	}
	if err := check(c); err != nil {
		if !errors.Is(err, ErrInvalid) {
			err = fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		return Result{}, err
	}
	return e.evaluateOnce(ctx, c, &versionFacts{p: p}, StagePromote)
}

// evaluateOnce evaluates c at stage without the decision cache and reports
// the evaluation to the Observer.
func (e *Engine) evaluateOnce(ctx context.Context, c coord.Coordinates, f *versionFacts, stage Stage) (Result, error) {
	start := time.Now()
	now := e.now()
	in := &Input{Coordinates: c, Now: now, Stage: stage, facts: f, stored: e.facts, approvals: waiversAmong(e.approvalsFor(c, now)), engine: e}
	res, _, err := e.run(ctx, e.byStage[stage], in)
	if err != nil {
		return Result{}, err
	}
	e.obs.ObserveEvaluation(EvaluationEvent{Repo: e.repo, Result: res, Duration: time.Since(start)})
	return res, nil
}

// cacheKey is the rule set hash, extended with the state tokens of rules
// that depend on external data and, when some rule answers differently per
// stage, the stage, and with approvals, the approvals that cover c
// (approvalsFor). A decision made under one set of approvals therefore
// never answers under another. The caller evaluates with the same slice.
func (e *Engine) cacheKey(ctx context.Context, c coord.Coordinates, stage Stage, approvals []Approval) (string, error) {
	state, err := e.keyState(ctx, c, stage, approvals)
	if err != nil {
		return "", err
	}
	return e.stateKey(state), nil
}

// keyState is what cacheKey extends the rule set hash with, "" for nothing.
func (e *Engine) keyState(ctx context.Context, c coord.Coordinates, stage Stage, approvals []Approval) (string, error) {
	var tokens []string
	for _, r := range e.rules {
		if !r.scope.at(stage) || !r.scope.covers(c) {
			// Its scope keeps it out of the decision, and so its data and
			// whether that can be read.
			continue
		}
		t, err := r.impl.StateToken(ctx, c)
		if err != nil {
			return "", fmt.Errorf("policy: rule %q: cache key: %w", r.cfg.Name, err)
		}
		if t != "" {
			tokens = append(tokens, r.cfg.Name+"="+t)
		}
	}
	if e.keyedByStage(c) {
		// A rule name cannot contain "=" or a NUL, so this cannot collide
		// with a rule's token.
		tokens = append(tokens, "stage="+string(stage))
	}
	if as := approvals; len(as) > 0 {
		// A rule name cannot start with "=".
		tokens = append(tokens, "=approvals="+approvalToken(as))
	}
	return strings.Join(tokens, "\x00"), nil
}

// stateKey is the cache key for state, as keyState returns it.
func (e *Engine) stateKey(state string) string {
	if state == "" {
		return e.ruleSetHash
	}
	sum := sha256.Sum256([]byte(e.ruleSetHash + "\x00" + state))
	return hex.EncodeToString(sum[:])
}

// lookup returns a cached result. A miss returns hit false and a nil error;
// a store failure returns hit false and the error.
func (e *Engine) lookup(ctx context.Context, c coord.Coordinates, key string, now time.Time) (Result, bool, error) {
	d, err := e.store.GetDecision(ctx, c, key, now)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return Result{}, false, nil
	case err != nil:
		return Result{}, false, fmt.Errorf("policy: read decision cache: %w", err)
	}
	res, err := resultFromDecision(c, d)
	if err != nil {
		return Result{}, false, err
	}
	return res, true, nil
}

// resultFromDecision rebuilds the Result a cached decision records.
func resultFromDecision(c coord.Coordinates, d meta.Decision) (Result, error) {
	v := Verdict(d.Verdict)
	if !v.valid() {
		return Result{}, fmt.Errorf("policy: cached decision for %s has unknown verdict %q", c, d.Verdict)
	}
	return Result{
		Coordinates:    c,
		Verdict:        v,
		Rule:           d.Rule,
		Reason:         d.Reason,
		DryRunFindings: d.DryRunFindings,
		FromCache:      true,
		ExpiresAt:      d.ExpiresAt,
	}, nil
}

// decisionFor is the cache entry for res: it expires at the decision cache
// TTL or the earliest moment a rule's outcome would change, whichever comes
// first. ok is false when that moment is not after now (at the store's
// microsecond precision), so there is nothing worth caching.
func (e *Engine) decisionFor(res *Result, key string, now time.Time) (d meta.Decision, ok bool) {
	expires := now.Add(e.ttl)
	for _, r := range res.Rules {
		if !r.ValidUntil.IsZero() && r.ValidUntil.Before(expires) {
			expires = r.ValidUntil
		}
	}
	if !expires.Truncate(time.Microsecond).After(now.Truncate(time.Microsecond)) {
		return meta.Decision{}, false
	}
	return meta.Decision{
		Coordinates:    res.Coordinates,
		RuleSetHash:    key,
		Verdict:        string(res.Verdict),
		Rule:           res.Rule,
		Reason:         res.Reason,
		DryRunFindings: res.DryRunFindings,
		DecidedAt:      now,
		ExpiresAt:      expires,
	}, true
}

// remember caches res (see decisionFor) and sets res.ExpiresAt.
func (e *Engine) remember(ctx context.Context, res *Result, key string, now time.Time) error {
	d, ok := e.decisionFor(res, key, now)
	if !ok {
		return nil
	}
	if err := e.store.PutDecision(ctx, d); err != nil {
		return fmt.Errorf("policy: write decision cache: %w", err)
	}
	res.ExpiresAt = d.ExpiresAt
	return nil
}

// artifactKey extends key, an artifact-stage cache key, with the digest of
// the artifact being judged, so that decisions about different files of
// one version (a PyPI release's sdist and wheels) never answer for each
// other. Only a repository with a stage-sensitive rule needs it: a
// stage-invariant rule answers as at the metadata stage, where there is no
// artifact. Without a digest, the document that states the version's
// licence (VersionInfo.IsLicenceDocument) is told from its other files
// when a licence rule tells them apart. The version facts are then read
// before the cache lookup, once, and shared with the evaluation. A key
// with nothing to tell the artifact by is
// returned unchanged; facts that cannot be read return "", so the cache is
// bypassed and the evaluation, seeing the same error, is not cached.
func (e *Engine) artifactKey(ctx context.Context, c coord.Coordinates, key string, f *versionFacts) string {
	if f.p == nil || !e.keyedByStage(c) {
		return key
	}
	info, err := f.get(ctx, c)
	switch {
	case err != nil:
		return ""
	case info.ArtifactDigest == "" && info.ArtifactName == "" && !info.ContentPending && (!info.IsLicenceDocument || !e.keyedByLicenceDoc(c)):
		return key
	}
	artifact := key + "\x00artifact=" + info.ArtifactDigest
	if info.ContentPending {
		// Never an answer for the file itself.
		artifact += "\x00pending"
	}
	if info.ArtifactDigest == "" && info.IsLicenceDocument && e.keyedByLicenceDoc(c) {
		// A Maven proxy judges a version before it has a file's digest,
		// but not its POM as its other files.
		artifact += "\x00licence-document"
	}
	if info.ArtifactName != "" {
		artifact += "\x00name=" + info.ArtifactName
	}
	sum := sha256.Sum256([]byte(artifact))
	return hex.EncodeToString(sum[:])
}

// evaluate runs the rules of stage for the version c, with f for its
// version facts. cacheable is false when any rule failed.
func (e *Engine) evaluate(ctx context.Context, c coord.Coordinates, f *versionFacts, now time.Time, stage Stage, approvals []Approval) (res Result, cacheable bool, err error) {
	in := &Input{Coordinates: c, Now: now, Stage: stage, facts: f, stored: e.facts, approvals: approvals, engine: e}
	return e.run(ctx, e.byStage[stage], in)
}

// run evaluates rules in order against in, but for those whose packages do
// not cover it, reports each to the Observer and combines their outcomes. cacheable is false when any rule failed.
func (e *Engine) run(ctx context.Context, rules []boundRule, in *Input) (res Result, cacheable bool, err error) {
	c := in.Coordinates
	res = Result{Coordinates: c, Verdict: Allow, Rules: make([]RuleResult, 0, len(rules))}
	cacheable = true
	decider := -1
	// Approvals apply to what a repository serves, not to a publish or a
	// promotion into it: only those evaluations carry any but waivers,
	// which name no rule and are for the rules to heed.
	approvals := in.approvals
	q := inquiry.From(ctx)
	for _, r := range rules {
		if !r.scope.covers(c) {
			continue
		}
		start := time.Now()
		mark := q.Mark()
		out, rerr := r.impl.Evaluate(ctx, in)
		if rerr != nil && ctx.Err() != nil {
			return Result{}, false, fmt.Errorf("policy: %s: %w", c, ctx.Err())
		}
		rr := RuleResult{Rule: r.cfg.Name, Type: r.cfg.Type, DryRun: r.cfg.DryRun}
		if rerr != nil {
			cacheable = false
			rr.Err = rerr
			if r.cfg.OnError == config.FailOpen {
				rr.Outcome = Allow
				rr.Reason = fmt.Sprintf("rule %s could not decide, allowed (fail-open): %v", r.cfg.Name, rerr)
			} else {
				rr.Outcome = Deny
				rr.Reason = fmt.Sprintf("rule %s"+failedClosed+"%v", r.cfg.Name, rerr)
			}
		} else {
			rr.Outcome, rr.Reason, rr.ValidUntil, rr.Waivers, rr.Advisories = out.Verdict, out.Reason, out.ValidUntil, out.Waivers, out.Advisories
		}
		rr.Verdict = rr.Outcome
		if rr.DryRun {
			rr.Verdict = Allow
		} else if rr.Outcome != Allow {
			if a, ok := approvalFor(approvals, r, c); ok {
				rr.Verdict, rr.Approval = Allow, a.ID
				rr.Reason = fmt.Sprintf("approved by %s (%s) until %s; rule %s would %s: %s",
					a.ID, a.Reason, a.Expires.UTC().Format(time.RFC3339), r.cfg.Name, rr.Outcome, rr.Reason)
				// The allow ends with the approval, if not sooner.
				if rr.ValidUntil.IsZero() || a.Expires.Before(rr.ValidUntil) {
					rr.ValidUntil = a.Expires
				}
			}
		}
		rr.Duration = time.Since(start)
		if q == nil {
			e.obs.ObserveRule(e.repo, c, rr)
		} else if rr.Missing = q.Since(mark); len(rr.Missing) == 0 && errors.Is(rerr, inquiry.ErrNotAsked) {
			// Another rule's evaluation asked, and this one got its answer.
			// The error itself names the repository, which may be a
			// member of the group asked about.
			rr.Missing = []string{"metadata of the version"}
			if na, ok := errors.AsType[*inquiry.NotAskedError](rerr); ok {
				rr.Missing[0] = na.What
			}
		}
		res.Rules = append(res.Rules, rr)
		if rr.WouldRefuse() {
			res.DryRunFindings = append(res.DryRunFindings, rr.Rule)
		}
		if rr.Verdict.severity() > res.Verdict.severity() {
			res.Verdict, decider = rr.Verdict, len(res.Rules)-1
		}
	}
	if decider >= 0 {
		res.Rule = res.Rules[decider].Rule
		res.Reason = res.Rules[decider].Reason
		return res, cacheable, nil
	}
	if len(rules) == 0 && len(e.rules) > 0 {
		res.Reason = fmt.Sprintf("allowed: no rule applies at the %s stage", in.Stage)
		return res, cacheable, nil
	}
	if len(res.Rules) == 0 && len(rules) > 0 {
		res.Reason = fmt.Sprintf("allowed: no rule applies to this package at the %s stage", in.Stage)
		return res, cacheable, nil
	}
	res.Reason = allowReason(res.Rules)
	return res, cacheable, nil
}

// failedClosed is what the reason of a refusal by a rule that could not
// decide says after the rule's name.
const failedClosed = " could not decide, denied (fail-closed): "

// FailedClosed reports whether reason, that of a refusal by rule, says that
// the rule could not decide and on_error refused. It is for a recorded
// reason; a RuleResult has Err.
func FailedClosed(rule, reason string) bool {
	return strings.HasPrefix(reason, "rule "+rule+failedClosed)
}

// allowReason explains an Allow: any dry-run rule that would have refused
// any rule an approval overrode, any that allowed only for a waiver and any
// that allowed only because it failed open, or else each rule's reason for
// allowing.
func allowReason(rules []RuleResult) string {
	if len(rules) == 0 {
		return "allowed: no policy rules"
	}
	var notes []string
	for _, r := range rules {
		switch {
		case r.WouldRefuse():
			notes = append(notes, fmt.Sprintf("dry-run rule %s would %s: %s", r.Rule, r.Outcome, r.Reason))
		case r.Approval != "":
			notes = append(notes, r.Reason)
		case len(r.Waivers) > 0:
			notes = append(notes, r.Rule+": "+r.Reason)
		case r.Err != nil:
			notes = append(notes, r.Reason)
		}
	}
	if len(notes) > 0 {
		return "allowed; " + strings.Join(notes, "; ")
	}
	parts := make([]string, len(rules))
	for i, r := range rules {
		parts[i] = r.Rule + ": " + r.Reason
	}
	return "allowed; " + strings.Join(parts, "; ")
}

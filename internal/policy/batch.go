package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// CheckCoordinates returns the error Evaluate returns for coordinates it
// cannot evaluate (invalid, or without a version), wrapping ErrInvalid, or
// nil. Callers of EvaluateMany use it to set such versions aside first.
func CheckCoordinates(c coord.Coordinates) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if c.Version == "" {
		return fmt.Errorf("%w: coordinates %s have no version", ErrInvalid, c)
	}
	return nil
}

// EvaluateMany is Evaluate for many versions at once, as a format handler
// needs for a metadata document listing every version of a package. The
// results are aligned with cs. The semantics per version are Evaluate's (the
// same cache key, expiry, feed token, no caching of an evaluation in which a
// rule failed, one ObserveEvaluation per version and ObserveRule per rule
// evaluated on a miss); what changes is the cost:
//
//   - the decision cache is read with one call: meta.Decisions.GetDecisions
//     when the batch has one cache key (the usual case), otherwise
//     GetDecisionsKeyed, however many keys the batch has (versions under
//     different approvals have a key each),
//   - misses are evaluated up to Options.Concurrency at once, so p may be
//     called concurrently for different coordinates and must be safe for
//     that,
//   - with a FirstSeenProvider, the first-seen times min-age counts from
//     are read, and recorded, with one call for all misses, and with rules
//     that cost less than a cached decision none is read or written,
//   - the malicious-package advisories of a package are read once for its
//     versions, not for each,
//   - the new decisions are written with one meta.Decisions.PutDecisions
//     call.
//
// A cache read or write failure is worked around as in Evaluate and
// reported in the CacheErr of every evaluation it affected. The Duration of
// an EvaluationEvent is the batch's cache read time, plus for a miss its own
// evaluation time and the batch's cache write time.
//
// Every coordinate must pass CheckCoordinates; otherwise EvaluateMany
// returns that error and evaluates nothing. Like Evaluate, it otherwise
// fails only when ctx ends.
//
// Under an inquiry nothing is written or observed, and under one of a
// listing (inquiry.Options.Listing) every version is allowed unjudged.
//
// The results are Listed: a caller that judges one version a client asked
// for unsets it before the result is audited.
func (e *Engine) EvaluateMany(ctx context.Context, cs []coord.Coordinates, p Provider) ([]Result, error) {
	results, err := e.evaluateMany(ctx, cs, p)
	for i := range results {
		results[i].Listed = true
	}
	return results, err
}

func (e *Engine) evaluateMany(ctx context.Context, cs []coord.Coordinates, p Provider) ([]Result, error) {
	start := time.Now()
	for _, c := range cs {
		if err := CheckCoordinates(c); err != nil {
			return nil, err
		}
	}
	n := len(cs)
	results := make([]Result, n)
	if n == 0 {
		return results, nil
	}
	q := inquiry.From(ctx)
	if q.Listing() {
		for i, c := range cs {
			results[i] = unjudged(c)
		}
		return results, nil
	}
	now := e.now()
	keys := make([]string, n)
	cacheErrs := make([]error, n)
	hit := make([]bool, n)
	// One snapshot of the approvals per version answers for its cache key
	// and for its rules.
	approvals := make([][]Approval, n)
	if e.approvals != nil {
		all := e.approvals.Approvals()
		for i, c := range cs {
			approvals[i] = e.approvalsAmong(all, c, now)
		}
	}
	if _, bulk := p.(FirstSeenProvider); e.ttl > 0 && (!bulk || !e.cheapMetadata()) {
		e.lookupMany(ctx, cs, now, approvals, keys, results, hit, cacheErrs)
	}
	lookupDur := time.Since(start)

	var misses []int
	for i := range cs {
		if hit[i] {
			if q != nil {
				continue
			}
			e.obs.ObserveEvaluation(EvaluationEvent{Repo: e.repo, Result: results[i], CacheErr: cacheErrs[i], Duration: lookupDur})
			continue
		}
		misses = append(misses, i)
	}
	if len(misses) == 0 {
		return results, nil
	}

	seen := e.firstSeenMany(ctx, cs, misses, p, now)
	malicious := &maliciousReads{}
	evalDur := make([]time.Duration, n)
	cacheable := make([]bool, n)
	err := e.forEach(ctx, misses, func(ctx context.Context, i int) error {
		t := time.Now()
		res, ok, err := e.evaluate(ctx, cs[i], &versionFacts{p: p, seen: seen[cs[i]], malicious: malicious}, now, StageMetadata, approvals[i])
		if err != nil {
			return err
		}
		results[i], cacheable[i], evalDur[i] = res, ok, time.Since(t)
		return nil
	})
	if err != nil {
		return nil, err
	}

	if q != nil {
		return results, nil
	}
	writeStart := time.Now()
	var puts []meta.Decision
	var putIdx []int
	for _, i := range misses {
		if keys[i] == "" || !cacheable[i] {
			continue
		}
		if d, ok := e.decisionFor(&results[i], keys[i], now); ok {
			puts = append(puts, d)
			putIdx = append(putIdx, i)
		}
	}
	if len(puts) > 0 {
		if err := e.store.PutDecisions(ctx, puts); err != nil {
			err = fmt.Errorf("policy: write decision cache: %w", err)
			for _, i := range putIdx {
				cacheErrs[i] = errors.Join(cacheErrs[i], err)
			}
		} else {
			for j, i := range putIdx {
				results[i].ExpiresAt = puts[j].ExpiresAt
			}
		}
	}
	writeDur := time.Since(writeStart)
	for _, i := range misses {
		e.obs.ObserveEvaluation(EvaluationEvent{Repo: e.repo, Result: results[i], CacheErr: cacheErrs[i],
			Duration: lookupDur + evalDur[i] + writeDur})
	}
	return results, nil
}

// FirstSeenProvider is a Provider all of whose versions are
// CountFromFirstSeen. EvaluateMany then reads their first-seen times in one
// go, and leaves the decision cache out where it saves nothing, which a
// channel of hundreds of thousands of versions needs: their cached decisions
// take a kilobyte each. The caller keeps the verdicts.
type FirstSeenProvider interface {
	Provider
	CountsFromFirstSeen()
}

// cheapMetadata reports whether the rules a listed version is judged by
// compute their verdict from the version's facts alone, in microseconds.
func (e *Engine) cheapMetadata() bool {
	return !slices.ContainsFunc(e.byStage[StageMetadata], func(r boundRule) bool {
		switch r.cfg.Type {
		case config.RulePackageList, config.RuleMinAge, config.RuleLicence:
			return false
		}
		return true
	})
}

// firstSeenMany returns the first-seen times of the misses among cs, or
// nil when no min-age rule will ask for them or p does not promise that they
// count. A failure is left to the rule, which asks again for each version
// and reports it.
func (e *Engine) firstSeenMany(ctx context.Context, cs []coord.Coordinates, misses []int, p Provider, now time.Time) map[coord.Coordinates]time.Time {
	_, counts := p.(FirstSeenProvider)
	// An inquiry records no first sight: the rule only looks (rules.go).
	if !counts || inquiry.Active(ctx) {
		return nil
	}
	// A version no min-age rule covers starts no clock.
	ask := make([]coord.Coordinates, 0, len(misses))
	for _, i := range misses {
		if slices.ContainsFunc(e.byStage[StageMetadata], func(r boundRule) bool { return r.cfg.Type == config.RuleMinAge && r.scope.covers(cs[i]) }) {
			ask = append(ask, cs[i])
		}
	}
	if len(ask) == 0 {
		return nil
	}
	seen, err := e.firstSeen.FirstSeenMany(ctx, e.repo, ask, now)
	if err != nil {
		return nil
	}
	return seen
}

// lookupMany fills keys with each coordinate's cache key and, for every
// live cached decision, results and hit. A key or read failure goes in
// cacheErrs; a coordinate whose key failed keeps an empty key, so its result
// is not cached.
func (e *Engine) lookupMany(ctx context.Context, cs []coord.Coordinates, now time.Time, approvals [][]Approval,
	keys []string, results []Result, hit []bool, cacheErrs []error,
) {
	batch := make([]coord.Coordinates, 0, len(cs)) // those with a key
	one := true                                    // whether they share it
	var state, key string                          // of the version before
	for i, c := range cs {
		st, err := e.keyState(ctx, c, StageMetadata, approvals[i])
		if err != nil {
			cacheErrs[i] = err
			continue
		}
		if key == "" || st != state {
			one = one && key == ""
			state, key = st, e.stateKey(st)
		}
		keys[i] = key
		batch = append(batch, c)
	}
	if len(batch) == 0 {
		return
	}
	var find func(i int) (meta.Decision, bool)
	var err error
	if one {
		// The usual case: one key for the whole listing.
		var found map[coord.Coordinates]meta.Decision
		found, err = e.store.GetDecisions(ctx, batch, key, now)
		find = func(i int) (meta.Decision, bool) { d, ok := found[cs[i]]; return d, ok }
	} else {
		// Versions under different approvals, or with per-version state
		// tokens, have a key each: still one query.
		refs := make([]meta.DecisionKey, 0, len(batch))
		for i, c := range cs {
			if keys[i] != "" {
				refs = append(refs, meta.DecisionKey{Coordinates: c, RuleSetHash: keys[i]})
			}
		}
		var found map[meta.DecisionKey]meta.Decision
		found, err = e.store.GetDecisionsKeyed(ctx, refs, now)
		find = func(i int) (meta.Decision, bool) {
			d, ok := found[meta.DecisionKey{Coordinates: cs[i], RuleSetHash: keys[i]}]
			return d, ok
		}
	}
	if err != nil {
		err = fmt.Errorf("policy: read decision cache: %w", err)
		for i := range cs {
			if keys[i] != "" {
				cacheErrs[i] = err
			}
		}
		return
	}
	for i, c := range cs {
		if keys[i] == "" {
			continue
		}
		d, ok := find(i)
		if !ok {
			continue
		}
		res, err := resultFromDecision(c, d)
		if err != nil {
			cacheErrs[i] = err
			continue
		}
		results[i], hit[i] = res, true
	}
}

// forEach calls fn for every index in idx, up to e.concurrency at once. The
// first error cancels the context passed to the remaining calls and is
// returned; if ctx ends first, its error is returned.
func (e *Engine) forEach(ctx context.Context, idx []int, fn func(context.Context, int) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu    sync.Mutex
		first error
		wg    sync.WaitGroup
	)
	jobs := make(chan int)
	for range min(e.concurrency, len(idx)) {
		wg.Go(func() {
			for i := range jobs {
				if err := fn(ctx, i); err != nil {
					mu.Lock()
					if first == nil {
						first = err
						cancel()
					}
					mu.Unlock()
				}
			}
		})
	}
feed:
	for _, i := range idx {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if first != nil {
		return first
	}
	return ctx.Err()
}

// EvaluateUpload applies the repository's min-age rules (the rule types
// registered with RuleType.Uploads) to one artifact file at the artifact
// stage, judged by the file's own upload time rather than the
// version's publish time. It closes the gap of a new file (a wheel built
// later) added to an old release: the version is old enough, the file is
// not. Rule configuration applies exactly as in Evaluate: on_error decides
// for a file without an upload time (zero uploaded), and a dry-run rule
// reports its finding in Rules, DryRunFindings and the reason but allows.
//
// Results are not cached (the check needs no I/O) and the Observer gets one
// ObserveRule per min-age rule but no ObserveEvaluation, since this is not a
// version evaluation. With no min-age rule the file is allowed and Rules is
// empty. c must pass CheckCoordinates; the only error is that check's or ctx
// ending.
func (e *Engine) EvaluateUpload(ctx context.Context, c coord.Coordinates, file string, uploaded time.Time) (Result, error) {
	if err := CheckCoordinates(c); err != nil {
		return Result{}, err
	}
	q := inquiry.From(ctx)
	if q.Listing() {
		return unjudged(c), nil
	}
	if len(e.uploadRules) == 0 {
		return Result{Coordinates: c, Verdict: Allow, Reason: "allowed: no min-age rule"}, nil
	}
	in := &Input{
		Coordinates: c,
		Now:         e.now(),
		Stage:       StageArtifact,
		File:        file,
		facts:       &versionFacts{done: true, info: VersionInfo{Coordinates: c, Published: uploaded}},
		stored:      e.facts,
		approvals:   e.approvalsFor(c, e.now()),
		engine:      e,
	}
	res, _, err := e.run(ctx, e.uploadRules, in)
	if err == nil {
		capture(ctx, e.repo, res, nil)
		q.Conclude(e.repo, !res.Refused(), res)
	}
	return res, err
}

// unjudged is the result of a version or a file in an inquiry's listing.
func unjudged(c coord.Coordinates) Result {
	return Result{Coordinates: c, Verdict: Allow, Reason: "listed, not judged"}
}

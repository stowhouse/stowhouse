package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Agent runs (ADR 0134). With auth.agent_runs on, the holder of a token makes
// tokens for single runs of an agent. A run acts as its parent, the token that
// made it: its principal and its owner are the parent's, and the audit log and
// the access log name the run beside them.
//
// Invariants:
//   - A run may do what it was made for and its parent may do at that moment,
//     never more. Each use finds the parent as it is now: one that was
//     revoked, rotated away, expired, suspended or taken out of the
//     configuration has no working runs, and one that was narrowed narrows
//     them. The address ranges are the parent's.
//   - A run reads, writes and deletes in repositories. It never holds the
//     admin, viewer or replicate scope, so it never reaches the admin API, and
//     it is nobody's parent.
//   - A request with the token of a run this replica knows asks the store
//     nothing. The first one here reads its row, once; after that each poll
//     asks which of the runs known here still work. The replica that revokes
//     a run refuses it at once, the others at their next poll, as with robot
//     tokens.

// RunTokenPrefix starts the token of every agent run, as TokenPrefix starts
// other tokens.
const RunTokenPrefix = "stwr_"

// RunTokenPattern is TokenPattern for the tokens NewRunToken generates.
const RunTokenPattern = `stwr_[A-Za-z0-9_-]{43}` //nolint:gosec // A pattern, not a credential.

// runParentContext separates the digest that names a workload as a run's
// parent from any other use of the exchange key.
const runParentContext = "stowhouse agent run parent v1\n"

const (
	// runReadTimeout bounds a read of the store for runs, and how long a
	// request waits for one of another request.
	runReadTimeout = 2 * time.Second
	// maxEndedRuns bounds how many tokens that are no active run's are
	// remembered between two polls.
	maxEndedRuns = 4096
)

// RunScopes are the scopes the token of an agent run may have.
var RunScopes = []string{config.ScopeRead, config.ScopeWrite, config.ScopeDelete}

const runScopes = scopeRead | scopeWrite | scopeDelete

// NewRunToken returns a new random token for an agent run.
func NewRunToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: generate token: %w", err)
	}
	return RunTokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// agentRuns are the runs this replica knows.
type agentRuns struct {
	a        *Authenticator
	store    meta.AgentRuns
	interval time.Duration

	// set is replaced whole, by whoever holds lock.
	set atomic.Pointer[runSet]
	// lock, a channel of one, is held to read the store and change the set by
	// what it said, so that a run revoked meanwhile is not put back.
	lock    chan struct{}
	lastErr string
}

// runSet holds the runs by digest, and the digests looked up in vain since the
// last poll. Immutable once stored.
type runSet struct {
	byDigest map[[sha256.Size]byte]*agentRun
	byID     map[int64]*agentRun
	ended    map[[sha256.Size]byte]bool
}

// agentRun is one run. Immutable but for last.
type agentRun struct {
	r         meta.AgentRun
	digest    [sha256.Size]byte
	parentKey [sha256.Size]byte
	asked     rights
	// last is the entry the run had last, which stands as long as its parent
	// is the same: both are immutable.
	last atomic.Pointer[runEntry]
}

// runEntry is what a run is under parent, an *entry or a *fedRule.
type runEntry struct {
	parent any
	e      *entry
}

var (
	errRun = errors.New("auth: agent run token refused")

	// ErrNotRunParent is wrapped by RunParent for an identity that may not
	// have agent runs.
	ErrNotRunParent = errors.New("auth: agent runs cannot be made with this credential")
)

func newAgentRuns(a *Authenticator, o Options) *agentRuns {
	rs := &agentRuns{a: a, store: o.AgentRuns, interval: pollInterval(o), lock: make(chan struct{}, 1)}
	rs.set.Store(&runSet{})
	return rs
}

// AgentRunsEnabled reports whether auth.agent_runs is on.
func (a *Authenticator) AgentRunsEnabled() bool { return a != nil && a.runs != nil }

// acquire takes the lock, or gives up when ctx ends.
func (rs *agentRuns) acquire(ctx context.Context) error {
	select {
	case rs.lock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("auth: agent runs: %w", ctx.Err())
	}
}

func (rs *agentRuns) release() { <-rs.lock }

// edit replaces the set by a copy that change changed. Call with the lock.
func (rs *agentRuns) edit(change func(s *runSet)) {
	cur := rs.set.Load()
	next := &runSet{byDigest: make(map[[sha256.Size]byte]*agentRun, len(cur.byDigest)+1), byID: make(map[int64]*agentRun, len(cur.byID)+1),
		ended: make(map[[sha256.Size]byte]bool, len(cur.ended)+1)}
	for d, r := range cur.byDigest {
		next.byDigest[d], next.byID[r.r.ID] = r, r
	}
	for d := range cur.ended {
		next.ended[d] = true
	}
	change(next)
	rs.set.Store(next)
}

func (s *runSet) add(r *agentRun) { s.byDigest[r.digest], s.byID[r.r.ID] = r, r }

func (s *runSet) remove(r *agentRun) {
	delete(s.byDigest, r.digest)
	delete(s.byID, r.r.ID)
	s.end(r.digest)
}

func (s *runSet) end(d [sha256.Size]byte) {
	if len(s.ended) < maxEndedRuns {
		s.ended[d] = true
	}
}

// compileRun checks and compiles a stored run.
func compileRun(r meta.AgentRun) (*agentRun, error) {
	c := &agentRun{r: r, asked: newRights([]grant{{repositories: r.Repositories, scopes: r.Scopes}})}
	for _, d := range []struct {
		to  *[sha256.Size]byte
		hex string
	}{{&c.digest, r.SHA256}, {&c.parentKey, r.ParentKey}} {
		if n, err := hex.Decode(d.to[:], []byte(d.hex)); err != nil || n != sha256.Size {
			return nil, fmt.Errorf("%w: run %d has no valid digest", errRun, r.ID)
		}
	}
	return c, nil
}

// fetch reads a run this replica does not know: read asks the store, and
// known looks again once it is this request's turn, since of the many
// requests a client starts with one is enough. digest is nil for a run asked
// by its ID.
func (rs *agentRuns) fetch(ctx context.Context, digest *[sha256.Size]byte, known func(*runSet) *agentRun, read func(context.Context) (meta.AgentRun, error)) (*agentRun, error) {
	ctx, cancel := context.WithTimeout(ctx, runReadTimeout)
	defer cancel()
	if err := rs.acquire(ctx); err != nil {
		return nil, err
	}
	defer rs.release()
	s := rs.set.Load()
	if r := known(s); r != nil {
		return r, nil
	}
	if digest != nil && s.ended[*digest] {
		return nil, fmt.Errorf("%w: no active run has it", errRun)
	}
	r, err := read(ctx)
	switch {
	case errors.Is(err, meta.ErrNotFound) || err == nil && !r.Active(rs.a.now()):
		if digest != nil {
			rs.edit(func(s *runSet) { s.end(*digest) })
		}
		return nil, fmt.Errorf("%w: no active run has it", errRun)
	case err != nil:
		if !errors.Is(err, context.Canceled) { // The client went away.
			rs.a.log.LogAttrs(ctx, slog.LevelError, "auth: agent runs: reading a run failed", slog.String("error", err.Error()))
		}
		return nil, err
	}
	c, err := compileRun(r)
	if err != nil {
		return nil, err
	}
	rs.edit(func(s *runSet) { s.add(c) })
	return c, nil
}

// load drops the runs that ended since the last poll. On a failure it keeps
// what it has, logged once per distinct error; what expired is refused all
// the same.
func (rs *agentRuns) load(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, touchTimeout)
	defer cancel()
	if err := rs.acquire(ctx); err != nil {
		return err
	}
	defer rs.release()
	cur := rs.set.Load()
	if len(cur.byID) == 0 {
		if len(cur.ended) > 0 {
			rs.set.Store(&runSet{})
		}
		return nil
	}
	ids := make([]int64, 0, len(cur.byID))
	for id := range cur.byID {
		ids = append(ids, id)
	}
	active, err := rs.store.ActiveAgentRuns(ctx, ids, rs.a.now())
	if err != nil {
		if msg := err.Error(); msg != rs.lastErr {
			rs.lastErr = msg
			rs.a.log.LogAttrs(ctx, slog.LevelError, "auth: agent runs: load failed; keeping the previous set", slog.String("error", msg))
		}
		return err
	}
	rs.lastErr = ""
	next := &runSet{byDigest: make(map[[sha256.Size]byte]*agentRun, len(active)), byID: make(map[int64]*agentRun, len(active)),
		ended: map[[sha256.Size]byte]bool{}}
	for _, id := range active {
		if r := cur.byID[id]; r != nil {
			next.add(r)
		}
	}
	rs.set.Store(next)
	return nil
}

// ForgetAgentRun refuses the token of run r, which was just revoked, from now
// on, on this replica. The others refuse it at their next poll.
func (a *Authenticator) ForgetAgentRun(r meta.AgentRun) {
	c, err := compileRun(r)
	if a.runs == nil || err != nil {
		return
	}
	// Whoever holds the lock gives it back within the timeout of its read.
	a.runs.lock <- struct{}{}
	defer a.runs.release()
	a.runs.edit(func(s *runSet) { s.remove(c) })
}

// runToken returns the entry of the agent run whose token tok is: nil and nil
// when it is not shaped like one or runs are off, and an error that says why
// one is refused. ip is as for lookup.
func (a *Authenticator) runToken(ctx context.Context, tok, ip string) (*entry, error) {
	if a.runs == nil || !strings.HasPrefix(tok, RunTokenPrefix) {
		return nil, nil
	}
	d := sha256.Sum256([]byte(tok))
	known := func(s *runSet) *agentRun {
		if r := s.byDigest[d]; r != nil && subtle.ConstantTimeCompare(r.digest[:], d[:]) == 1 {
			return r
		}
		return nil
	}
	r := known(a.runs.set.Load())
	if r == nil {
		var err error
		if r, err = a.runs.fetch(ctx, &d, known, func(ctx context.Context) (meta.AgentRun, error) {
			return a.runs.store.GetAgentRunByDigest(ctx, hex.EncodeToString(d[:]))
		}); err != nil {
			return nil, err
		}
	}
	return a.runEntry(ctx, r, ip)
}

// runByID is runToken for a run named by its ID, in a download link.
func (a *Authenticator) runByID(ctx context.Context, id int64, ip string) (*entry, error) {
	if a.runs == nil {
		return nil, fmt.Errorf("%w: auth.agent_runs is off", errRun)
	}
	known := func(s *runSet) *agentRun { return s.byID[id] }
	r := known(a.runs.set.Load())
	if r == nil {
		var err error
		if r, err = a.runs.fetch(ctx, nil, known, func(ctx context.Context) (meta.AgentRun, error) {
			return a.runs.store.GetAgentRun(ctx, id)
		}); err != nil {
			return nil, err
		}
	}
	return a.runEntry(ctx, r, ip)
}

// runEntry returns what r may do now, under its parent as it is now, or an
// error when it or its parent does not work any more.
func (a *Authenticator) runEntry(ctx context.Context, r *agentRun, ip string) (*entry, error) {
	if !r.r.Active(a.now()) {
		return nil, fmt.Errorf("%w: run %d expired", errRun, r.r.ID)
	}
	var parent *entry
	var from any
	if r.r.ParentRule == "" {
		// The name is compared as well: a digest that moved to another token
		// of the configuration is another principal's.
		parent = a.lookupDigest(ctx, r.parentKey, ip)
		if parent == nil || parent.name != r.r.Principal {
			return nil, fmt.Errorf("%w: the token that made run %d does not work any more", errRun, r.r.ID)
		}
		from = parent
	} else {
		rule, sub := a.runWorkload(r)
		if rule == nil {
			return nil, fmt.Errorf("%w: the workload that made run %d is not admitted any more", errRun, r.r.ID)
		}
		parent, from = rule.entry(sub), rule
	}
	if last := r.last.Load(); last != nil && last.parent == from {
		return last.e, nil
	}
	e := r.under(parent)
	r.last.Store(&runEntry{parent: from, e: e})
	return e, nil
}

// under compiles what r may do under parent.
func (r *agentRun) under(parent *entry) *entry {
	most, ceiling := parent.rights, parent.paths
	if most.registryWide(scopeAdmin) {
		// An admin token does everything everywhere, whatever its paths.
		most, ceiling = newRights([]grant{{repositories: []string{config.WildcardRepositories}, scopes: RunScopes}}), nil
	}
	e := newRightsEntry(parent.name, r.asked.within(&most).only(runScopes), r.r.Paths)
	e.digest, e.expires = r.digest, r.r.ExpiresAt
	e.ceiling, e.from, e.owner, e.ownerActive = slices.Clone(ceiling), parent.from, parent.owner, parent.ownerActive
	e.run = audit.Run{ID: r.r.ID, AgentName: r.r.AgentName, Name: r.r.RunID}
	return e
}

// runParentKey names the workload sub of rule as the parent of runs. The
// fingerprint of the rule is part of it, so that runs end when the exchanged
// token that made them would (fingerprint).
func (x *exchanger) runParentKey(rule *fedRule, sub string) (key [sha256.Size]byte) {
	m := hmac.New(sha256.New, x.key)
	m.Write([]byte(runParentContext + rule.name + "\n" + rule.fp + "\n" + sub))
	copy(key[:], m.Sum(nil))
	return key
}

// runWorkload returns the rule and the subject of the workload that made r, or
// nil when the rule does not admit it as it did.
func (a *Authenticator) runWorkload(r *agentRun) (*fedRule, string) {
	fed := a.fed.Load()
	if a.exchange == nil || fed == nil {
		return nil, ""
	}
	rule := fed.byName[r.r.ParentRule]
	if rule == nil {
		return nil, ""
	}
	sub, ok := strings.CutPrefix(r.r.Principal, PrincipalPrefix+rule.name+":")
	key := a.exchange.runParentKey(rule, sub)
	if !ok || !hmac.Equal(key[:], r.parentKey[:]) {
		return nil, ""
	}
	return rule, sub
}

// RunParent is a credential as the parent of agent runs.
type RunParent struct {
	// Principal and OwnerUserID are the runs'; Key and Rule become
	// meta.AgentRun's ParentKey and ParentRule.
	Principal   string
	OwnerUserID int64
	Key, Rule   string
	// ExpiresAt is when the credential stops working, zero for never.
	ExpiresAt time.Time

	e *entry
}

// RunParent returns id as the parent of agent runs, or an error wrapping
// ErrNotRunParent: a run makes no runs, the platform token of a workload has
// to be exchanged first (it lasts minutes, and nothing would say later whether
// it still held), and a person needs a token.
func (a *Authenticator) RunParent(id Identity) (RunParent, error) {
	e := id.e
	switch {
	case e == nil || e.user:
		return RunParent{}, fmt.Errorf("%w: a token is needed", ErrNotRunParent)
	case e.run.ID != 0:
		return RunParent{}, fmt.Errorf("%w: it is the token of an agent run itself", ErrNotRunParent)
	case e.cert:
		return RunParent{}, fmt.Errorf("%w: a client certificate makes none; a token is needed", ErrNotRunParent)
	}
	p := RunParent{Principal: e.name, OwnerUserID: e.owner, ExpiresAt: e.expires, e: e}
	key := e.digest
	switch {
	case e.workload != nil:
		p.Rule = e.workload.rule.name
		key = a.exchange.runParentKey(e.workload.rule, e.workload.sub)
	case key == [sha256.Size]byte{}:
		return RunParent{}, fmt.Errorf("%w: exchange the workload's platform token at %s first", ErrNotRunParent, ExchangePath)
	}
	p.Key = hex.EncodeToString(key[:])
	return p, nil
}

// Beyond returns what a run with scopes on repositories asks for that p does
// not hold, as "write on npm", nil for nothing. For "*", which is all p has,
// p must hold the scope somewhere.
func (p RunParent) Beyond(repositories, scopes []string) []string {
	most := p.e.rights
	if most.registryWide(scopeAdmin) {
		return nil
	}
	var out []string
	for _, repo := range repositories {
		has := most.on(repo)
		if repo == config.WildcardRepositories {
			has = most.held
		}
		for _, s := range (newScopeSet(scopes) &^ has).names() {
			out = append(out, s+" on "+repo)
		}
	}
	return out
}

// Token returns what Identify does for the token id is, the zero TokenIdentity
// for an anonymous client.
func (id Identity) Token() TokenIdentity {
	if id.e == nil {
		return TokenIdentity{}
	}
	return id.e.identity()
}

// AgentRun returns the agent run whose token id is, or the zero Run.
func (id Identity) AgentRun() audit.Run {
	if id.e == nil {
		return audit.Run{}
	}
	return id.e.run
}

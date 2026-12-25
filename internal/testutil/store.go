package testutil

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Store is a complete in-memory meta.Store: MemStore plus an audit log,
// runtime repositories, web UI sessions, hosted and oci content, robot
// tokens, attestations, SBOMs, scan results, promotions, the package search index,
// federation rules, a
// lock that is always granted (one process), a
// Ping that always succeeds and a Close that only records it was called. It
// lets a whole server run in tests without Postgres; several servers
// sharing one Store act as replicas sharing a database.
type Store struct {
	*MemStore

	rt         runtimeRepos
	sess       sessions
	npmLogins  npmLogins
	users      users
	mfa        localMFA // Guarded by users.mu.
	mfaSignIns mfaSignIns
	hosted     hosted
	indexes    hostedIndexes
	lfs        lfsLocks
	oci        ociContent
	robots     robotTokens
	agentRuns  agentRuns
	attest     attestations
	sboms      sboms
	scans      scans
	vex        vexDocuments
	inspect    inspections
	search     searchIndex
	promo      promotionLog // Guarded by hosted.mu.
	federation federationRules
	ret        retentionMem
	repl       replicationMem
	imports    bundleImports
	use        usageMem // Guarded by mu.
	held       heldNames
	approvals  policyApprovals
	builds     builds
	releases   releases
	logLevel   logLevelMem

	mu     sync.Mutex
	audit  []meta.AuditEvent
	chain  auditChain
	closed bool
	locks  map[string]bool // Locks held; guarded by mu.
	// jobRuns are the recorded runs of background jobs; guarded by mu.
	jobRuns map[string]meta.JobRun
}

var _ meta.Store = (*Store)(nil)

// NewStore returns an empty Store.
func NewStore() *Store {
	s := &Store{MemStore: NewMemStore()}
	s.refsHook, s.refsByHook, s.referrersHook = s.storeRefs, s.storeRefsBy, s.storeReferrers
	return s
}

// AppendAudit implements meta.AuditLog.
func (s *Store) AppendAudit(_ context.Context, e meta.AuditEvent) (int64, error) {
	if err := e.Validate(); err != nil {
		return 0, err
	}
	return s.SeedAudit(e), nil
}

// SeedAudit stores e without the checks of AppendAudit, for a test of how a
// row that should not exist is shown, and returns its ID.
func (s *Store) SeedAudit(e meta.AuditEvent) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.ID = int64(len(s.audit) + 1)
	e.Time = dbTime(e.Time)
	s.audit = append(s.audit, e)
	return e.ID
}

// AppendAuditBatch implements meta.AuditLog.
func (s *Store) AppendAuditBatch(ctx context.Context, es []meta.AuditEvent) error {
	for _, e := range es { // Every row or none.
		if err := e.Validate(); err != nil {
			return err
		}
	}
	for _, e := range es {
		if _, err := s.AppendAudit(ctx, e); err != nil {
			return err
		}
	}
	return nil
}

// ListAudit implements meta.AuditLog with its documented filter
// semantics (held to them by meta's audit query conformance tests).
func (s *Store) ListAudit(_ context.Context, f meta.AuditFilter) ([]meta.AuditEvent, error) {
	// Stored times have microseconds, so the bounds do too, as in Postgres.
	f.Since, f.Until = f.Since.Truncate(time.Microsecond), f.Until.Truncate(time.Microsecond)
	out := []meta.AuditEvent{}
	if !storableAll(f.Repo, f.Name, f.Action, f.Decision, f.Version, f.Principal, f.AgentName, f.RunID) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultAuditLimit
	}
	match := func(want, got string) bool { return want == "" || want == got }
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.audit {
		if f.Newest {
			i = len(s.audit) - 1 - i
		}
		e := s.audit[i]
		if e.ID <= f.AfterID || (f.BeforeID != 0 && e.ID >= f.BeforeID) ||
			(!f.Since.IsZero() && e.Time.Before(f.Since)) || (!f.Until.IsZero() && !e.Time.Before(f.Until)) ||
			!match(f.Version, e.Coordinates.Version) || !match(f.Principal, e.Principal) ||
			!match(f.AgentName, e.AgentName) || !match(f.RunID, e.RunID) || (f.AgentRun != 0 && e.AgentRun != f.AgentRun) ||
			!match(f.Repo, e.Repo) || !match(f.Name, e.Coordinates.Name) ||
			!match(f.Action, e.Action) || !match(f.Decision, e.Decision) {
			continue
		}
		out = append(out, e)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// ListRefused implements meta.AuditLog as documented (held to it by meta's
// tests), without the bound of meta.MaxRefusedScan.
func (s *Store) ListRefused(_ context.Context, f meta.RefusedFilter) (meta.RefusedVersions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := meta.RefusedVersions{Versions: []meta.RefusedVersion{}, Top: f.Top}
	if !storableAll(f.Repo, f.Name, f.Rule, f.ExceptRule) {
		return out, nil
	}
	if out.Top == 0 {
		out.Top = int64(len(s.audit))
	}
	type key struct {
		repo string
		c    coord.Coordinates
	}
	byKey := map[key]*meta.RefusedVersion{}
	for _, e := range s.audit { // In ID order.
		if e.ID > out.Top || e.Action != meta.ActionDecision || (e.Decision != "deny" && e.Decision != "hold") ||
			e.Time.Before(f.Since.Truncate(time.Microsecond)) || (f.Repo != "" && f.Repo != e.Repo) ||
			(f.Name != "" && f.Name != e.Coordinates.Name) || (f.Rule != "" && f.Rule != e.Rule) || (f.ExceptRule != "" && f.ExceptRule == e.Rule) {
			continue
		}
		k := key{e.Repo, e.Coordinates}
		v := byKey[k]
		if v == nil {
			v = &meta.RefusedVersion{Repo: e.Repo, Coordinates: e.Coordinates, First: e.Time}
			byKey[k] = v
		}
		if !slices.Contains(v.Rules, e.Rule) {
			v.Rules = append(v.Rules, e.Rule)
			slices.Sort(v.Rules)
		}
		switch e.Asked {
		case meta.AskedVersion:
			v.Asked++
		case meta.AskedListing:
			v.Listed++
		default:
			v.Unrecorded++
		}
		if e.Time.Before(v.First) {
			v.First = e.Time
		}
		e.Principal, e.ClientIP, e.OwnerUserID, e.Asked = "", "", 0, ""
		v.Last = e
	}
	for _, v := range byKey {
		if (f.Listings || v.Asked > 0) && (f.Before == 0 || v.Last.ID < f.Before) {
			out.Versions = append(out.Versions, *v)
		}
	}
	slices.SortFunc(out.Versions, func(a, b meta.RefusedVersion) int { return cmp.Compare(b.Last.ID, a.Last.ID) })
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultAuditLimit
	}
	out.Versions = out.Versions[:min(limit, len(out.Versions))]
	return out, nil
}

// TryLock implements meta.Locker: a named lock is held by one caller at a
// time, as Postgres' advisory locks are, so a test that runs a job beside
// the node's own sees the exclusion the job relies on.
func (s *Store) TryLock(_ context.Context, name string) (func(), bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks[name] {
		return nil, false, nil
	}
	if s.locks == nil {
		s.locks = map[string]bool{}
	}
	s.locks[name] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.locks, name)
			s.mu.Unlock()
		})
	}, true, nil
}

// Ping implements meta.Store.
func (s *Store) Ping(context.Context) error { return nil }

// Close implements meta.Store.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// Closed reports whether Close was called.
func (s *Store) Closed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

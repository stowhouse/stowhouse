package meta

import (
	"context"
	"errors"
	"time"
)

const (
	// ActionAgentRunCreate records the token of an agent run made (ADR 0134).
	// Its Coordinates are {AuditEcosystemAgentRun, <the run's ID>}, Principal
	// is who acted, and Reason has the labels and what the run may do.
	ActionAgentRunCreate = "agent_run_create"
	// ActionAgentRunRevoke records one revoked, in the same way.
	ActionAgentRunRevoke = "agent_run_revoke"
	// AuditEcosystemAgentRun is the Coordinates.Ecosystem of events about
	// agent runs, which concern no package.
	AuditEcosystemAgentRun = "agentrun"

	// LockAgentRunGC serialises deleting agent runs that ended long ago.
	LockAgentRunGC = "agent-run-gc"
)

// The most bytes of an agent run's labels.
const (
	MaxAgentName  = 64
	MaxAgentRunID = 128
)

// ValidAgentLabel reports whether s may be the name of an agent or the ID of
// a run, of at most limit bytes: ASCII letters and digits, and "._:/-" after
// the first. The caller of the API chooses these labels, and they go to the
// audit log, the access log, CSV files and web pages: with these characters
// none is a formula, a second line or markup anywhere.
func ValidAgentLabel(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := range len(s) {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == ':' || c == '/' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// AgentRun is the token of one run of an agent, made from another credential,
// its parent (ADR 0134). Only the token's SHA-256 is stored.
//
// Invariants: SHA256 and ParentKey are 64 lowercase hex digits; Principal is
// non-empty; OwnerUserID is 0 or more; AgentName and RunID pass
// ValidAgentLabel; Repositories and Scopes are non-empty, and these and Paths
// hold non-empty storable strings; CreatedAt is non-zero and ExpiresAt after
// it.
type AgentRun struct {
	// ID is assigned by CreateAgentRun, and never used again.
	ID     int64
	SHA256 string
	// Principal is the parent's: whom the run acts for.
	Principal string
	// ParentKey finds the parent again: the SHA-256 of the token that made
	// the run or, with ParentRule, the name of a federation rule, a keyed
	// digest of the workload.
	ParentKey, ParentRule string
	// OwnerUserID is the user who owns the parent; 0 without one.
	OwnerUserID int64
	// AgentName and RunID are what the caller said, not proven.
	AgentName, RunID string
	// Repositories, Scopes and Paths are what the run asked for. It may do
	// what these and its parent both allow. Empty Paths (read back: empty,
	// not nil) means every path.
	Repositories, Scopes, Paths []string
	CreatedAt, ExpiresAt        time.Time
	// RevokedAt is when, and RevokedBy by whom, the run was revoked.
	RevokedAt time.Time
	RevokedBy string
}

// Active reports whether r is neither revoked nor expired at now.
func (r AgentRun) Active(now time.Time) bool {
	return r.RevokedAt.IsZero() && now.Before(r.ExpiresAt)
}

// Validate checks r's invariants for CreateAgentRun (ID, RevokedAt and
// RevokedBy are ignored) and returns an error wrapping ErrInvalid. Stores
// call it; callers need not.
func (r AgentRun) Validate() error {
	switch {
	case !hexHash(r.SHA256) || !hexHash(r.ParentKey):
		// Digests of secrets: never echoed.
		return invalid("agent run: a digest is not a lowercase hex SHA-256")
	case r.Principal == "":
		return invalid("agent run: principal is required")
	case r.OwnerUserID < 0:
		return invalid("agent run: owner user ID is negative")
	case !ValidAgentLabel(r.AgentName, MaxAgentName) || !ValidAgentLabel(r.RunID, MaxAgentRunID):
		return invalid("agent run: a label is empty, too long or has characters that are not allowed")
	case len(r.Repositories) == 0 || len(r.Scopes) == 0:
		return invalid("agent run: repositories and scopes are required")
	case r.CreatedAt.IsZero() || !toDB(r.ExpiresAt).After(toDB(r.CreatedAt)):
		return invalid("agent run: must expire after its creation")
	}
	fields := []string{"principal", r.Principal, "rule", r.ParentRule}
	for _, l := range [][]string{r.Repositories, r.Scopes, r.Paths} {
		for _, v := range l {
			if v == "" {
				return invalid("agent run: empty repository, scope or path")
			}
			fields = append(fields, "value", v)
		}
	}
	return checkStorable("agent run", fields...)
}

// AgentRunLimits are the most runs a principal may have.
type AgentRunLimits struct {
	// Active is the most that are neither revoked nor expired.
	Active int
	// Created is the most made within Window.
	Created int
	Window  time.Duration
}

// ErrAgentRunsActive and ErrAgentRunsCreated are wrapped by CreateAgentRun
// at the limit.
var (
	ErrAgentRunsActive  = errors.New("too many active agent runs")
	ErrAgentRunsCreated = errors.New("too many agent runs created lately")
)

// AgentRunFilter selects agent runs. Zero fields do not filter.
type AgentRunFilter struct {
	Principal        string
	OwnerUserID      int64
	AgentName, RunID string
	// ActiveAt returns only runs that work at that time.
	ActiveAt time.Time
	// BeforeID returns only runs with a smaller ID: the cursor of a page.
	BeforeID int64
	// Limit is the most runs returned. Zero or negative means
	// DefaultAuditLimit.
	Limit int
}

// AgentRuns stores the tokens of agent runs.
type AgentRuns interface {
	// CreateAgentRun stores r, whose CreatedAt is now, and returns it with
	// its ID and times as stored. It fails with ErrAgentRunsActive or
	// ErrAgentRunsCreated when r.Principal is at a limit, which concurrent
	// creates on several replicas do not get past, and with ErrConflict for
	// a digest that exists.
	CreateAgentRun(ctx context.Context, r AgentRun, limits AgentRunLimits) (AgentRun, error)
	// GetAgentRun and GetAgentRunByDigest return a run, ended or not, or an
	// error wrapping ErrNotFound.
	GetAgentRun(ctx context.Context, id int64) (AgentRun, error)
	GetAgentRunByDigest(ctx context.Context, sha256Hex string) (AgentRun, error)
	// ListAgentRuns returns the runs f selects, newest first.
	ListAgentRuns(ctx context.Context, f AgentRunFilter) ([]AgentRun, error)
	// ActiveAgentRuns returns those of ids whose run is active at now, in
	// ascending order.
	ActiveAgentRuns(ctx context.Context, ids []int64, now time.Time) ([]int64, error)
	// RevokeAgentRun sets RevokedAt and RevokedBy, unless the run is already
	// revoked, and returns it as stored. A missing one is ErrNotFound.
	RevokeAgentRun(ctx context.Context, id int64, by string, at time.Time) (AgentRun, error)
	// DeleteAgentRuns deletes the runs that expired before the time given
	// and returns how many. Run it under TryLock(LockAgentRunGC).
	DeleteAgentRuns(ctx context.Context, expiredBefore time.Time) (int64, error)
}

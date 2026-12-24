package meta

import (
	"context"
	"slices"
	"strings"
	"time"
)

// States of a runtime policy approval (PolicyApproval.State).
const (
	// ApprovalActive is an approval that applies: not revoked, not past
	// its expiry.
	ApprovalActive = "active"
	// ApprovalExpired is an approval past its expiry and not revoked.
	ApprovalExpired = "expired"
	// ApprovalRevoked is an approval an admin revoked.
	ApprovalRevoked = "revoked"
)

// PolicyApproval is one approval of the runtime store (ADR 0052 decision
// 6): what policy.Approval holds, and who wrote it. A row is never
// deleted, so an ID is never reused.
type PolicyApproval struct {
	// ID names the approval in decision reasons and the audit log.
	ID string
	// Repo is a repository's name or "*"; Ecosystem a coordinate's
	// ecosystem or "" for any; Package a package name pattern; Versions
	// the exact versions approved, sorted, or empty for every version;
	// Rules the names of the rules bypassed, sorted.
	Repo      string
	Ecosystem string
	Package   string
	Versions  []string
	// Rules is empty on a waiver, and only there.
	Rules []string
	// Advisory makes the approval a waiver of that advisory (ADR 0101),
	// and KnownExploited accepts it also once it is known to be exploited.
	Advisory       string
	KnownExploited bool
	Reason         string
	Expires        time.Time

	CreatedBy string
	CreatedAt time.Time
	// UpdatedBy and UpdatedAt describe the last add or change.
	UpdatedBy string
	UpdatedAt time.Time
	// RevokedBy, RevokedAt and RevokeNote describe the revocation; zero
	// while the approval is not revoked.
	RevokedBy  string
	RevokedAt  time.Time
	RevokeNote string
	// ExpiredAt is when ExpirePolicyApprovals recorded the expiry; zero
	// until then, and again after a change.
	ExpiredAt time.Time
	// Version is the approval generation of the last add, change or
	// revoke.
	Version int64
}

// State returns ApprovalRevoked, ApprovalExpired or ApprovalActive at now.
func (a PolicyApproval) State(now time.Time) string {
	switch {
	case !a.RevokedAt.IsZero():
		return ApprovalRevoked
	case !a.Expires.After(now):
		return ApprovalExpired
	}
	return ApprovalActive
}

// PolicyApprovalSpec is an approval to add (CreatePolicyApproval) or the
// new content of one (UpdatePolicyApproval).
type PolicyApprovalSpec struct {
	ID        string
	Repo      string
	Ecosystem string
	Package   string
	Versions  []string
	Rules     []string
	// Advisory and KnownExploited are PolicyApproval's.
	Advisory       string
	KnownExploited bool
	Reason         string
	Expires        time.Time
	// Actor adds or changes the approval at Time.
	Actor string
	Time  time.Time
}

// PolicyApprovalFilter selects runtime approvals. Zero fields do not
// filter.
type PolicyApprovalFilter struct {
	// State is ApprovalActive, ApprovalExpired, ApprovalRevoked, or ""
	// for every approval. Active and expired are judged at Now.
	State string
	Now   time.Time
	// AfterID returns only approvals with a larger ID: the cursor of a
	// page in ID order.
	AfterID string
	// Limit bounds the page; not positive means DefaultPolicyApprovalLimit.
	Limit int
}

// DefaultPolicyApprovalLimit is the page size of ListPolicyApprovals
// without a limit.
const DefaultPolicyApprovalLimit = 100

// PolicyApprovals is the runtime store of policy approvals.
type PolicyApprovals interface {
	// CreatePolicyApproval adds the approval, moving the generation and
	// setting Version to it. An ID any row has, revoked or expired ones
	// included, fails with ErrConflict; an invalid spec with ErrInvalid.
	CreatePolicyApproval(ctx context.Context, sp PolicyApprovalSpec) (PolicyApproval, error)
	// UpdatePolicyApproval replaces the content of the approval sp.ID and
	// returns it with changed true, moving the generation, setting
	// Version to it and clearing ExpiredAt. When the stored content
	// already equals sp's it writes nothing and returns the approval with
	// changed false. A missing approval fails with ErrNotFound, a revoked
	// one with ErrConflict, an invalid spec with ErrInvalid.
	UpdatePolicyApproval(ctx context.Context, sp PolicyApprovalSpec) (a PolicyApproval, changed bool, err error)
	// RevokePolicyApproval revokes the approval and returns it with
	// changed true, moving the generation and setting Version to it. An
	// approval already revoked is returned with changed false. A missing
	// one fails with ErrNotFound.
	RevokePolicyApproval(ctx context.Context, id, actor, note string, at time.Time) (a PolicyApproval, changed bool, err error)
	// GetPolicyApproval returns the approval, or an error wrapping
	// ErrNotFound.
	GetPolicyApproval(ctx context.Context, id string) (PolicyApproval, error)
	// ListPolicyApprovals returns the approvals f selects, in ID order. A
	// filter value that is not storable matches nothing; an unknown State
	// fails with ErrInvalid.
	ListPolicyApprovals(ctx context.Context, f PolicyApprovalFilter) ([]PolicyApproval, error)
	// ListLivePolicyApprovals returns every approval that is not revoked
	// and expires after now, in ID order, and the generation they are
	// current as of, read in one snapshot.
	ListLivePolicyApprovals(ctx context.Context, now time.Time) ([]PolicyApproval, int64, error)
	// PolicyApprovalGeneration returns the generation: 0 before any
	// approval, then one more after each add, change and revoke.
	PolicyApprovalGeneration(ctx context.Context) (int64, error)
	// ExpirePolicyApprovals sets ExpiredAt to now on every approval that
	// is not revoked, has no ExpiredAt and expires at or before now, and
	// returns those it set, in ID order. Each expiry is returned to
	// exactly one caller, whichever replica asks first, so that it is
	// audited once. The generation does not move.
	ExpirePolicyApprovals(ctx context.Context, now time.Time) ([]PolicyApproval, error)
}

// normalize returns sp with Versions and Rules sorted and without
// duplicates, so that equal approvals are stored equal.
func (sp PolicyApprovalSpec) normalize() PolicyApprovalSpec {
	sp.Versions = sortedSet(sp.Versions)
	sp.Rules = sortedSet(sp.Rules)
	return sp
}

func sortedSet(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func (sp PolicyApprovalSpec) validate() error {
	switch {
	case sp.ID == "" || sp.Repo == "" || sp.Package == "":
		return invalid("policy approval %q: id, repository and package are required", sp.ID)
	case sp.Advisory != "" && len(sp.Rules) > 0:
		return invalid("policy approval %q: a waiver of an advisory names no rules", sp.ID)
	case sp.Advisory == "" && sp.KnownExploited:
		return invalid("policy approval %q: known exploitation is accepted only for an advisory", sp.ID)
	case sp.Advisory == "" && len(sp.Rules) == 0 || slices.Contains(sp.Rules, "") || slices.Contains(sp.Versions, ""):
		return invalid("policy approval %q: at least one rule, and no empty rule or version", sp.ID)
	case strings.TrimSpace(sp.Reason) == "" || sp.Expires.IsZero():
		return invalid("policy approval %q: reason and expiry are required", sp.ID)
	case sp.Actor == "" || sp.Time.IsZero():
		return invalid("policy approval %q: actor and time are required", sp.ID)
	}
	fields := []string{"id", sp.ID, "repo", sp.Repo, "ecosystem", sp.Ecosystem, "package", sp.Package, "advisory", sp.Advisory, "reason", sp.Reason, "actor", sp.Actor}
	for _, v := range sp.Versions {
		fields = append(fields, "version", v)
	}
	for _, r := range sp.Rules {
		fields = append(fields, "rule", r)
	}
	return checkStorable("policy approval", fields...)
}

// same reports whether a already holds sp's content.
func (sp PolicyApprovalSpec) same(a PolicyApproval) bool {
	return a.Repo == sp.Repo && a.Ecosystem == sp.Ecosystem && a.Package == sp.Package &&
		slices.Equal(a.Versions, sp.Versions) && slices.Equal(a.Rules, sp.Rules) &&
		a.Advisory == sp.Advisory && a.KnownExploited == sp.KnownExploited && a.Reason == sp.Reason && a.Expires.Equal(sp.Expires.UTC().Truncate(time.Microsecond))
}

func validateApprovalRevoke(id, actor, note string, at time.Time) error {
	if id == "" || actor == "" || at.IsZero() {
		return invalid("revoke policy approval %q: id, actor and time are required", id)
	}
	return checkStorable("revoke policy approval", "id", id, "actor", actor, "note", note)
}

func validateApprovalState(state string) error {
	switch state {
	case "", ApprovalActive, ApprovalExpired, ApprovalRevoked:
		return nil
	}
	return invalid("policy approval state %q is not %s, %s or %s", state, ApprovalActive, ApprovalExpired, ApprovalRevoked)
}

// NormalizePolicyApprovalSpec validates sp and returns it as every
// PolicyApprovals implementation stores it.
func NormalizePolicyApprovalSpec(sp PolicyApprovalSpec) (PolicyApprovalSpec, error) {
	if err := sp.validate(); err != nil {
		return PolicyApprovalSpec{}, err
	}
	return sp.normalize(), nil
}

// SamePolicyApproval reports whether a already holds the content of sp, a
// spec NormalizePolicyApprovalSpec returned.
func SamePolicyApproval(sp PolicyApprovalSpec, a PolicyApproval) bool { return sp.same(a) }

// ValidatePolicyApprovalRevoke reports whether the arguments of
// RevokePolicyApproval are valid, as every implementation checks them.
func ValidatePolicyApprovalRevoke(id, actor, note string, at time.Time) error {
	return validateApprovalRevoke(id, actor, note, at)
}

// ValidatePolicyApprovalState reports whether state is a
// PolicyApprovalFilter.State.
func ValidatePolicyApprovalState(state string) error { return validateApprovalState(state) }

package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var (
	// ErrApprovalNotFound is wrapped by errors for a runtime approval
	// that does not exist.
	ErrApprovalNotFound = errors.New("no such approval")
	// ErrApprovalConflict is wrapped by the error for creating an
	// approval whose ID is in use: by a runtime approval, revoked and
	// expired ones included (an ID is never reused, so the audit log's
	// references stay unambiguous), or by one of the configuration file.
	ErrApprovalConflict = errors.New("an approval with that id already exists")
	// ErrApprovalRevoked is wrapped by the error for changing a revoked
	// approval.
	ErrApprovalRevoked = errors.New("the approval is revoked; add a new one under another id")
	// ErrApprovalExpiry is wrapped by the error for adding an approval,
	// or changing one, so that it has already expired.
	ErrApprovalExpiry = errors.New("the expiry must be in the future")
)

// ApprovalAuthority is the local approval source, told about every add,
// change and revocation so it applies on this replica at once (ADR 0052
// decision 6).
type ApprovalAuthority interface {
	ApplyApproval(a meta.PolicyApproval)
}

func (s *Service) approvalStore() (meta.PolicyApprovals, error) {
	if s.approvals == nil {
		return nil, errors.New("admin: policy approvals are not available")
	}
	return s.approvals, nil
}

// FileApprovals returns the approvals of the configuration file, which
// the runtime operations never change.
func (s *Service) FileApprovals() []config.Approval { return s.cfg.Policy.Approvals }

// LiveApprovals returns the runtime approvals that are neither expired nor
// revoked now, in ID order; none when this server keeps none.
func (s *Service) LiveApprovals(ctx context.Context) ([]meta.PolicyApproval, error) {
	if s.approvals == nil {
		return nil, nil
	}
	as, _, err := s.approvals.ListLivePolicyApprovals(ctx, s.now())
	if err != nil {
		return nil, fmt.Errorf("admin: list approvals: %w", err)
	}
	return as, nil
}

// Approvals returns the runtime approvals f selects, in ID order. A zero
// f.Now is the service's clock.
func (s *Service) Approvals(ctx context.Context, f meta.PolicyApprovalFilter) ([]meta.PolicyApproval, error) {
	st, err := s.approvalStore()
	if err != nil {
		return nil, err
	}
	if f.Now.IsZero() {
		f.Now = s.now()
	}
	as, err := st.ListPolicyApprovals(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("admin: list approvals: %w", err)
	}
	return as, nil
}

// Approval returns one runtime approval.
func (s *Service) Approval(ctx context.Context, id string) (meta.PolicyApproval, error) {
	st, err := s.approvalStore()
	if err != nil {
		return meta.PolicyApproval{}, err
	}
	a, err := st.GetPolicyApproval(ctx, id)
	if errors.Is(err, meta.ErrNotFound) {
		return meta.PolicyApproval{}, fmt.Errorf("admin: approval %q: %w", id, ErrApprovalNotFound)
	}
	if err != nil {
		return meta.PolicyApproval{}, fmt.Errorf("admin: approval %q: %w", id, err)
	}
	return a, nil
}

// approvalSpec validates spec as an approval of the configuration file is
// validated and returns it for the store. The expiry must be in the
// future: an approval that never applied is a mistake, and ending one is
// what revoking is for.
func (s *Service) approvalSpec(actor string, spec config.Approval) (meta.PolicyApprovalSpec, error) {
	if err := config.ValidateApproval(spec); err != nil {
		return meta.PolicyApprovalSpec{}, err
	}
	now := s.now()
	if !spec.Expires.After(now) {
		return meta.PolicyApprovalSpec{}, errors.Join(ErrApprovalExpiry, &config.FieldError{Path: "expires",
			Msg: fmt.Sprintf("%s is not after now (%s)", spec.Expires.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))})
	}
	return meta.PolicyApprovalSpec{
		ID: spec.ID, Repo: spec.Repository, Ecosystem: spec.Ecosystem, Package: spec.Package, Versions: spec.Versions,
		Rules: spec.Rules, Advisory: spec.Advisory, KnownExploited: spec.KnownExploited, Reason: spec.Reason, Expires: spec.Expires, Actor: actor, Time: now,
	}, nil
}

// CreateApproval adds the runtime approval spec as actor, applies it on
// this replica at once and audits it. Validation errors join one
// *config.FieldError per problem, with paths relative to the approval
// ("package", "versions[0]").
func (s *Service) CreateApproval(ctx context.Context, actor string, spec config.Approval) (meta.PolicyApproval, error) {
	st, err := s.approvalStore()
	if err != nil {
		return meta.PolicyApproval{}, err
	}
	sp, err := s.approvalSpec(actor, spec)
	if err != nil {
		return meta.PolicyApproval{}, err
	}
	for _, f := range s.cfg.Policy.Approvals {
		if f.ID == spec.ID {
			return meta.PolicyApproval{}, fmt.Errorf("admin: create approval %q: the configuration file has it: %w", spec.ID, ErrApprovalConflict)
		}
	}
	a, err := st.CreatePolicyApproval(ctx, sp)
	switch {
	case errors.Is(err, meta.ErrConflict):
		return meta.PolicyApproval{}, fmt.Errorf("admin: create approval %q: %w", spec.ID, ErrApprovalConflict)
	case err != nil:
		return meta.PolicyApproval{}, fmt.Errorf("admin: create approval %q: %w", spec.ID, err)
	}
	s.approvalWritten(ctx, actor, meta.ActionApprovalAdd, a, "added")
	return a, nil
}

// UpdateApproval replaces the content of the runtime approval id as
// actor, applies it on this replica at once and audits it. A spec equal
// to the stored approval writes and audits nothing, so a retry is safe.
// spec.ID must be id or empty.
func (s *Service) UpdateApproval(ctx context.Context, actor, id string, spec config.Approval) (meta.PolicyApproval, error) {
	st, err := s.approvalStore()
	if err != nil {
		return meta.PolicyApproval{}, err
	}
	if spec.ID == "" {
		spec.ID = id
	}
	if spec.ID != id {
		return meta.PolicyApproval{}, &config.FieldError{Path: "id", Msg: fmt.Sprintf("%q cannot be renamed to %q; add a new approval and revoke this one", id, spec.ID)}
	}
	sp, err := s.approvalSpec(actor, spec)
	if err != nil {
		return meta.PolicyApproval{}, err
	}
	a, changed, err := st.UpdatePolicyApproval(ctx, sp)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.PolicyApproval{}, fmt.Errorf("admin: update approval %q: %w", id, ErrApprovalNotFound)
	case errors.Is(err, meta.ErrConflict):
		return meta.PolicyApproval{}, fmt.Errorf("admin: update approval %q: %w", id, ErrApprovalRevoked)
	case err != nil:
		return meta.PolicyApproval{}, fmt.Errorf("admin: update approval %q: %w", id, err)
	case !changed:
		return a, nil
	}
	s.approvalWritten(ctx, actor, meta.ActionApprovalChange, a, "changed")
	return a, nil
}

// RevokeApproval revokes the runtime approval id as actor, applies it on
// this replica at once and audits it. Revoking a revoked approval writes
// and audits nothing.
func (s *Service) RevokeApproval(ctx context.Context, actor, id, note string) (meta.PolicyApproval, error) {
	st, err := s.approvalStore()
	if err != nil {
		return meta.PolicyApproval{}, err
	}
	a, changed, err := st.RevokePolicyApproval(ctx, id, actor, note, s.now())
	switch {
	case errors.Is(err, meta.ErrNotFound), errors.Is(err, meta.ErrInvalid) && id == "":
		return meta.PolicyApproval{}, fmt.Errorf("admin: revoke approval %q: %w", id, ErrApprovalNotFound)
	case errors.Is(err, meta.ErrInvalid):
		return meta.PolicyApproval{}, &config.FieldError{Path: "note", Msg: "must be valid UTF-8 without NUL"}
	case err != nil:
		return meta.PolicyApproval{}, fmt.Errorf("admin: revoke approval %q: %w", id, err)
	case !changed:
		return a, nil
	}
	what := "revoked"
	if note != "" {
		what += " (" + note + ")"
	}
	s.approvalWritten(ctx, actor, meta.ActionApprovalRevoke, a, what)
	return a, nil
}

// approvalWritten applies a stored write on this replica and audits it.
func (s *Service) approvalWritten(ctx context.Context, actor, action string, a meta.PolicyApproval, verb string) {
	if s.approvalAuthority != nil {
		s.approvalAuthority.ApplyApproval(a)
	}
	if s.audit == nil {
		return
	}
	act := ApprovalActivity(action, a, verb+" through the admin API")
	if err := s.audit.Activity(ctx, audit.Request{Repo: a.Repo, Principal: actor}, act); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit approval", slog.String("id", a.ID),
			slog.String("action", action), slog.String("error", err.Error()))
	}
}

// ApprovalActivity is the audit event of action for the runtime approval
// a: its Coordinates are {approval, <id>}, its Rule the rules bypassed (none
// for a waiver) and its Reason what happened (what), what a covers, why and
// until when.
func ApprovalActivity(action string, a meta.PolicyApproval, what string) audit.Activity {
	scope := a.Package
	if a.Ecosystem != "" {
		scope = a.Ecosystem + ":" + scope
	}
	if len(a.Versions) > 0 {
		scope += " versions " + strings.Join(a.Versions, ", ")
	} else {
		scope += " (every version)"
	}
	granted := fmt.Sprintf("approval %s of %s past %s", a.ID, scope, strings.Join(a.Rules, ", "))
	if a.Advisory != "" {
		granted = fmt.Sprintf("waiver %s of %s for %s", a.ID, a.Advisory, scope)
		if a.KnownExploited {
			granted += ", known exploited or not,"
		}
	}
	return audit.Activity{
		Action:      action,
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemApproval, Name: a.ID},
		Rule:        strings.Join(a.Rules, ","),
		Reason:      fmt.Sprintf("%s: %s until %s: %s", what, granted, a.Expires.UTC().Format(time.RFC3339), a.Reason),
	}
}

// ApprovalExpiryActivity is the audit event of the expiry of a, which
// nobody performs: its principal is meta.AuditPrincipalSystem, and the
// reason names who last wrote the approval.
func ApprovalExpiryActivity(a meta.PolicyApproval) audit.Activity {
	return ApprovalActivity(meta.ActionApprovalExpire, a, "expired (last written by "+a.UpdatedBy+")")
}

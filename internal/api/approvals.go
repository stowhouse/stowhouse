package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Approval states as the API and UI name them, and ApprovalStateAll for
// every one.
const (
	ApprovalStateActive  = meta.ApprovalActive
	ApprovalStateExpired = meta.ApprovalExpired
	ApprovalStateRevoked = meta.ApprovalRevoked
	ApprovalStateAll     = "all"
)

// ApprovalQuery selects a page of the runtime policy approvals.
type ApprovalQuery struct {
	// State is ApprovalStateActive (also when empty), ApprovalStateExpired,
	// ApprovalStateRevoked or ApprovalStateAll.
	State string
	// After is the cursor of the previous page (its Next), or "".
	After string
	// Limit is the page size; 0 means DefaultPageLimit.
	Limit int
}

// ApprovalPage is a page of runtime approvals, in ID order.
type ApprovalPage struct {
	Approvals []meta.PolicyApproval
	// Next is the cursor of the next page, or "" on the last page.
	Next string
	// Now is the time the states were judged at.
	Now time.Time
}

// Approvals returns a page of the runtime approvals q selects. Every
// identified caller may read them.
func (s *Service) Approvals(ctx context.Context, id session.Identity, q ApprovalQuery) (ApprovalPage, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return ApprovalPage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return ApprovalPage{}, err
	}
	now := time.Now()
	f := meta.PolicyApprovalFilter{AfterID: q.After, Limit: limit + 1, Now: now}
	switch q.State {
	case "", ApprovalStateActive:
		f.State = meta.ApprovalActive
	case ApprovalStateExpired, ApprovalStateRevoked:
		f.State = q.State
	case ApprovalStateAll:
	default:
		return ApprovalPage{}, &InvalidError{Field: "state", Msg: "must be active, expired, revoked or all"}
	}
	as, err := s.admin.Approvals(ctx, f)
	if err != nil {
		return ApprovalPage{}, err
	}
	page := ApprovalPage{Approvals: as, Now: now}
	if len(as) > limit {
		page.Approvals = as[:limit]
		page.Next = as[limit-1].ID
	}
	return page, nil
}

// FileApprovals returns the approvals of the configuration file, which
// are changed only there.
func (s *Service) FileApprovals(id session.Identity) ([]config.Approval, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	return s.admin.FileApprovals(), nil
}

// Approval returns one runtime approval.
func (s *Service) Approval(ctx context.Context, id session.Identity, approvalID string) (meta.PolicyApproval, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return meta.PolicyApproval{}, err
	}
	return s.admin.Approval(ctx, approvalID)
}

// CreateApproval adds a runtime approval as the caller (admins only).
func (s *Service) CreateApproval(ctx context.Context, id session.Identity, spec config.Approval) (meta.PolicyApproval, error) {
	if err := Authorize(id, ActionApprovals); err != nil {
		return meta.PolicyApproval{}, err
	}
	return s.admin.CreateApproval(ctx, id.Principal, spec)
}

// UpdateApproval replaces the content of the runtime approval approvalID
// as the caller (admins only).
func (s *Service) UpdateApproval(ctx context.Context, id session.Identity, approvalID string, spec config.Approval) (meta.PolicyApproval, error) {
	if err := Authorize(id, ActionApprovals); err != nil {
		return meta.PolicyApproval{}, err
	}
	return s.admin.UpdateApproval(ctx, id.Principal, approvalID, spec)
}

// RevokeApproval revokes the runtime approval approvalID as the caller
// (admins only).
func (s *Service) RevokeApproval(ctx context.Context, id session.Identity, approvalID, note string) (meta.PolicyApproval, error) {
	if err := Authorize(id, ActionApprovals); err != nil {
		return meta.PolicyApproval{}, err
	}
	return s.admin.RevokeApproval(ctx, id.Principal, approvalID, note)
}

// approvalJSON is a runtime policy approval.
type approvalJSON struct {
	ID         string   `json:"id"`
	Repository string   `json:"repository"`
	Ecosystem  string   `json:"ecosystem,omitempty"`
	Package    string   `json:"package"`
	Versions   []string `json:"versions"`
	Rules      []string `json:"rules"`
	// Advisory makes it a waiver, which has no rules.
	Advisory       string    `json:"advisory,omitempty"`
	KnownExploited bool      `json:"known_exploited,omitempty"`
	Reason         string    `json:"reason"`
	Expires        time.Time `json:"expires"`
	State          string    `json:"state"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedBy      string    `json:"updated_by"`
	UpdatedAt      time.Time `json:"updated_at"`
	RevokedBy      string    `json:"revoked_by,omitempty"`
	RevokedAt      time.Time `json:"revoked_at,omitzero"`
	RevokeNote     string    `json:"revoke_note,omitempty"`
	Version        int64     `json:"version"`
}

func toApprovalJSON(a meta.PolicyApproval, now time.Time) approvalJSON {
	out := approvalJSON{
		ID: a.ID, Repository: a.Repo, Ecosystem: a.Ecosystem, Package: a.Package, Versions: a.Versions, Rules: a.Rules,
		Advisory: a.Advisory, KnownExploited: a.KnownExploited,
		Reason: a.Reason, Expires: a.Expires, State: a.State(now), CreatedBy: a.CreatedBy, CreatedAt: a.CreatedAt,
		UpdatedBy: a.UpdatedBy, UpdatedAt: a.UpdatedAt, RevokedBy: a.RevokedBy, RevokedAt: a.RevokedAt,
		RevokeNote: a.RevokeNote, Version: a.Version,
	}
	if out.Versions == nil {
		out.Versions = []string{}
	}
	if out.Rules == nil {
		out.Rules = []string{}
	}
	return out
}

// approvalRequestJSON is the body of an approval create or replace.
type approvalRequestJSON struct {
	ID             string   `json:"id"`
	Repository     string   `json:"repository"`
	Ecosystem      string   `json:"ecosystem"`
	Package        string   `json:"package"`
	Versions       []string `json:"versions"`
	Rules          []string `json:"rules"`
	Advisory       string   `json:"advisory"`
	KnownExploited bool     `json:"known_exploited"`
	Reason         string   `json:"reason"`
	Expires        string   `json:"expires"`
	ExpiresIn      string   `json:"expires_in"`
}

// readApprovalSpec decodes the body of an approval create or replace.
// expires_in counts from now.
func readApprovalSpec(w http.ResponseWriter, r *http.Request, now time.Time) (config.Approval, error) {
	b, err := readJSONBody(w, r)
	if err != nil {
		return config.Approval{}, err
	}
	var req approvalRequestJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		located := decodeError(err)
		if ie := (*InvalidError)(nil); errors.As(located, &ie) {
			return config.Approval{}, located
		}
		return config.Approval{}, &bodyError{status: http.StatusBadRequest, msg: "the body is not a valid JSON approval"}
	}
	if dec.More() {
		return config.Approval{}, &bodyError{status: http.StatusBadRequest, msg: "the body must hold one JSON object"}
	}
	spec := config.Approval{ID: req.ID, Repository: req.Repository, Ecosystem: req.Ecosystem, Package: req.Package,
		Versions: req.Versions, Rules: req.Rules, Advisory: req.Advisory, KnownExploited: req.KnownExploited, Reason: req.Reason}
	switch {
	case req.Expires != "" && req.ExpiresIn != "":
		return config.Approval{}, &InvalidError{Field: "expires_in", Msg: "set expires or expires_in, not both"}
	case req.Expires != "":
		if spec.Expires, err = time.Parse(time.RFC3339, req.Expires); err != nil {
			return config.Approval{}, &InvalidError{Field: "expires", Msg: "must be an RFC 3339 time, such as \"2027-01-31T00:00:00Z\""}
		}
	case req.ExpiresIn != "":
		d, err := config.ParseDuration(req.ExpiresIn)
		if err != nil || d <= 0 {
			return config.Approval{}, &InvalidError{Field: "expires_in", Msg: "must be a positive duration, such as \"72h\" or \"14d\""}
		}
		spec.Expires = now.Add(d.Std())
	}
	return spec, nil
}

// listApprovals answers GET /api/v1/approvals: a page of the runtime
// approvals in id order (state, after, limit).
func (h *Handler) listApprovals(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	page, err := h.svc.Approvals(r.Context(), id, ApprovalQuery{State: q.Get("state"), After: q.Get("after"), Limit: limit})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Approvals []approvalJSON `json:"approvals"`
		NextAfter string         `json:"next_after,omitempty"`
	}{Approvals: make([]approvalJSON, len(page.Approvals)), NextAfter: page.Next}
	for i, a := range page.Approvals {
		out.Approvals[i] = toApprovalJSON(a, page.Now)
	}
	writeJSON(w, http.StatusOK, out)
}

// getApproval answers GET /api/v1/approvals/{id}.
func (h *Handler) getApproval(w http.ResponseWriter, r *http.Request, id session.Identity) {
	a, err := h.svc.Approval(r.Context(), id, r.PathValue("id"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toApprovalJSON(a, time.Now()))
}

// createApproval answers POST /api/v1/approvals with 201 and the
// approval.
func (h *Handler) createApproval(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionApprovals); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readApprovalSpec(w, r, time.Now())
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	a, err := h.svc.CreateApproval(r.Context(), id, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Location", Prefix+"approvals/"+url.PathEscape(a.ID))
	writeJSON(w, http.StatusCreated, toApprovalJSON(a, time.Now()))
}

// updateApproval answers PUT /api/v1/approvals/{id} with 200 and the
// approval as replaced.
func (h *Handler) updateApproval(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionApprovals); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readApprovalSpec(w, r, time.Now())
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	a, err := h.svc.UpdateApproval(r.Context(), id, r.PathValue("id"), spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toApprovalJSON(a, time.Now()))
}

// revokeApproval answers POST /api/v1/approvals/{id}/revoke with 200 and
// the approval, also when it was already revoked. The body is optional:
// {"note": "..."}.
func (h *Handler) revokeApproval(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionApprovals); err != nil {
		h.fail(w, r, err)
		return
	}
	var body struct {
		Note string `json:"note"`
	}
	if r.ContentLength != 0 {
		b, err := readJSONBody(w, r)
		if err != nil {
			h.failBody(w, r, err)
			return
		}
		if len(bytes.TrimSpace(b)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				h.fail(w, r, &InvalidError{Field: "note", Msg: "the body must be {\"note\": \"...\"}"})
				return
			}
		}
	}
	a, err := h.svc.RevokeApproval(r.Context(), id, r.PathValue("id"), body.Note)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toApprovalJSON(a, time.Now()))
}

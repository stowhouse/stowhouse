package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Held name states as the API and UI name them (meta.HeldPending is
// "pending").
const (
	HeldStatePending  = "pending"
	HeldStateApproved = meta.HeldApproved
	HeldStateRefused  = meta.HeldRefused
	HeldStateAll      = "all"
)

// HeldNameQuery selects a page of the approval queue of held names.
type HeldNameQuery struct {
	// State is HeldStatePending (also when empty), HeldStateApproved,
	// HeldStateRefused or HeldStateAll.
	State string
	// Rule selects the names one rule held; "" every rule.
	Rule string
	// Sort is "created", the name held first first, or "-created" (also
	// when empty), the newest first.
	Sort string
	// Before and After are the cursor of the previous page (its Next), or
	// 0: Before of a page the newest first, After of one the oldest first.
	Before, After int64
	// Limit is the page size; 0 means DefaultPageLimit.
	Limit int
}

// HeldNamePage is a page of held names.
type HeldNamePage struct {
	Names []meta.HeldName
	// Oldest is whether the names are in the order "created", and so
	// whether Next is an After or a Before.
	Oldest bool
	// Next is the cursor of the next page, or 0 on the last page.
	Next int64
}

// HeldNames returns a page of the held names q selects. Every identified
// caller may read them.
func (s *Service) HeldNames(ctx context.Context, id session.Identity, q HeldNameQuery) (HeldNamePage, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return HeldNamePage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return HeldNamePage{}, err
	}
	oldest, err := parseCreatedSort(q.Sort, q.Before, q.After)
	if err != nil {
		return HeldNamePage{}, err
	}
	f := meta.HeldNameFilter{Rule: q.Rule, BeforeID: q.Before, AfterID: q.After, Oldest: oldest, Limit: limit + 1}
	switch q.State {
	case "", HeldStatePending:
	case HeldStateApproved, HeldStateRefused:
		f.Decision = q.State
	case HeldStateAll:
		f.All = true
	default:
		return HeldNamePage{}, &InvalidError{Field: "state", Msg: "must be pending, approved, refused or all"}
	}
	names, err := s.admin.HeldNames(ctx, f)
	if err != nil {
		return HeldNamePage{}, err
	}
	page := HeldNamePage{Names: names, Oldest: oldest}
	if len(names) > limit {
		page.Names = names[:limit]
		page.Next = names[limit-1].ID
	}
	return page, nil
}

// HeldName returns one held name.
func (s *Service) HeldName(ctx context.Context, id session.Identity, heldID int64) (meta.HeldName, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return meta.HeldName{}, err
	}
	return s.admin.HeldName(ctx, heldID)
}

// DecideHeldName approves (meta.HeldApproved) or refuses (meta.HeldRefused)
// the held name heldID as the caller (admins only), and returns it.
func (s *Service) DecideHeldName(ctx context.Context, id session.Identity, heldID int64, decision, note string) (meta.HeldName, error) {
	if err := Authorize(id, ActionReviewNames); err != nil {
		return meta.HeldName{}, err
	}
	return s.admin.DecideHeldName(ctx, id.Principal, heldID, decision, note)
}

// heldNameJSON is a held name of the approval queue.
type heldNameJSON struct {
	ID          int64     `json:"id"`
	Rule        string    `json:"rule"`
	Ecosystem   string    `json:"ecosystem"`
	Name        string    `json:"name"`
	Repository  string    `json:"repository"`
	SimilarTo   string    `json:"similar_to"`
	Reason      string    `json:"reason"`
	FirstHeldAt time.Time `json:"first_held_at"`
	LastHeldAt  time.Time `json:"last_held_at"`
	State       string    `json:"state"`
	DecidedBy   string    `json:"decided_by,omitempty"`
	DecidedAt   time.Time `json:"decided_at,omitzero"`
	Note        string    `json:"note,omitempty"`
	Version     int64     `json:"version"`
}

// HeldState names a held name's decision as the API does.
func HeldState(decision string) string {
	if decision == meta.HeldPending {
		return HeldStatePending
	}
	return decision
}

func toHeldNameJSON(h meta.HeldName) heldNameJSON {
	return heldNameJSON{
		ID: h.ID, Rule: h.Rule, Ecosystem: h.Ecosystem, Name: h.Name, Repository: h.Repo, SimilarTo: h.SimilarTo,
		Reason: h.Reason, FirstHeldAt: h.FirstHeldAt, LastHeldAt: h.LastHeldAt, State: HeldState(h.Decision),
		DecidedBy: h.DecidedBy, DecidedAt: h.DecidedAt, Note: h.Note, Version: h.Version,
	}
}

// heldID parses the {id} path value.
func heldID(r *http.Request) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		return 0, &InvalidError{Field: "id", Msg: "must be a held name's numeric id"}
	}
	return n, nil
}

// listHeldNames answers GET /api/v1/held-names: a page of the approval
// queue (state, rule, sort, before or after, limit).
func (h *Handler) listHeldNames(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := pageQuery(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	before, err := queryInt(q, "before")
	var after int64
	if err == nil {
		after, err = queryInt(q, "after")
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.HeldNames(r.Context(), id, HeldNameQuery{State: q.Get("state"), Rule: q.Get("rule"), Sort: q.Get("sort"),
		Before: before, After: after, Limit: limit})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		HeldNames  []heldNameJSON `json:"held_names"`
		NextBefore int64          `json:"next_before,omitempty"`
		NextAfter  int64          `json:"next_after,omitempty"`
	}{HeldNames: make([]heldNameJSON, len(page.Names))}
	if page.Oldest {
		out.NextAfter = page.Next
	} else {
		out.NextBefore = page.Next
	}
	for i, n := range page.Names {
		out.HeldNames[i] = toHeldNameJSON(n)
	}
	writeJSON(w, http.StatusOK, out)
}

// getHeldName answers GET /api/v1/held-names/{id}.
func (h *Handler) getHeldName(w http.ResponseWriter, r *http.Request, id session.Identity) {
	n, err := heldID(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	hn, err := h.svc.HeldName(r.Context(), id, n)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toHeldNameJSON(hn))
}

// decideHeldName answers POST /api/v1/held-names/{id}/approve and
// .../refuse with 200 and the held name as decided. The body is optional:
// {"note": "..."}.
func (h *Handler) decideHeldName(decision string) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		n, err := heldID(r)
		if err != nil {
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
		hn, err := h.svc.DecideHeldName(r.Context(), id, n, decision, body.Note)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, toHeldNameJSON(hn))
	}
}

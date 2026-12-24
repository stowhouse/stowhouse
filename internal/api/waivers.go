package api

import (
	"context"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Waiver is the waiver under which a finding is accepted (ADR 0101).
type Waiver struct {
	ID string
	// Reason is "" for a Limited caller: it is written for those who may
	// read the approvals.
	Reason  string
	Expires time.Time
	// KnownExploited is whether it holds for a vulnerability known to be
	// exploited.
	KnownExploited bool
}

// liveWaivers are the approvals that apply now, of the configuration file and
// of the runtime store, among which of finds the waivers.
type liveWaivers struct {
	approvals []policy.Approval
	now       time.Time
	cache     map[repoVersion]policy.Waivers
}

// liveWaivers reads them from the store, so a listing shows a waiver as soon
// as it is stored; another replica's rules follow within the poll interval.
func (s *Service) liveWaivers(ctx context.Context) (*liveWaivers, error) {
	stored, err := s.admin.LiveApprovals(ctx)
	if err != nil {
		return nil, err
	}
	w := &liveWaivers{now: time.Now(), cache: map[repoVersion]policy.Waivers{}}
	for _, a := range policy.ConfiguredApprovals(s.admin.FileApprovals()) {
		if a.Advisory != "" {
			w.approvals = append(w.approvals, a)
		}
	}
	for _, p := range stored {
		if p.Advisory != "" {
			w.approvals = append(w.approvals, policy.StoredApproval(p))
		}
	}
	return w, nil
}

// of returns the waivers that cover v.
func (w *liveWaivers) of(v repoVersion) policy.Waivers {
	if len(w.approvals) == 0 {
		return nil
	}
	ws, ok := w.cache[v]
	if !ok {
		ws = policy.WaiversFor(w.approvals, v.repo, v.c, w.now)
		w.cache[v] = ws
	}
	return ws
}

// waiverOf returns the one of ws under which f is accepted, as id may see it,
// or nil.
func waiverOf(id session.Identity, ws policy.Waivers, f meta.ScanFinding, x policy.Exploits) *Waiver {
	a := ws.Waiver(f, x)
	if a == nil {
		return nil
	}
	w := &Waiver{ID: a.ID, Reason: a.Reason, Expires: a.Expires, KnownExploited: a.KnownExploited}
	if Limited(id) {
		w.Reason = ""
	}
	return w
}

// rowWaivers returns the waiver of each of rows, as id may see it, nil for
// none. It is judged without the gate status, which takes the decision log.
func (s *Service) rowWaivers(ctx context.Context, id session.Identity, rows []meta.RepositoryFinding) ([]*Waiver, error) {
	out := make([]*Waiver, len(rows))
	waivers, err := s.liveWaivers(ctx)
	if err != nil {
		return nil, err
	}
	var at []int
	var fs []meta.ScanFinding
	for i, r := range rows {
		if waivers.of(repoVersion{r.Repo, r.SBOM.Coordinates}).Names(r.Finding) {
			at, fs = append(at, i), append(fs, r.Finding)
		}
	}
	if len(at) == 0 {
		return out, nil
	}
	x, err := s.loadExploits(ctx, fs)
	if err != nil {
		return nil, err
	}
	for _, i := range at {
		r := rows[i]
		out[i] = waiverOf(id, waivers.of(repoVersion{r.Repo, r.SBOM.Coordinates}), r.Finding, x)
	}
	return out, nil
}

// waiverJSON is the waiver of a finding.
type waiverJSON struct {
	ID             string    `json:"id"`
	Reason         string    `json:"reason,omitempty"`
	Expires        time.Time `json:"expires"`
	KnownExploited bool      `json:"known_exploited,omitempty"`
}

func toWaiverJSON(w *Waiver) *waiverJSON {
	if w == nil {
		return nil
	}
	return &waiverJSON{ID: w.ID, Reason: w.Reason, Expires: w.Expires, KnownExploited: w.KnownExploited}
}

// waiverCSVHeader are the columns of a finding's waiver in an export, after
// all others.
var waiverCSVHeader = []string{"waived", "waiver", "waiver_reason", "waiver_expires"}

func waiverCSVRow(w *Waiver) []string {
	if w == nil {
		return []string{strconv.FormatBool(false), "", "", ""}
	}
	return []string{strconv.FormatBool(true), csvText(w.ID), csvText(w.Reason), csvTime(w.Expires)}
}

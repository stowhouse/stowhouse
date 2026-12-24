package policy

import (
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Waivers are the waivers (approvals with an Advisory, ADR 0101) that cover
// one version, in source order.
type Waivers []Approval

// waiversAmong returns the waivers of as.
func waiversAmong(as []Approval) Waivers {
	var ws Waivers
	for _, a := range as {
		if a.Advisory != "" {
			ws = append(ws, a)
		}
	}
	return ws
}

// of returns those of ws that name f's advisory.
func (ws Waivers) of(f meta.ScanFinding) Waivers {
	var out Waivers
	for _, w := range ws {
		if f.HasAdvisory(w.Advisory) {
			out = append(out, w)
		}
	}
	return out
}

// Names reports whether one of ws names f's advisory.
func (ws Waivers) Names(f meta.ScanFinding) bool {
	return slices.ContainsFunc(ws, func(w Approval) bool { return f.HasAdvisory(w.Advisory) })
}

// longest returns the waiver of ws that expires last, the first of several,
// or nil; with exploited, among those that accept known exploitation.
func (ws Waivers) longest(exploited bool) *Approval {
	var best *Approval
	for i := range ws {
		if w := &ws[i]; (w.KnownExploited || !exploited) && (best == nil || w.Expires.After(best.Expires)) {
			best = w
		}
	}
	return best
}

// WaiversFor returns the waivers of as that cover the version c in repo at
// now, for a listing.
func WaiversFor(as []Approval, repo string, c coord.Coordinates, now time.Time) Waivers {
	var ws Waivers
	for _, a := range as {
		if a.Advisory == "" {
			continue
		}
		if ok, _ := a.covers(repo, c, now); ok {
			ws = append(ws, a)
		}
	}
	return ws
}

// Waiver returns the waiver of ws under which f is accepted, or nil: that of
// f's advisory which expires last, and only one that accepts known
// exploitation when x lists f. It is for a listing, which has no rule to
// ask; a rule without the kev condition does not make that difference.
func (ws Waivers) Waiver(f meta.ScanFinding, x Exploits) *Approval {
	_, listed := x.Listed(f.Identifiers())
	return ws.of(f).longest(listed)
}

// ConfiguredApprovals returns the approvals of the configuration file, as,
// for an ApprovalSource.
func ConfiguredApprovals(as []config.Approval) []Approval {
	out := make([]Approval, len(as))
	for i, a := range as {
		out[i] = Approval{ID: a.ID, Repo: a.Repository, Ecosystem: a.Ecosystem, Package: a.Package, Versions: a.Versions, Rules: a.Rules,
			Advisory: a.Advisory, KnownExploited: a.KnownExploited, Reason: a.Reason, Expires: a.Expires}
	}
	return out
}

// StoredApproval returns the approval of the runtime store p.
func StoredApproval(p meta.PolicyApproval) Approval {
	return Approval{ID: p.ID, Repo: p.Repo, Ecosystem: p.Ecosystem, Package: p.Package, Versions: p.Versions, Rules: p.Rules,
		Advisory: p.Advisory, KnownExploited: p.KnownExploited, Reason: p.Reason, Expires: p.Expires}
}

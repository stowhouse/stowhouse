package promote

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// A release (ADR 0127) is promoted as one unit: every version is judged as
// Promote judges it, by the same code and before anything is written, and
// then all are copied in one transaction (meta.PromoteRelease), which
// compares every source and target with what was judged. So all of it is in
// the targets, or none.

// Bounds of one PromoteRelease call. Variables so that tests can shrink them.
var (
	// maxReleaseManifests is how many bytes of image manifests a release may
	// hold together: they are in memory until the commit.
	maxReleaseManifests int64 = 64 << 20
	// releaseTimeout bounds the transaction, which a client that goes away
	// does not cancel. LongRequest leaves room for it.
	releaseTimeout = time.Minute
	// releaseIndexTimeout bounds the indexing for search of what arrived.
	releaseIndexTimeout = 30 * time.Second
)

// ReleaseRequest is a promotion of a release.
type ReleaseRequest struct {
	ID            int64
	Name, Version string
	// Items are the release's entries, in their order, each with its pin.
	Items []BuildItem
}

// PromoteRelease promotes every item of req, or none. The outcomes are in the
// order of the items; when err is not nil, nothing was promoted, and they say
// what stands in the way, as far as that is about one of them. record is the
// promotion as the release remembers it; its ID is 0 when there was nothing to
// do and the release says so already.
func (s *Service) PromoteRelease(ctx context.Context, c Caller, req ReleaseRequest) (out []BuildOutcome, record meta.ReleasePromoted, err error) {
	for i := range req.Items {
		req.Items[i].Pin.release = true
	}
	units, out, err := s.buildUnits(c, req.Items, "release")
	if err != nil {
		return out, record, err
	}
	select {
	case s.releasing <- struct{}{}:
		defer func() { <-s.releasing }()
	default:
		return out, record, fmt.Errorf("%w: this server is promoting another release; retry", ErrConflict)
	}
	ctx, cancel := context.WithTimeoutCause(ctx, maxFilesTime,
		fmt.Errorf("%w after %s, the longest one request may take", ErrStopped, maxFilesTime))
	defer cancel()
	left := maxReleaseManifests
	for i, u := range units {
		units[i].run = func(ctx context.Context, check bool) (Result, error) {
			res, err := u.run(ctx, check)
			if res.prepared != nil && res.prepared.unit.OCI != nil {
				for _, m := range res.prepared.unit.OCI.Manifests {
					left -= m.Manifest.Size
				}
				if left < 0 {
					return Result{}, fmt.Errorf("%w: the images of the release have more than %d MiB of manifests together, and no more are promoted at once", ErrInvalid, maxReleaseManifests>>20)
				}
			}
			return res, err
		}
	}
	out, checked, err := checkUnits(ctx, units, len(units), stopped)
	if err != nil {
		return out, record, err
	}
	fail := func(i int, err error) ([]BuildOutcome, meta.ReleasePromoted, error) {
		for j := range out {
			out[j] = BuildOutcome{Status: BuildNotAttempted}
		}
		it := req.Items[i]
		_, err = s.finish(audit.WithOwner(ctx, c.Principal, c.OwnerUserID), c, it.Request.To, checked[i].Coordinates, Result{}, err)
		out[i] = BuildOutcome{Status: BuildFailed, Err: err}
		return out, meta.ReleasePromoted{}, err
	}
	if i, err := s.releaseAgrees(checked); err != nil {
		return fail(i, err)
	}

	p := meta.ReleasePromotion{ReleaseID: req.ID, Actor: c.Principal, Time: s.now()}
	for _, res := range checked {
		p.Units = append(p.Units, res.prepared.unit)
	}
	if err := stopped(ctx); err != nil {
		return out, record, err
	}
	// From here to the audit events a client that goes away stops nothing.
	ctx = audit.WithOwner(context.WithoutCancel(ctx), c.Principal, c.OwnerUserID)
	commit, done := context.WithTimeout(ctx, releaseTimeout)
	res, err := s.store.PromoteRelease(commit, p)
	done()
	if ue := (*meta.ReleaseUnitError)(nil); errors.As(err, &ue) {
		if errors.Is(ue.Err, meta.ErrInvalid) {
			return fail(ue.Index, fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(ue.Err.Error(), meta.ErrInvalid.Error()+": ")))
		}
		return fail(ue.Index, checked[ue.Index].prepared.failed(ue.Err))
	}
	if err != nil {
		return out, record, s.releaseFailed(ctx, c, req, err)
	}
	release := req.Name + " " + req.Version
	type pkg struct{ format, repo, name string }
	var arrived []pkg
	for i, u := range res.Units {
		r := checked[i]
		r.prepared = nil
		if u.Unchanged {
			out[i] = BuildOutcome{Status: BuildUnchanged, Result: r}
			continue
		}
		r.Promotion, r.release = u.Promotion, release
		s.promoted(ctx, c, r)
		if it := req.Items[i]; it.File {
			s.indexFile(ctx, fileRequest{from: it.Request.From, to: it.Request.To, path: it.Request.Package, toPath: it.Request.Package})
		} else if a := (pkg{r.Coordinates.Ecosystem, it.Request.To, r.Coordinates.Name}); !slices.Contains(arrived, a) {
			arrived = append(arrived, a)
		}
		out[i] = BuildOutcome{Status: BuildPromoted, Result: r}
	}
	if res.Record.ID != 0 {
		s.releasePromoted(ctx, c, req, res.Record)
	}
	// Each package once, whatever the versions of it. What a slow blob store
	// leaves is found by the search backfill.
	ictx, done := context.WithTimeout(ctx, releaseIndexTimeout)
	defer done()
	for _, a := range arrived {
		s.index(ictx, a.format, a.repo, a.name)
	}
	return out, res.Record, nil
}

// releaseAgrees checks what only shows once every version is judged: that a
// target is still served by the rules it was judged by, for the check of many
// versions takes time, and that no two go to one target that clients take for
// one version (checkEqual sees those the target holds).
func (s *Service) releaseAgrees(checked []Result) (int, error) {
	for i, res := range checked {
		to := res.prepared.unit.To()
		if now, ok := s.repos.Repository(to); !ok || now.Policy != res.prepared.dst.Policy {
			return i, fmt.Errorf("%w: the configuration of repository %s changed during the promotion; retry", ErrConflict, to)
		}
		h := res.prepared.unit.Hosted
		if h == nil {
			continue
		}
		equal := formats[res.Coordinates.Ecosystem].equal
		for _, other := range checked[:i] {
			if o := other.prepared.unit.Hosted; o != nil && equal != nil && o.To == h.To && o.Name == h.Name && equal(o.Version, h.Version) {
				return i, fmt.Errorf("%w: the release has %s %s and %s, which clients take for the same version, and both would go to %s", ErrConflict, h.Name, o.Version, h.Version, h.To)
			}
		}
	}
	return 0, nil
}

// releaseFailed is the error of a promotion the store refused as a whole with
// err, audited in the repository a quota is about, else in every target.
func (s *Service) releaseFailed(ctx context.Context, c Caller, req ReleaseRequest, err error) error {
	targets := releaseTargets(req)
	var qe *meta.QuotaError
	switch {
	case errors.As(err, &qe):
		targets = []string{qe.Repo}
		err = fmt.Errorf("%w: %s", ErrConflict, qe.Error())
	case errors.Is(err, meta.ErrInvalid):
		err = fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": "))
	case errors.Is(err, meta.ErrNotFound):
		err = fmt.Errorf("%w: there is no release %s %s", ErrNotFound, req.Name, req.Version)
	case errors.Is(err, meta.ErrConflict):
		err = fmt.Errorf("%w: a version of the release changed during the promotion; retry", ErrConflict)
	default:
		err = fmt.Errorf("promote: %w", err)
	}
	for _, to := range targets {
		s.refused(ctx, c, to, meta.ReleaseCoordinates(req.Name, req.Version), err)
	}
	return err
}

func releaseTargets(req ReleaseRequest) []string {
	var out []string
	for _, it := range req.Items {
		out = append(out, it.Request.To)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// releasePromoted audits the promotion of the release in every target, after
// the events of its versions.
func (s *Service) releasePromoted(ctx context.Context, c Caller, req ReleaseRequest, rec meta.ReleasePromoted) {
	for _, to := range releaseTargets(req) {
		n, copied := 0, 0
		for _, t := range rec.Targets {
			if t.To == to {
				n++
				copied += cmp.Compare(t.PromotionID, 0)
			}
		}
		cs := meta.ReleaseCoordinates(req.Name, req.Version)
		s.activity(ctx, c, to, audit.Activity{Action: meta.ActionReleasePromote, Coordinates: cs,
			Reason: fmt.Sprintf("promoted release %s %s: %d of its versions belong here, %d were copied now", req.Name, req.Version, n, copied),
			Attrs:  []slog.Attr{slog.Int64("release_promotion_id", rec.ID), slog.Int("versions", n), slog.Int("copied", copied)}})
	}
	// Up to 2 events a version, in a queue every request shares.
	_ = s.audit.Flush(ctx)
}

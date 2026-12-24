package promote

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Pin is what the source of a promotion must hold, as a build (ADR 0112) or a
// release (ADR 0127) recorded it.
type Pin struct {
	// Files are the version's files, by path; for anything but an image.
	Files []meta.PromotedFile
	// Digest is the image's manifest.
	Digest blob.Digest
	// release is whether a release recorded it, and not a build.
	release bool
}

// owner names what recorded the pin, for messages.
func (p *Pin) owner() string {
	if p.release {
		return "release"
	}
	return "build"
}

// holds reports whether files, by path, are exactly those of the pin.
func (p *Pin) holds(files []meta.HostedFile) bool {
	return slices.EqualFunc(p.Files, files, func(a meta.PromotedFile, b meta.HostedFile) bool {
		return a.Path == b.Path && a.Digest == b.Digest
	})
}

// BuildItem is one version of a build to promote.
type BuildItem struct {
	// Request names it. A generic file has its path as Package and no
	// Version.
	Request Request
	Pin     Pin
	// File is whether it is a generic file.
	File bool
}

// Statuses of a BuildOutcome.
const (
	// BuildPromoted: it is in the target now.
	BuildPromoted = "promoted"
	// BuildUnchanged: the target held exactly these files already.
	BuildUnchanged = "unchanged"
	// BuildFailed: Err says why.
	BuildFailed = "failed"
	// BuildNotAttempted: nothing is wrong with it, another one failed.
	BuildNotAttempted = "not_attempted"
)

// BuildOutcome is what became of one BuildItem.
type BuildOutcome struct {
	Status string
	Result Result
	Err    error
}

// PromoteBuild promotes items, versions of one build, for c. Every one is
// checked first as Promote checks it, by the same code, and when one does not
// pass nothing is promoted. Then each is promoted by a Promote of its own,
// which checks it again and commits it alone, in the order of items, until
// one fails: what the checks cannot foresee is a quota, a change of either
// repository since, and a rule that decides otherwise by then. Those promoted
// by then stay; repeating the call promotes the rest.
//
// The outcomes are in the order of items. err is the first failure's error,
// nil when there was none.
func (s *Service) PromoteBuild(ctx context.Context, c Caller, items []BuildItem) ([]BuildOutcome, error) {
	units, out, err := s.buildUnits(c, items, "build")
	if err != nil {
		return out, err
	}
	return s.promoteUnits(ctx, units, len(units), nil)
}

// buildUnits are the promotions of items, the versions of a build or a
// release (what). When two of them would go to one place there are none but
// their outcomes, with the first one's error.
func (s *Service) buildUnits(c Caller, items []BuildItem, what string) ([]unit, []BuildOutcome, error) {
	units := make([]unit, len(items))
	targets := map[[3]string]bool{}
	out := make([]BuildOutcome, len(items))
	var first error
	for i, it := range items {
		out[i].Status = BuildNotAttempted
		k := [3]string{it.Request.To, it.Request.Package, it.Request.Version}
		if targets[k] {
			err := fmt.Errorf("%w: the %s has %s from two repositories, and both would go to %s", ErrInvalid, what,
				strings.TrimSpace(it.Request.Package+" "+it.Request.Version), it.Request.To)
			out[i], first = BuildOutcome{Status: BuildFailed, Err: err}, cmp.Or(first, err)
		}
		targets[k] = true
		units[i] = s.buildUnit(c, it)
	}
	return units, out, first
}

// buildUnit is the promotion of one version, or generic file, of a build.
func (s *Service) buildUnit(c Caller, it BuildItem) unit {
	if it.File {
		return s.fileUnit(c, fileRequest{from: it.Request.From, to: it.Request.To, path: it.Request.Package, toPath: it.Request.Package}, &it.Pin)
	}
	return unit{
		rights: func() bool {
			return c.authorize(it.Request.From, auth.ActionRead, it.Request.Package) == nil && c.authorize(it.Request.To, auth.ActionWrite, it.Request.Package) == nil
		},
		run: func(ctx context.Context, check bool) (Result, error) {
			return s.run(ctx, c, it.Request, &it.Pin, check)
		},
	}
}

// unit is one of several promotions made together.
type unit struct {
	// rights reports whether the caller has every right it needs.
	rights func() bool
	// run promotes it or, with check, says what a promotion made now would
	// end with. errUnchanged means there is nothing to do.
	run func(ctx context.Context, check bool) (Result, error)
}

// checkUnits checks every unit as promoteUnits says, and returns with the
// outcomes what each check found; of a unit there is nothing to do for, the
// outcome is BuildUnchanged. err is the first failure's.
func checkUnits(ctx context.Context, units []unit, maxFailures int, halted func(context.Context) error) (out []BuildOutcome, checked []Result, err error) {
	out, checked = make([]BuildOutcome, len(units)), make([]Result, len(units))
	for i := range out {
		out[i].Status = BuildNotAttempted
	}
	var first error
	failures := 0
	fail := func(i int, err error) {
		out[i] = BuildOutcome{Status: BuildFailed, Err: err}
		failures++
		first = cmp.Or(first, err)
	}
	// All rights before any other work, which may be a lot.
	for i, u := range units {
		if failures < maxFailures && !u.rights() {
			_, err := u.run(ctx, true) // Audits it.
			fail(i, err)
		}
	}
	if first != nil {
		return out, checked, first
	}
	unchanged := make([]bool, len(units))
	for i, u := range units {
		if err := halted(ctx); err != nil {
			return out, checked, cmp.Or(first, err)
		}
		if failures == maxFailures {
			break
		}
		res, err := u.run(ctx, true)
		checked[i] = res
		switch {
		case errors.Is(err, errUnchanged):
			unchanged[i] = true
			out[i].Result = res
		case err != nil && halted(ctx) != nil:
			// Cut off, not refused.
			return out, checked, cmp.Or(first, halted(ctx))
		case err != nil:
			fail(i, err)
			if ctx.Err() != nil {
				return out, checked, first
			}
		}
	}
	if first != nil {
		return out, checked, first
	}
	for i := range out {
		if unchanged[i] {
			out[i].Status = BuildUnchanged
		}
	}
	return out, checked, nil
}

// promoteUnits checks every unit and then promotes them one by one, as
// PromoteBuild and PromoteFiles say. It gives up checking after maxFailures
// failures. halted, unless nil, is asked before each unit, and its error
// ends the call there with that unit not attempted.
func (s *Service) promoteUnits(ctx context.Context, units []unit, maxFailures int, halted func(context.Context) error) ([]BuildOutcome, error) {
	if halted == nil {
		halted = func(context.Context) error { return nil }
	}
	out, _, err := checkUnits(ctx, units, maxFailures, halted)
	if err != nil {
		return out, err
	}
	for i, u := range units {
		if out[i].Status == BuildUnchanged {
			continue
		}
		if err := halted(ctx); err != nil {
			return out, err
		}
		res, err := u.run(ctx, false)
		switch {
		case errors.Is(err, errUnchanged):
			out[i] = BuildOutcome{Status: BuildUnchanged, Result: res}
		case err != nil:
			out[i] = BuildOutcome{Status: BuildFailed, Err: err}
			return out, err
		default:
			out[i] = BuildOutcome{Status: BuildPromoted, Result: res}
		}
		if (i+1)%auditFlushEvery == 0 {
			_ = s.audit.Flush(ctx)
		}
	}
	return out, nil
}

// errUnchanged is checkTarget's result for a target that holds the version
// with the same files already.
var errUnchanged = errors.New("promote: the target holds these files already")

// checkTarget is what the commit of a hosted version would find in the
// target: a version there already, or one that clients take for the same.
func (s *Service) checkTarget(ctx context.Context, req Request, dst Repository, name, ver string, files []meta.HostedFile, document bool) error {
	if err := s.checkEqual(ctx, req, dst, name, ver); err != nil {
		return err
	}
	_, err := s.store.GetHostedVersion(ctx, req.To, name, ver)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("promote: %s: %w", req.To, err)
	}
	held, err := s.versionFiles(ctx, req.To, name, ver)
	if err != nil {
		return err
	}
	switch {
	case slices.EqualFunc(held, files, func(a, b meta.HostedFile) bool { return a.Path == b.Path && a.Digest == b.Digest }):
		return errUnchanged
	case document || dst.Config.Hosted.Deployment == config.DeployAllowRedeploy:
		return nil
	}
	return alreadyHeld(req.To, name, ver, dst)
}

// checkTags is what the commit of an image would find of its tags in the
// target: an immutable one that names another image.
func (s *Service) checkTags(ctx context.Context, p meta.OCIPromotion) error {
	for _, t := range p.Tags {
		if t.MoveTag {
			continue
		}
		d, err := s.store.GetOCITag(ctx, p.To, p.Name, t.Tag)
		switch {
		case errors.Is(err, meta.ErrNotFound):
		case err != nil:
			return fmt.Errorf("promote: %s: %w", p.To, err)
		case d != t.Digest:
			return immutableTag(p.Name, t.Tag, p.To, d)
		}
	}
	return nil
}

func immutableTag(name, tag, to string, d blob.Digest) error {
	return fmt.Errorf("%w: tag %s:%s of repository %s is immutable (oci.immutable_tags) and points at %s", ErrConflict, name, tag, to, d)
}

package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ErrNotYankable is wrapped by errors for a yank in a repository of a
// format whose own client yanks (cargo yank, npm deprecate, nuget delete):
// only a PyPI release is yanked here (ADR 0154).
var ErrNotYankable = errors.New("only a release of a hosted pypi repository is yanked here; other formats' clients do it")

// YankHostedRelease yanks version of the project name in the hosted pypi
// repository by.Repo (PEP 592) with reason ("" for none), or with yank
// false takes the yank back, and audits it as the format handler does. The
// caller has authorized it. A reason pypi.CheckYankReason refuses is an
// error wrapping meta.ErrInvalid; a read-only repository is
// ErrContentReadOnly; another format's is ErrNotYankable.
func (s *Service) YankHostedRelease(ctx context.Context, by audit.Request, name, version, reason string, yank bool) error {
	r, err := s.hostedRepository(ctx, by.Repo)
	if err != nil {
		return err
	}
	if r.Config.Format != config.FormatPyPI {
		return fmt.Errorf("admin: yank in %q: %w", by.Repo, ErrNotYankable)
	}
	if r.Config.Hosted != nil && r.Config.Hosted.Deployment == config.DeployReadOnly {
		return fmt.Errorf("admin: yank in %q: %w", by.Repo, ErrContentReadOnly)
	}
	mark, what := "", "unyanked "+name+" "+version
	if yank {
		if err := pypi.CheckYankReason(reason); err != nil {
			return fmt.Errorf("%w: %w", meta.ErrInvalid, err)
		}
		mark, what = pypi.YankMark(reason), "yanked "+name+" "+version
		if reason != "" {
			what += ": " + reason
		}
	}
	if err := s.hosted.SetHostedDeprecated(ctx, by.Repo, name, version, mark); err != nil {
		return hostedStoreError(err, "yank %q %s in %q", name, version, by.Repo)
	}
	if s.audit == nil {
		return nil
	}
	co := coord.Coordinates{Ecosystem: r.Config.Ecosystem(), Name: name, Version: version}
	if err := s.audit.Activity(ctx, by, audit.Activity{Action: meta.ActionHostedDeprecate, Coordinates: co, Reason: what}); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit yank", slog.String("repo", by.Repo),
			slog.String("coords", co.String()), slog.String("error", err.Error()))
	}
	return nil
}

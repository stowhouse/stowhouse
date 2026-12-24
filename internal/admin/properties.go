package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ErrContentReadOnly is wrapped by errors for a change of the properties of
// a repository whose hosted.deployment is read_only, a replica among them:
// the next change of the version on its source would undo it.
var ErrContentReadOnly = errors.New("the repository is read-only (hosted.deployment: " + config.DeployReadOnly + ")")

// PropertyUnit returns an error wrapping meta.ErrInvalid unless repository
// repo keeps custom properties for what version names (ADR 0098): those of
// a version, or, version "", those of a generic repository's file.
func PropertyUnit(repo config.Repository, version string) error {
	switch {
	case repo.Format == config.FormatOCI:
		return fmt.Errorf("%w: an image has no properties here: give it annotations, or attach an artifact to it", meta.ErrInvalid)
	case repo.Format == config.FormatGeneric && version != "":
		return fmt.Errorf("%w: the files of a generic repository have no version: name the file, .../properties/<path>", meta.ErrInvalid)
	case repo.Format != config.FormatGeneric && version == "":
		return fmt.Errorf("%w: properties belong to a version, not to one of its files: name the version, .../packages/<name>/versions/<version>/properties", meta.ErrInvalid)
	}
	return nil
}

// ChangeHostedProperties applies c to the properties of a version of
// package name in the hosted repository by.Repo, or with version "" of the
// generic file at the path name, and audits what changed as by.Principal.
// The caller has authorized the write.
//
// The event names keys and no values: the log is kept longer than what it
// tells of, and a value somebody should not have written could not be taken
// out of it.
func (s *Service) ChangeHostedProperties(ctx context.Context, by audit.Request, name, version string, c meta.PropertyChange) (meta.Properties, error) {
	r, err := s.hostedRepository(ctx, by.Repo)
	if err != nil {
		return nil, err
	}
	if err := PropertyUnit(r.Config, version); err != nil {
		return nil, err
	}
	if r.Config.Hosted != nil && r.Config.Hosted.Deployment == config.DeployReadOnly {
		return nil, fmt.Errorf("admin: properties in %q: %w", by.Repo, ErrContentReadOnly)
	}
	res, err := s.hosted.ChangeHostedProperties(ctx, by.Repo, name, version, c)
	switch {
	case errors.Is(err, meta.ErrInvalid):
		return nil, err
	case err != nil:
		return nil, hostedStoreError(err, "properties of %q %s in %q", name, version, by.Repo)
	}
	if !res.Changed || s.audit == nil {
		return res.Properties, nil
	}
	co := coord.Coordinates{Ecosystem: r.Config.Ecosystem(), Name: name, Version: version}
	if err := s.audit.Activity(ctx, by, audit.Activity{Action: meta.ActionHostedProperties, Coordinates: co, Reason: propertyReason(res)}); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit properties", slog.String("repo", by.Repo),
			slog.String("coords", co.String()), slog.String("error", err.Error()))
	}
	return res.Properties, nil
}

// propertyReason says which keys a change set and which it removed.
func propertyReason(res meta.PropertyResult) string {
	set, removed := maps.Clone(res.Properties), maps.Clone(res.Before)
	maps.DeleteFunc(set, func(k, v string) bool { old, ok := res.Before[k]; return ok && old == v })
	maps.DeleteFunc(removed, func(k, _ string) bool { _, ok := res.Properties[k]; return ok })
	var parts []string
	if len(set) > 0 {
		parts = append(parts, "set the properties "+strings.Join(set.Keys(), ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "removed the properties "+strings.Join(removed.Keys(), ", "))
	}
	return strings.Join(parts, "; ")
}

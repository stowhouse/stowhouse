package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// ErrHeldNameNotFound is wrapped by errors for a held name that does not
// exist.
var ErrHeldNameNotFound = errors.New("no such held name")

// HeldNameAuthority is the local review source, told about every decision
// so it applies on this replica at once (ADR 0032, as amended).
type HeldNameAuthority interface {
	ApplyHeldName(h meta.HeldName)
}

func (s *Service) heldNameStore() (meta.HeldNames, error) {
	if s.held == nil {
		return nil, errors.New("admin: held names are not available")
	}
	return s.held, nil
}

// HeldNames returns the held names f selects, newest first.
func (s *Service) HeldNames(ctx context.Context, f meta.HeldNameFilter) ([]meta.HeldName, error) {
	st, err := s.heldNameStore()
	if err != nil {
		return nil, err
	}
	hs, err := st.ListHeldNames(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("admin: list held names: %w", err)
	}
	return hs, nil
}

// HeldName returns one held name.
func (s *Service) HeldName(ctx context.Context, id int64) (meta.HeldName, error) {
	st, err := s.heldNameStore()
	if err != nil {
		return meta.HeldName{}, err
	}
	h, err := st.GetHeldName(ctx, id)
	if errors.Is(err, meta.ErrNotFound) {
		return meta.HeldName{}, fmt.Errorf("admin: held name %d: %w", id, ErrHeldNameNotFound)
	}
	if err != nil {
		return meta.HeldName{}, fmt.Errorf("admin: held name %d: %w", id, err)
	}
	return h, nil
}

// DecideHeldName stores actor's decision (meta.HeldApproved or
// meta.HeldRefused) about the held name id, applies it on this replica at
// once and audits it. A decision equal to the stored one (with the same
// note) writes and audits nothing, so a retry is safe.
func (s *Service) DecideHeldName(ctx context.Context, actor string, id int64, decision, note string) (meta.HeldName, error) {
	st, err := s.heldNameStore()
	if err != nil {
		return meta.HeldName{}, err
	}
	h, changed, err := st.DecideHeldName(ctx, meta.HeldNameDecision{ID: id, Decision: decision, Actor: actor, Note: note, Time: s.now()})
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.HeldName{}, fmt.Errorf("admin: decide held name %d: %w", id, ErrHeldNameNotFound)
	case err != nil:
		return meta.HeldName{}, fmt.Errorf("admin: decide held name %d: %w", id, err)
	case !changed:
		return h, nil
	}
	if s.heldAuthority != nil {
		s.heldAuthority.ApplyHeldName(h)
	}
	if s.audit != nil {
		action, verb := meta.ActionHeldNameApprove, "approved"
		if decision == meta.HeldRefused {
			action, verb = meta.ActionHeldNameRefuse, "refused"
		}
		reason := fmt.Sprintf("%s held name %s (one edit from internal name %q) through the admin API", verb, h.Name, h.SimilarTo)
		if note != "" {
			reason += ": " + note
		}
		err := s.audit.Activity(ctx, audit.Request{Repo: h.Repo, Principal: actor}, audit.Activity{
			Action: action, Coordinates: coord.Coordinates{Ecosystem: h.Ecosystem, Name: h.Name}, Rule: h.Rule, Reason: reason,
		})
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "admin: audit held name decision", slog.Int64("id", id),
				slog.String("name", h.Name), slog.String("error", err.Error()))
		}
	}
	return h, nil
}

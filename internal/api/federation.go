package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Runtime federation rules (ADR 0023) under /api/v1/federation: list,
// get, create, replace (If-Match), delete (If-Match) and history, and the
// export at /api/v1/export/federation, shaped like the rule routes.
// Reading them is ActionRead; writing ActionFederation; exporting
// ActionExport.

var (
	// ErrFederationStale is ErrStale for a federation rule. It wraps
	// ErrStale.
	ErrFederationStale error = &kindError{"federation rule changed since it was read; fetch it again and retry with its current version", ErrStale}
	// ErrFederationPreconditionRequired is ErrPreconditionRequired for a
	// federation rule. It wraps ErrPreconditionRequired.
	ErrFederationPreconditionRequired error = &kindError{"If-Match with the federation rule's version (its ETag) is required", ErrPreconditionRequired}
)

// federationStale marks a lost version check as ErrFederationStale.
func federationStale(err error) error {
	if errors.Is(err, admin.ErrFederationConflict) {
		return fmt.Errorf("%w: %w", ErrFederationStale, err)
	}
	return err
}

// ListFederation returns every federation rule: the file's, then the
// runtime ones.
func (s *Service) ListFederation(ctx context.Context, id session.Identity) ([]admin.FederationRule, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	return s.admin.ListFederation(ctx)
}

// GetFederation returns one federation rule.
func (s *Service) GetFederation(ctx context.Context, id session.Identity, name string) (admin.FederationRule, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return admin.FederationRule{}, err
	}
	return s.admin.GetFederation(ctx, name)
}

// CreateFederation creates a runtime federation rule.
func (s *Service) CreateFederation(ctx context.Context, id session.Identity, spec config.FederationRule) (admin.FederationRule, error) {
	if err := Authorize(id, ActionFederation); err != nil {
		return admin.FederationRule{}, err
	}
	return s.admin.CreateFederation(ctx, id.Principal, spec)
}

// UpdateFederation replaces the runtime federation rule name, which must be
// at version (> 0).
func (s *Service) UpdateFederation(ctx context.Context, id session.Identity, name string, version int64, spec config.FederationRule) (admin.FederationRule, error) {
	if err := Authorize(id, ActionFederation); err != nil {
		return admin.FederationRule{}, err
	}
	if version <= 0 {
		return admin.FederationRule{}, fmt.Errorf("api: update federation rule %q: %w", name, ErrFederationPreconditionRequired)
	}
	r, err := s.admin.UpdateFederation(ctx, id.Principal, name, version, spec)
	return r, federationStale(err)
}

// DeleteFederation deletes the runtime federation rule name, which must be
// at version (> 0).
func (s *Service) DeleteFederation(ctx context.Context, id session.Identity, name string, version int64) error {
	if err := Authorize(id, ActionFederation); err != nil {
		return err
	}
	if version <= 0 {
		return fmt.Errorf("api: delete federation rule %q: %w", name, ErrFederationPreconditionRequired)
	}
	return federationStale(s.admin.DeleteFederation(ctx, id.Principal, name, version))
}

// FederationHistory returns up to limit changes of the federation rule
// name, newest first. A name that is neither a rule now nor has any
// history is not found.
func (s *Service) FederationHistory(ctx context.Context, id session.Identity, name string, limit int) ([]admin.FederationChange, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	changes, err := s.admin.FederationHistory(ctx, name, limit)
	if err != nil || len(changes) > 0 {
		return changes, err
	}
	if _, err := s.admin.GetFederation(ctx, name); err != nil {
		return nil, err
	}
	return changes, nil
}

// ExportFederation returns the runtime federation rules as a configuration
// file's auth: block (admins only, as Export).
func (s *Service) ExportFederation(ctx context.Context, id session.Identity) ([]byte, error) {
	if err := Authorize(id, ActionExport); err != nil {
		return nil, err
	}
	return s.admin.ExportFederation(ctx)
}

type federationJSON struct {
	Name   string          `json:"name"`
	Source string          `json:"source"`
	Config json.RawMessage `json:"config"`
	// Version and the change fields are for runtime rules.
	Version   int64     `json:"version,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	Problem   string    `json:"problem,omitempty"`
	// Shadowed marks a stored runtime rule whose name a file rule has
	// taken: not applied, listed so that it can be deleted.
	Shadowed bool `json:"shadowed,omitempty"`
}

// federationSpecJSON encodes a rule with the file's field names, or null
// for one that could not be decoded.
func federationSpecJSON(r config.FederationRule) (json.RawMessage, error) {
	if r.Name == "" {
		return json.RawMessage("null"), nil
	}
	return config.MarshalFederationRuleJSON(r)
}

func toFederationJSON(r admin.FederationRule) (federationJSON, error) {
	spec, err := federationSpecJSON(r.Config)
	if err != nil {
		return federationJSON{}, err
	}
	return federationJSON{
		Name: r.Name, Source: r.Source, Config: spec, Version: r.Version,
		CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt, Problem: r.Problem,
		Shadowed: r.Shadowed,
	}, nil
}

// readFederation reads a federation rule from a JSON body: the file's
// field names, unknown fields refused (config.ParseFederationRuleJSON).
func readFederation(w http.ResponseWriter, r *http.Request) (config.FederationRule, error) {
	b, err := readJSONBody(w, r)
	if err != nil {
		return config.FederationRule{}, err
	}
	return config.ParseFederationRuleJSON(b)
}

func (h *Handler) listFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rules, err := h.svc.ListFederation(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Rules []federationJSON `json:"rules"`
	}{Rules: make([]federationJSON, 0, len(rules))}
	for _, x := range rules {
		j, err := toFederationJSON(x)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		out.Rules = append(out.Rules, j)
	}
	writeJSON(w, http.StatusOK, out)
}

// writeFederation writes one rule with its ETag when it has a version.
func (h *Handler) writeFederation(w http.ResponseWriter, r *http.Request, status int, rule admin.FederationRule) {
	j, err := toFederationJSON(rule)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if rule.Version > 0 {
		w.Header().Set("ETag", etag(rule.Version))
	}
	if status == http.StatusCreated {
		w.Header().Set("Location", Prefix+"federation/"+url.PathEscape(rule.Name))
	}
	writeJSON(w, status, j)
}

func (h *Handler) getFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, err := h.svc.GetFederation(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeFederation(w, r, http.StatusOK, rule)
}

// createFederation authorizes before reading the body, as createRule.
func (h *Handler) createFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionFederation); err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readFederation(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	rule, err := h.svc.CreateFederation(r.Context(), id, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeFederation(w, r, http.StatusCreated, rule)
}

func (h *Handler) updateFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := Authorize(id, ActionFederation); err != nil {
		h.fail(w, r, err)
		return
	}
	version, err := ifMatch(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	spec, err := readFederation(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	rule, err := h.svc.UpdateFederation(r.Context(), id, r.PathValue("name"), version, spec)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.writeFederation(w, r, http.StatusOK, rule)
}

func (h *Handler) deleteFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	err := Authorize(id, ActionFederation)
	var version int64
	if err == nil {
		version, err = ifMatch(r)
	}
	if err == nil {
		err = h.svc.DeleteFederation(r.Context(), id, r.PathValue("name"), version)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) federationHistory(w http.ResponseWriter, r *http.Request, id session.Identity) {
	limit, err := historyLimit(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	name := r.PathValue("name")
	changes, err := h.svc.FederationHistory(r.Context(), id, name, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Rule    string       `json:"rule"`
		Changes []changeJSON `json:"changes"`
	}{Rule: name, Changes: make([]changeJSON, 0, len(changes))}
	for _, c := range changes {
		spec, err := federationSpecJSON(c.Config)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		out.Changes = append(out.Changes, changeJSON{ID: c.ID, Action: c.Action, Actor: c.Actor, Time: c.Time, Config: spec})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) exportFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := h.svc.ExportFederation(r.Context(), id)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeYAML(w, "federation.yaml", b)
}

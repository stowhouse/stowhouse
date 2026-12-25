package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/inspect"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// Inspections is the state of content inspection (ADR 0140): whether it
// runs, how many artifacts it has looked at by outcome, and the latest
// records.
type Inspections struct {
	// Enabled and Secrets are inspect.enabled and inspect.secrets;
	// Repositories the repositories it reads now.
	Enabled      bool
	Secrets      bool
	Repositories []string
	// Extractor is the version of the inspection this server runs.
	Extractor int
	// Counts is the number of records by state, with every state present.
	Counts map[string]int64
	// Records are the latest records the query selects.
	Records []meta.Inspection
}

// Inspections returns the state of content inspection and its latest
// records, those of state when it is set, at most limit (0 for
// DefaultPageLimit). The records name packages of every repository, so
// only who may read the audit log reads them.
func (s *Service) Inspections(ctx context.Context, id session.Identity, state string, limit int) (Inspections, error) {
	if err := Authorize(id, ActionAudit); err != nil {
		return Inspections{}, err
	}
	if err := oneOf("state", state, meta.InspectionStates); err != nil {
		return Inspections{}, err
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return Inspections{}, err
	}
	out := Inspections{Enabled: s.cfg.Inspect.Enabled, Secrets: s.secretsEnabled(), Repositories: []string{}, Extractor: inspect.Extractor,
		Counts: map[string]int64{}}
	repos, err := s.admin.List(ctx)
	if err != nil {
		return Inspections{}, err
	}
	for _, r := range repos {
		if s.cfg.Inspect.Inspects(r.Config) {
			out.Repositories = append(out.Repositories, r.Config.Name)
		}
	}
	counts, err := s.store.CountInspections(ctx)
	if err != nil {
		return Inspections{}, fmt.Errorf("api: inspections: %w", err)
	}
	for _, st := range meta.InspectionStates {
		out.Counts[st] = counts[st]
	}
	if out.Records, err = s.store.ListInspections(ctx, meta.InspectionFilter{State: state, Limit: limit}); err != nil {
		return Inspections{}, fmt.Errorf("api: inspections: %w", err)
	}
	return out, nil
}

type inspectionJSON struct {
	Format         string    `json:"format"`
	Package        string    `json:"package"`
	Version        string    `json:"version"`
	ArtifactDigest string    `json:"artifact_digest"`
	State          string    `json:"state"`
	Detail         string    `json:"detail,omitempty"`
	Extractor      int       `json:"extractor"`
	Components     int       `json:"components"`
	Secrets        int       `json:"secrets"`
	Attempts       int       `json:"attempts"`
	InspectedAt    time.Time `json:"inspected_at"`
}

type inspectionsJSON struct {
	Enabled        bool             `json:"enabled"`
	SecretsEnabled bool             `json:"secrets_enabled"`
	SecretsScanner string           `json:"secrets_scanner"`
	Repositories   []string         `json:"repositories"`
	Extractor      int              `json:"extractor"`
	Counts         map[string]int64 `json:"counts"`
	Inspections    []inspectionJSON `json:"inspections"`
}

// listInspections answers GET /api/v1/inspections.
func (h *Handler) listInspections(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && (limit > MaxPageLimit || limit == 0 && q.Has("limit")) {
		err = &InvalidError{Field: "limit", Msg: fmt.Sprintf("must be between 1 and %d", MaxPageLimit)}
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	in, err := h.svc.Inspections(r.Context(), id, q.Get("state"), boundedLimit(limit))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := inspectionsJSON{Enabled: in.Enabled, SecretsEnabled: in.Secrets, SecretsScanner: config.ScannerSecrets, Repositories: in.Repositories,
		Extractor: in.Extractor, Counts: in.Counts, Inspections: make([]inspectionJSON, len(in.Records))}
	for i, rec := range in.Records {
		c := rec.Coordinates
		out.Inspections[i] = inspectionJSON{Format: c.Ecosystem, Package: c.Name, Version: c.Version, ArtifactDigest: rec.ArtifactDigest.String(),
			State: rec.State, Detail: rec.Detail, Extractor: rec.Extractor, Components: rec.Components, Secrets: rec.Secrets,
			Attempts: rec.Attempts, InspectedAt: rec.InspectedAt}
	}
	writeJSON(w, http.StatusOK, out)
}

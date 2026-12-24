package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
)

// VersionSBOM is an SBOM of a version a repository holds, with its
// components and its latest vulnerability scans (ADR 0042).
type VersionSBOM struct {
	sbom.HeldSBOM
	Components []meta.SBOMComponent
	// Scans are the latest scan of the SBOM by each scanner that has
	// attempted it, ordered by scanner.
	Scans []meta.ScanResult
}

// ScanErrorRedacted replaces a failed scan's error for a reader who is not
// an admin: the error ends with the scanner's standard error, which may
// name hosts, paths or mirror URLs of the deployment.
const ScanErrorRedacted = "the last scan failed; an admin can see why"

// SBOMScans returns the latest scans of the SBOMs ids, which describe bytes
// repository repo holds (PackageSBOMs), by SBOM ID, ordered by scanner
// (ADR 0042); an SBOM never scanned has none. Only an admin
// sees a failed attempt's error; anyone else gets ScanErrorRedacted.
func (s *Service) SBOMScans(ctx context.Context, id session.Identity, repo string, ids []int64) (map[int64][]meta.ScanResult, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return nil, err
	}
	rs, err := s.store.ListScanResults(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("api: scans of sboms: %w", err)
	}
	admin := Authorize(id, ActionWrite) == nil
	out := make(map[int64][]meta.ScanResult, len(ids))
	for _, r := range rs {
		if r.Error != "" && !admin {
			r.Error = ScanErrorRedacted
		}
		out[r.SBOMID] = append(out[r.SBOMID], r)
	}
	return out, nil
}

// heldSBOMs returns the SBOMs of package name (version, or every version
// when "") that describe bytes repository repo holds (ADR 0036).
func (s *Service) heldSBOMs(ctx context.Context, id session.Identity, repo, name, version string) ([]sbom.HeldSBOM, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return nil, err
	}
	if name == "" {
		return nil, &InvalidError{Field: "package", Msg: "required"}
	}
	r, err := s.admin.Get(ctx, repo)
	if err != nil {
		return nil, err
	}
	arts, err := sbom.Artifacts(ctx, s.store, r.Config, name)
	if err != nil {
		return nil, fmt.Errorf("api: sboms of %q in %q: %w", name, repo, err)
	}
	rows, err := s.store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: r.Config.Ecosystem(), Name: name, Version: version}})
	if err != nil {
		return nil, fmt.Errorf("api: sboms of %q in %q: %w", name, repo, err)
	}
	held, err := sbom.Held(ctx, s.store, r.Config, arts, rows)
	if Limited(id) {
		// An SBOM belongs to bytes: whoever uploaded it may have done so
		// in another repository that holds them.
		for i := range held {
			held[i].CreatedBy = ""
		}
	}
	return held, err
}

// PackageSBOMs returns the SBOMs of every version of package pkg that
// describe bytes repo holds, oldest first, without their components; none
// for a group, which holds nothing of its own.
func (s *Service) PackageSBOMs(ctx context.Context, id session.Identity, repo, pkg string) ([]sbom.HeldSBOM, error) {
	held, err := s.heldSBOMs(ctx, id, repo, pkg, "")
	if errors.Is(err, sbom.ErrNoContent) {
		return []sbom.HeldSBOM{}, nil
	}
	return held, err
}

// VersionSBOMs returns the SBOMs of one version of package name that
// describe bytes repo holds, oldest first, with their components. A group
// is a validation error: ask one of its members.
func (s *Service) VersionSBOMs(ctx context.Context, id session.Identity, repo, name, version string) ([]VersionSBOM, error) {
	held, err := s.heldSBOMs(ctx, id, repo, name, version)
	if errors.Is(err, sbom.ErrNoContent) {
		return nil, &InvalidError{Field: "repo", Msg: fmt.Sprintf("%q is a group, which holds no SBOMs of its own; ask a member", repo)}
	}
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(held))
	for i, h := range held {
		ids[i] = h.ID
	}
	scans, err := s.SBOMScans(ctx, id, repo, ids)
	if err != nil {
		return nil, err
	}
	out := make([]VersionSBOM, len(held))
	for i, h := range held {
		comps, err := s.store.ListSBOMComponents(ctx, h.ID)
		if err != nil {
			return nil, fmt.Errorf("api: components of sbom %d: %w", h.ID, err)
		}
		out[i] = VersionSBOM{HeldSBOM: h, Components: comps, Scans: scans[h.ID]}
	}
	return out, nil
}

// componentJSON is one component of an SBOM.
type componentJSON struct {
	Name     string   `json:"name"`
	Version  string   `json:"version,omitempty"`
	PURL     string   `json:"purl,omitempty"`
	Licences []string `json:"licences,omitempty"`
}

// scanJSON is one scanner's latest scan of an SBOM.
type scanJSON struct {
	Scanner        string             `json:"scanner"`
	Driver         string             `json:"driver"`
	ScannerVersion string             `json:"scanner_version,omitempty"`
	DBVersion      string             `json:"db_version,omitempty"`
	ScannedAt      *time.Time         `json:"scanned_at,omitempty"`
	AttemptedAt    time.Time          `json:"attempted_at"`
	Error          string             `json:"error,omitempty"`
	Findings       []meta.ScanFinding `json:"findings"`
}

func scanToJSON(r meta.ScanResult) scanJSON {
	j := scanJSON{Scanner: r.Scanner, Driver: r.Driver, ScannerVersion: r.ScannerVersion, DBVersion: r.DBVersion,
		AttemptedAt: r.AttemptedAt, Error: r.Error, Findings: r.Findings}
	if r.Scanned() {
		at := r.ScannedAt
		j.ScannedAt = &at
	}
	return j
}

// sboms answers GET /api/v1/packages/{repo}/{name}/{version}/sbom: the
// SBOMs of the version that describe bytes the repository holds, each
// with its components and latest vulnerability scans.
func (h *Handler) sboms(w http.ResponseWriter, r *http.Request, id session.Identity) {
	repo, name, version := r.PathValue("repo"), r.PathValue("name"), r.PathValue("version")
	vs, err := h.svc.VersionSBOMs(r.Context(), id, repo, name, version)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	type sbomJSON struct {
		sbom.SummaryJSON
		Components []componentJSON `json:"components"`
		Scans      []scanJSON      `json:"scans"`
	}
	out := struct {
		Repository string     `json:"repository"`
		Package    string     `json:"package"`
		Version    string     `json:"version"`
		SBOMs      []sbomJSON `json:"sboms"`
	}{Repository: repo, Package: name, Version: version, SBOMs: make([]sbomJSON, len(vs))}
	for i, v := range vs {
		comps := make([]componentJSON, len(v.Components))
		for j, c := range v.Components {
			comps[j] = componentJSON(c)
		}
		scans := make([]scanJSON, len(v.Scans))
		for j, sc := range v.Scans {
			scans[j] = scanToJSON(sc)
		}
		out.SBOMs[i] = sbomJSON{SummaryJSON: sbom.Summary(v.SBOM, v.Path), Components: comps, Scans: scans}
	}
	writeJSON(w, http.StatusOK, out)
}

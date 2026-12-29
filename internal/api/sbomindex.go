package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
)

// SBOMFormats and SBOMSources are the values the SBOM index filters by.
var (
	SBOMFormats = []string{meta.SBOMFormatCycloneDX, meta.SBOMFormatSPDX}
	SBOMSources = []string{meta.SBOMSourceUpload, meta.SBOMSourceAttestation, meta.SBOMSourceReferrer, meta.SBOMSourceUpstream, meta.SBOMSourceGenerated}
)

// SBOMQuery selects stored SBOMs across repositories (ADR 0036, "The
// index").
type SBOMQuery struct {
	// Repo, when set, lists only that repository; a group lists its
	// members.
	Repo string
	// Format and Source, when set, are one of SBOMFormats and SBOMSources.
	Format, Source string
	// Sort is one of meta.SBOMSorts, or one with "-" before it for the
	// reverse; "" is "-created", the newest first.
	Sort string
	// Offset skips that many SBOMs; Limit is the page size, 0 meaning
	// DefaultPageLimit.
	Offset, Limit int
}

// SBOMPage is one page of the SBOM index.
type SBOMPage struct {
	SBOMs []meta.RepositorySBOM
	// Next is the Offset of the next page, or 0 on the last page.
	Next int
}

// SBOMCoverage is how much of what a repository stores has an SBOM.
type SBOMCoverage struct {
	meta.SBOMCoverage
	// Format and Type are the repository's.
	Format, Type string
}

// Percent is the share of stored versions with an SBOM, rounded down to a
// whole percent, so 100 means every one; 0 for a repository that stores
// nothing.
func (c SBOMCoverage) Percent() int {
	if c.Versions <= 0 {
		return 0
	}
	return int(c.WithSBOM * 100 / c.Versions)
}

// sbomRepositories returns the repositories an SBOM index read by id
// covers, by name order, as the store needs them: those search covers
// (searchRepositories), with how each holds its content. What a Limited
// caller may read only through a group is not covered: an SBOM or a
// finding is of a file in a named repository, and the member's name is not
// the caller's to know.
func (s *Service) sbomRepositories(ctx context.Context, id session.Identity, repo string) ([]meta.SBOMRepo, map[string]admin.Repository, error) {
	names, groups, err := s.searchRepositories(ctx, id, repo)
	if err != nil {
		return nil, nil, err
	}
	if repo != "" && len(groups) > 0 {
		// Not an empty answer, which would read as "nothing found".
		return nil, nil, &InvalidError{Field: "repo", Msg: fmt.Sprintf("%q is a group, whose SBOMs and findings are listed under its members; you can list only those you have a role on", repo)}
	}
	all, err := s.admin.List(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("api: sboms: %w", err)
	}
	byName := repositoriesByName(all)
	out := make([]meta.SBOMRepo, 0, len(names))
	for _, n := range names {
		r, ok := byName[n]
		if !ok || r.Config.Type == config.TypeGroup {
			continue
		}
		out = append(out, contentOf(r.Config))
	}
	return out, byName, nil
}

// oneOf checks that v is empty or one of allowed.
func oneOf(field, v string, allowed []string) error {
	if v == "" {
		return nil
	}
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	return &InvalidError{Field: field, Msg: fmt.Sprintf("must be one of %q", allowed)}
}

// SBOMs returns a page of the stored SBOMs that describe bytes the
// repositories id may read hold, in the order of q, without their components.
// An SBOM whose bytes several repositories hold is listed once for each.
func (s *Service) SBOMs(ctx context.Context, id session.Identity, q SBOMQuery) (SBOMPage, error) {
	if err := authorizeSome(id); err != nil {
		return SBOMPage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return SBOMPage{}, err
	}
	if q.Offset < 0 {
		return SBOMPage{}, &InvalidError{Field: "offset", Msg: "must not be negative"}
	}
	if err := oneOf("format", q.Format, SBOMFormats); err != nil {
		return SBOMPage{}, err
	}
	if err := oneOf("source", q.Source, SBOMSources); err != nil {
		return SBOMPage{}, err
	}
	sort, desc, err := parseSort(q.Sort, meta.SBOMSorts)
	if err != nil {
		return SBOMPage{}, err
	}
	repos, _, err := s.sbomRepositories(ctx, id, q.Repo)
	if err != nil {
		return SBOMPage{}, err
	}
	rows, err := s.store.ListRepositorySBOMs(ctx, meta.RepositorySBOMFilter{Repos: repos, Format: q.Format, Source: q.Source,
		Sort: sort, Desc: desc, Offset: q.Offset, Limit: limit + 1})
	if err != nil {
		return SBOMPage{}, fmt.Errorf("api: sboms: %w", err)
	}
	if Limited(id) {
		for i := range rows {
			rows[i].CreatedBy = "" // As in heldSBOMs.
		}
	}
	page := SBOMPage{SBOMs: rows}
	if len(rows) > limit {
		page.SBOMs, page.Next = rows[:limit], q.Offset+limit
	}
	return page, nil
}

// SBOMCoverage returns, for each repository id may read that holds
// content (repo alone when it is set; a group: its members), how many
// versions it stores and how many of them have an SBOM, by repository
// name.
func (s *Service) SBOMCoverage(ctx context.Context, id session.Identity, repo string) ([]SBOMCoverage, error) {
	if err := authorizeSome(id); err != nil {
		return nil, err
	}
	repos, byName, err := s.sbomRepositories(ctx, id, repo)
	if err != nil {
		return nil, err
	}
	cov, err := s.store.SBOMCoverage(ctx, repos)
	if err != nil {
		return nil, fmt.Errorf("api: sbom coverage: %w", err)
	}
	out := make([]SBOMCoverage, len(cov))
	for i, c := range cov {
		cfg := byName[c.Repo].Config
		out[i] = SBOMCoverage{SBOMCoverage: c, Format: cfg.Format, Type: cfg.Type}
	}
	return out, nil
}

// repositorySBOMJSON is an SBOM of the index: sbom.SummaryJSON's fields
// and the repository that holds the bytes it describes.
type repositorySBOMJSON struct {
	Repository     string    `json:"repository"`
	ID             int64     `json:"id"`
	Package        string    `json:"package"`
	Version        string    `json:"version"`
	Format         string    `json:"format"`
	SpecVersion    string    `json:"spec_version"`
	Name           string    `json:"name,omitempty"`
	Tool           string    `json:"tool,omitempty"`
	File           string    `json:"file,omitempty"`
	ArtifactDigest string    `json:"artifact_digest"`
	DocumentDigest string    `json:"document_digest"`
	DocumentSize   int64     `json:"document_size"`
	MediaType      string    `json:"media_type"`
	Components     int       `json:"component_count"`
	Source         string    `json:"source"`
	CreatedAt      time.Time `json:"created_at"`
	CreatedBy      string    `json:"created_by"`
}

// sbomCoverageJSON is one repository's SBOM coverage.
type sbomCoverageJSON struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	Type       string `json:"type"`
	Versions   int64  `json:"versions"`
	WithSBOM   int64  `json:"versions_with_sbom"`
	Percent    int    `json:"percent"`
}

// listSBOMs answers GET /api/v1/sboms.
func (h *Handler) listSBOMs(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	limit, err := queryInt(q, "limit")
	if err == nil && (limit > MaxPageLimit || limit == 0 && q.Has("limit")) {
		err = &InvalidError{Field: "limit", Msg: fmt.Sprintf("must be between 1 and %d", MaxPageLimit)}
	}
	var offset int64
	if err == nil {
		offset, err = queryInt(q, "offset")
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	page, err := h.svc.SBOMs(r.Context(), id, SBOMQuery{Repo: q.Get("repo"), Format: q.Get("format"), Source: q.Get("source"),
		Sort: q.Get("sort"), Offset: clampInt(offset, maxSearchOffset), Limit: clampInt(limit, MaxPageLimit)})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		SBOMs      []repositorySBOMJSON `json:"sboms"`
		NextOffset int                  `json:"next_offset,omitempty"`
	}{SBOMs: make([]repositorySBOMJSON, len(page.SBOMs)), NextOffset: page.Next}
	for i, s := range page.SBOMs {
		j := sbom.Summary(s.SBOM, s.Path)
		out.SBOMs[i] = repositorySBOMJSON{Repository: s.Repo, ID: j.ID, Package: j.Package, Version: j.Version, Format: j.Format,
			SpecVersion: j.SpecVersion, Name: j.Name, Tool: j.Tool, File: j.File, ArtifactDigest: j.ArtifactDigest,
			DocumentDigest: j.DocumentDigest, DocumentSize: j.DocumentSize, MediaType: j.MediaType, Components: j.Components,
			Source: j.Source, CreatedAt: j.CreatedAt, CreatedBy: j.CreatedBy}
	}
	writeJSON(w, http.StatusOK, out)
}

// sbomCoverage answers GET /api/v1/sboms/coverage.
func (h *Handler) sbomCoverage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	cov, err := h.svc.SBOMCoverage(r.Context(), id, r.URL.Query().Get("repo"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Repositories []sbomCoverageJSON `json:"repositories"`
	}{Repositories: make([]sbomCoverageJSON, len(cov))}
	for i, c := range cov {
		out.Repositories[i] = sbomCoverageJSON{Repository: c.Repo, Format: c.Format, Type: c.Type, Versions: c.Versions,
			WithSBOM: c.WithSBOM, Percent: c.Percent()}
	}
	writeJSON(w, http.StatusOK, out)
}

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// ComponentQuery selects components of stored SBOMs across repositories
// (ADR 0036, amendment "component search"). Name or PURL is required.
type ComponentQuery struct {
	// Name is a component's whole name, or its start followed by "*".
	Name string
	// Version is a component's version.
	Version string
	// PURL is a package URL, with or without a version; its qualifiers
	// and subpath are not compared.
	PURL string
	// Repo, when set, searches only that repository; a group searches its
	// members.
	Repo string
	// Sort is one of meta.ComponentSorts, or one with "-" before it for the
	// reverse; "" is "-created", the newest SBOM first.
	Sort string
	// Offset skips that many matches; Limit is the page size, 0 meaning
	// DefaultPageLimit.
	Offset, Limit int
}

// ComponentPage is one page of matches.
type ComponentPage struct {
	Components []meta.RepositoryComponent
	// Next is the Offset of the next page, or 0 on the last page.
	Next int
}

// filter checks q and returns the store's filter of it, without
// repositories.
func (q ComponentQuery) filter() (meta.RepositoryComponentFilter, error) {
	f := meta.RepositoryComponentFilter{Name: q.Name, Version: q.Version, PURL: q.PURL, Offset: q.Offset}
	fail := func(field, format string, args ...any) (meta.RepositoryComponentFilter, error) {
		return meta.RepositoryComponentFilter{}, &InvalidError{Field: field, Msg: fmt.Sprintf(format, args...)}
	}
	if q.Name == "" && q.PURL == "" {
		return fail("name", "a component name or a purl is required")
	}
	f.Name, f.NamePrefix = strings.CutSuffix(q.Name, "*")
	if f.NamePrefix && len(f.Name) < meta.MinComponentPrefixBytes {
		return fail("name", `needs at least %d bytes before the "*"`, meta.MinComponentPrefixBytes)
	}
	for _, v := range [][2]string{{"name", f.Name}, {"version", f.Version}, {"purl", f.PURL}} {
		if len(v[1]) > meta.MaxComponentQueryBytes {
			return fail(v[0], "must be at most %d bytes", meta.MaxComponentQueryBytes)
		}
	}
	if f.PURL != "" {
		if _, err := meta.ParseComponentPURL(f.PURL); err != nil {
			return fail("purl", "is not a package URL: %v", err)
		}
	}
	var err error
	if f.Sort, f.Desc, err = parseSort(q.Sort, meta.ComponentSorts); err != nil {
		return meta.RepositoryComponentFilter{}, err
	}
	switch {
	case q.Offset < 0:
		return fail("offset", "must not be negative")
	case q.Offset > meta.MaxComponentOffset:
		return fail("offset", "must be at most %d; narrow the search to read further", meta.MaxComponentOffset)
	}
	return f, nil
}

// Components returns a page of the components q selects, of the SBOMs that
// describe bytes the repositories id may read hold. A component of an SBOM
// whose bytes several repositories hold is listed once for each. Versions
// without a stored SBOM are not searched.
func (s *Service) Components(ctx context.Context, id session.Identity, q ComponentQuery) (ComponentPage, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return ComponentPage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return ComponentPage{}, err
	}
	f, err := q.filter()
	if err != nil {
		return ComponentPage{}, err
	}
	if f.Repos, _, err = s.sbomRepositories(ctx, id, q.Repo); err != nil {
		return ComponentPage{}, err
	}
	f.Limit = limit + 1
	rows, err := s.store.ListRepositoryComponents(ctx, f)
	switch {
	case errors.Is(err, meta.ErrComponentSearchTimeout):
		return ComponentPage{}, &InvalidError{Field: "name", Msg: "the search took too long and was given up; " +
			"give a whole name, a purl, a version or one repository"}
	case errors.Is(err, meta.ErrInvalid):
		// What filter does not check: text no database column can hold.
		return ComponentPage{}, &InvalidError{Field: "name", Msg: "name, version and purl must be valid UTF-8 without NUL"}
	case err != nil:
		return ComponentPage{}, fmt.Errorf("api: components: %w", err)
	}
	page := ComponentPage{Components: rows}
	if len(rows) > limit {
		page.Components, page.Next = rows[:limit], q.Offset+limit
	}
	return page, nil
}

// componentMatchJSON is one component found and the stored version whose
// SBOM lists it.
type componentMatchJSON struct {
	Repository     string        `json:"repository"`
	Format         string        `json:"format"`
	Package        string        `json:"package"`
	Version        string        `json:"version"`
	File           string        `json:"file,omitempty"`
	ArtifactDigest string        `json:"artifact_digest"`
	SBOMID         int64         `json:"sbom_id"`
	Component      componentJSON `json:"component"`
}

// componentsPageJSON is one page of the component search.
type componentsPageJSON struct {
	Components []componentMatchJSON `json:"components"`
	NextOffset int                  `json:"next_offset,omitempty"`
}

// searchComponents answers GET /api/v1/components.
func (h *Handler) searchComponents(w http.ResponseWriter, r *http.Request, id session.Identity) {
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
	page, err := h.svc.Components(r.Context(), id, ComponentQuery{Name: strings.TrimSpace(q.Get("name")), Version: strings.TrimSpace(q.Get("version")),
		PURL: strings.TrimSpace(q.Get("purl")), Repo: q.Get("repo"), Sort: q.Get("sort"), Offset: clampInt(offset, maxSearchOffset), Limit: clampInt(limit, MaxPageLimit)})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := componentsPageJSON{Components: make([]componentMatchJSON, len(page.Components)), NextOffset: page.Next}
	for i, c := range page.Components {
		out.Components[i] = componentMatchJSON{Repository: c.Repo, Format: c.Coordinates.Ecosystem, Package: c.Coordinates.Name,
			Version: c.Coordinates.Version, File: c.Path, ArtifactDigest: c.ArtifactDigest.String(), SBOMID: c.ID, Component: componentJSON(c.Component)}
	}
	writeJSON(w, http.StatusOK, out)
}

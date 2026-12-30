package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/vex"
)

// FindingVEX is what a VEX document says about a finding (ADR 0101): one of
// somebody whom a vulnerability rule of the repository trusts (vex_from). The
// documents of anyone else are listed with their version only (VersionVEX).
type FindingVEX struct {
	meta.VEXStatement
	// DocumentID and DocumentDigest name the document.
	DocumentID     int64
	DocumentDigest string
	// By is who sent it, "" for a Limited caller, and At when.
	By string
	At time.Time
}

// Clears reports whether, by the statement, the finding is no concern.
func (v *FindingVEX) Clears() bool { return v != nil && vex.Clears(&v.VEXStatement) }

// vexTrust knows whose VEX documents count, and reads them.
type vexTrust struct {
	store Store
	// byRule are the principals each vulnerability rule trusts, and byRepo
	// those that any rule of a repository does.
	byRule, byRepo map[string][]string
	docs           map[repoVersion][]meta.VEXDocument
}

// vexTrust reads it from the rules and repositories as they are now.
func (s *Service) vexTrust(ctx context.Context) (*vexTrust, error) {
	rules, err := s.admin.ListRuleConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: vex: %w", err)
	}
	t := &vexTrust{store: s.store, byRule: map[string][]string{}, byRepo: map[string][]string{}, docs: map[repoVersion][]meta.VEXDocument{}}
	seen := map[string]bool{}
	for _, r := range rules { // The first of a name is the one that is used.
		if p, ok := r.Config.Params.(*config.VulnerabilityParams); ok && p != nil && !seen[r.Name] && len(p.VEXFrom) > 0 {
			t.byRule[r.Name] = p.VEXFrom
		}
		seen[r.Name] = true
	}
	if len(t.byRule) == 0 {
		return t, nil
	}
	repos, err := s.admin.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: vex: %w", err)
	}
	for name, r := range repositoriesByName(repos) {
		var by []string
		for _, rule := range r.Config.Policy {
			by = append(by, t.byRule[rule]...)
		}
		if len(by) > 0 {
			slices.Sort(by)
			t.byRepo[name] = slices.Compact(by)
		}
	}
	return t, nil
}

// of returns the documents that count for version v in its repository.
func (t *vexTrust) of(ctx context.Context, v repoVersion) ([]meta.VEXDocument, error) {
	by := t.byRepo[v.repo]
	if len(by) == 0 {
		return nil, nil
	}
	docs, ok := t.docs[v]
	if !ok {
		var err error
		if docs, err = t.store.ListVEX(ctx, meta.VEXFilter{Coordinates: v.c, CreatedBy: by}); err != nil {
			return nil, fmt.Errorf("api: vex: %w", err)
		}
		t.docs[v] = docs
	}
	return docs, nil
}

// clearedFor reports whether one of docs clears r's finding for rule.
func (t *vexTrust) clearedFor(rule string, docs []meta.VEXDocument, r meta.RepositoryFinding) bool {
	by := t.byRule[rule]
	if len(by) == 0 || len(docs) == 0 {
		return false
	}
	own := slices.DeleteFunc(slices.Clone(docs), func(d meta.VEXDocument) bool { return !d.CountsFor(by) })
	_, st := vex.Match(own, r.SBOM.ArtifactDigest, r.Finding)
	return vex.Clears(st)
}

// findingVEX returns what docs say about r, as id may see it, or nil.
func findingVEX(id session.Identity, docs []meta.VEXDocument, r meta.RepositoryFinding) *FindingVEX {
	d, st := vex.Match(docs, r.SBOM.ArtifactDigest, r.Finding)
	if st == nil {
		return nil
	}
	v := &FindingVEX{VEXStatement: *st, DocumentID: d.ID, DocumentDigest: d.DocumentDigest.String(), By: d.CreatedBy, At: d.CreatedAt}
	if Limited(id) {
		v.By = ""
	}
	return v
}

// rowVEX returns findingVEX of each of rows.
func (s *Service) rowVEX(ctx context.Context, id session.Identity, rows []meta.RepositoryFinding) ([]*FindingVEX, error) {
	out := make([]*FindingVEX, len(rows))
	t, err := s.vexTrust(ctx)
	if err != nil {
		return nil, err
	}
	for i, r := range rows {
		docs, err := t.of(ctx, repoVersion{r.Repo, r.SBOM.Coordinates})
		if err != nil {
			return nil, err
		}
		out[i] = findingVEX(id, docs, r)
	}
	return out, nil
}

// VersionVEXDocument is a VEX document about bytes a repository holds.
type VersionVEXDocument struct {
	meta.VEXDocument
	// Path is the file it is about, or "" for an OCI manifest.
	Path string
	// Counts is whether a vulnerability rule of the repository trusts who
	// sent it.
	Counts bool
}

// VersionVEX returns the VEX documents attached to a version repo holds,
// whoever sent them, newest first, at most meta.MaxVEXListed. A group is a
// validation error: ask one of its members.
func (s *Service) VersionVEX(ctx context.Context, id session.Identity, repo, name, version string) ([]VersionVEXDocument, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return nil, err
	}
	r, err := s.admin.Get(ctx, repo)
	if err != nil {
		return nil, err
	}
	arts, err := sbom.Artifacts(ctx, s.store, r.Config, name)
	if errors.Is(err, sbom.ErrNoContent) {
		return nil, &InvalidError{Field: "repo", Msg: fmt.Sprintf("%q is a group, which holds no VEX documents of its own; ask a member", repo)}
	}
	if err != nil {
		return nil, fmt.Errorf("api: vex of %q in %q: %w", name, repo, err)
	}
	docs, err := s.store.ListVEX(ctx, meta.VEXFilter{Coordinates: coord.Coordinates{Ecosystem: r.Config.Ecosystem(), Name: name, Version: version}})
	if err != nil {
		return nil, fmt.Errorf("api: vex of %q in %q: %w", name, repo, err)
	}
	t, err := s.vexTrust(ctx)
	if err != nil {
		return nil, err
	}
	out := []VersionVEXDocument{}
	for _, d := range docs {
		held, err := sbom.Held(ctx, s.store, r.Config, arts, []meta.SBOM{{Coordinates: d.Coordinates, ArtifactDigest: d.ArtifactDigest}})
		if err != nil {
			return nil, fmt.Errorf("api: vex of %q in %q: %w", name, repo, err)
		}
		if len(held) == 0 {
			continue // Another repository's bytes.
		}
		v := VersionVEXDocument{VEXDocument: d, Path: held[0].Path, Counts: d.CountsFor(t.byRepo[repo])}
		if Limited(id) {
			v.CreatedBy = ""
		}
		out = append(out, v)
	}
	return out, nil
}

// vexJSON is what a VEX document says about a finding.
type vexJSON struct {
	Status         string    `json:"status"`
	Justification  string    `json:"justification,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	DocumentID     int64     `json:"document_id"`
	DocumentDigest string    `json:"document_digest"`
	StatedBy       string    `json:"stated_by,omitempty"`
	StatedAt       time.Time `json:"stated_at"`
}

func toVEXJSON(v *FindingVEX) *vexJSON {
	if v == nil {
		return nil
	}
	return &vexJSON{Status: v.Status, Justification: v.Justification, Detail: v.Detail, DocumentID: v.DocumentID, DocumentDigest: v.DocumentDigest,
		StatedBy: v.By, StatedAt: v.At}
}

// vexCSVHeader are the columns of vexJSON in an export, after all others.
var vexCSVHeader = []string{"vex_status", "vex_justification", "vex_detail"}

func vexCSVRow(v *FindingVEX) []string {
	if v == nil {
		return []string{"", "", ""}
	}
	return []string{csvText(v.Status), csvText(v.Justification), csvText(v.Detail)}
}

// vexDocumentJSON is a VEX document of a version.
type vexDocumentJSON struct {
	vex.SummaryJSON
	Counts     bool                `json:"counts"`
	Statements []meta.VEXStatement `json:"statements"`
}

// versionVEXJSON is the answer of listVEX.
type versionVEXJSON struct {
	Repository string            `json:"repository"`
	Package    string            `json:"package"`
	Version    string            `json:"version"`
	Documents  []vexDocumentJSON `json:"documents"`
}

// listVEX answers GET /api/v1/packages/{repo}/{name}/{version}/vex.
func (h *Handler) listVEX(w http.ResponseWriter, r *http.Request, id session.Identity) {
	out := versionVEXJSON{Repository: r.PathValue("repo"), Package: r.PathValue("name"), Version: r.PathValue("version"), Documents: []vexDocumentJSON{}}
	docs, err := h.svc.VersionVEX(r.Context(), id, out.Repository, out.Package, out.Version)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	for _, d := range docs {
		out.Documents = append(out.Documents, vexDocumentJSON{SummaryJSON: vex.Summary(d.VEXDocument, d.Path), Counts: d.Counts, Statements: d.Statements})
	}
	writeJSON(w, http.StatusOK, out)
}

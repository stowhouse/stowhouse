package ui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The workload identity pages show the federation rules (ADR 0023) of both
// sources and let an admin create, replace and delete runtime ones. They
// call the same Service methods as /api/v1/federation, so authorization,
// validation and audit are the API's. Unlike runtime repositories and
// rules, runtime federation rules do not depend on
// runtime_repositories.enabled (the API takes them either way, as it does
// robot tokens), so the pages do not check it either.
//
// A rule is edited as JSON only, in the file's field names, the way the
// remote JSON mode works: there are too many optional, issuer-specific
// fields for a form to stay honest, and ParseFederationRuleJSON refuses
// unknown fields, so a typo is an error rather than a dropped setting.

// Paths of the workload identity pages.
const (
	// FederationPath lists the federation rules; a rule's pages are under
	// it. NewFederationPath is a fixed segment there, so a rule named
	// "new" has no page of its own in the UI (the API still serves it).
	FederationPath = "/ui/federation"
	// NewFederationPath creates a runtime federation rule.
	NewFederationPath = FederationPath + "/new"
	// ExportFederationDownloadPath serves the runtime federation rules'
	// YAML as a file download.
	ExportFederationDownloadPath = "/ui/export-federation.yaml"
)

// federationRoutes returns the pages for workload identity federation rules.
func (h *Handler) federationRoutes() []route {
	return []route{
		{"GET " + FederationPath, h.federationList},
		{"GET " + NewFederationPath, h.newFederation},
		{"POST " + NewFederationPath, h.createFederation},
		{"GET " + FederationPath + "/{name}", h.federationRule},
		{"GET " + FederationPath + "/{name}/edit", h.editFederation},
		{"POST " + FederationPath + "/{name}/edit", h.updateFederation},
		{"GET " + FederationPath + "/{name}/delete", h.deleteFederationForm},
		{"POST " + FederationPath + "/{name}/delete", h.removeFederation},
		{"GET " + ExportFederationDownloadPath, h.exportFederationDownload},
	}
}

// fedPath returns the path of a federation rule's page, or of one of its
// subpages.
func fedPath(name string, sub ...string) string {
	p := FederationPath + "/" + url.PathEscape(name)
	for _, s := range sub {
		p += "/" + s
	}
	return p
}

// fedFail answers an error from a federation Service call, with a plain
// message for a rule that does not exist.
func (h *Handler) fedFail(w http.ResponseWriter, r *http.Request, id session.Identity, err error) {
	if errors.Is(err, admin.ErrFederationNotFound) {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "There is no such workload identity rule."})
		return
	}
	h.fail(w, r, id, err)
}

type federationListPage struct {
	Rules []admin.FederationRule
}

func (h *Handler) federationList(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rules, err := h.svc.ListFederation(r.Context(), id)
	if err != nil {
		h.fedFail(w, r, id, err)
		return
	}
	v := view{Title: "Workload identity", Nav: "federation", ID: id, Page: federationListPage{Rules: rules}}
	if r.URL.Query().Get("done") == "deleted" {
		v.Notice = fmt.Sprintf("Rule deleted. This replica refuses its workloads now; every other replica within %s.", h.cfg.RuntimeRepositories.PollInterval.Std())
	}
	h.render(w, r, http.StatusOK, "federation.html", v)
}

type federationPage struct {
	Rule    admin.FederationRule
	History []fedChange
	// Writable is whether the rule can be edited and deleted here: a
	// runtime rule.
	Writable bool
	// Shadowed is the stored runtime rule of this name that the file
	// rule shown hides, which can only be deleted.
	Shadowed *admin.FederationRule
}

// fedChange is one history entry with its rule as indented JSON.
type fedChange struct {
	admin.FederationChange
	JSON string
}

func (h *Handler) federationRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	rule, err := h.svc.GetFederation(ctx, id, r.PathValue("name"))
	if err != nil {
		h.fedFail(w, r, id, err)
		return
	}
	p := federationPage{Rule: rule, Writable: rule.Source == admin.SourceRuntime}
	if rule.Source == admin.SourceFile {
		if p.Shadowed, err = h.shadowedFederation(r, id, rule.Name); err != nil {
			h.fedFail(w, r, id, err)
			return
		}
	}
	changes, err := h.svc.FederationHistory(ctx, id, rule.Name, historyLimit)
	if err != nil {
		h.fedFail(w, r, id, err)
		return
	}
	for _, c := range changes {
		p.History = append(p.History, fedChange{FederationChange: c, JSON: fedJSON(c.Config)})
	}
	v := view{Title: rule.Name, Nav: "federation", ID: id, Page: p}
	poll := h.cfg.RuntimeRepositories.PollInterval.Std()
	switch r.URL.Query().Get("done") {
	case "created":
		v.Notice = fmt.Sprintf("Rule created. This replica admits matching workloads now; every other replica within %s.", poll)
	case "updated":
		v.Notice = fmt.Sprintf("Rule saved. This replica applies it now; every other replica within %s.", poll)
	}
	h.render(w, r, http.StatusOK, "federationrule.html", v)
}

// shadowedFederation returns the stored runtime rule named name that a
// file rule hides, or nil. GetFederation returns the file's rule for the
// name, so only the list shows the stored one.
func (h *Handler) shadowedFederation(r *http.Request, id session.Identity, name string) (*admin.FederationRule, error) {
	rules, err := h.svc.ListFederation(r.Context(), id)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(rules, func(x admin.FederationRule) bool { return x.Shadowed && x.Name == name })
	if i < 0 {
		return nil, nil
	}
	return &rules[i], nil
}

// fedJSON returns rule as indented JSON in the file's field names, or ""
// for a history entry whose stored rule did not decode.
func fedJSON(rule config.FederationRule) string {
	if rule.Name == "" {
		return ""
	}
	b, err := config.MarshalFederationRuleJSON(rule)
	if err != nil {
		return ""
	}
	return indentJSON(b)
}

// federationEditPage is the data of federationedit.html.
type federationEditPage struct {
	// Edit is set for an edit, which carries Version and keeps Name.
	Edit    bool
	Name    string
	Action  string
	Version string
	// Spec is the JSON shown: the stored rule, a starting skeleton, or the
	// text as the admin submitted it.
	Spec string
	// Errors are the problems with the submitted text, each prefixed by
	// the field path it concerns.
	Errors []string
	// Conflict is set when the rule changed since the page was rendered.
	Conflict bool
}

func federationEditView(id session.Identity, p federationEditPage) view {
	title := "New workload identity rule"
	p.Action = NewFederationPath
	if p.Edit {
		title = "Edit " + p.Name
		p.Action = fedPath(p.Name, "edit")
	}
	return view{Title: title, Nav: "federation", ID: id, Page: p}
}

// federationSkeleton is the starting text of a new rule: a GitHub Actions
// rule with the owner pinned by ID, as docs/operations.md recommends, so
// the admin sees the field names and the shape of claims.
func (h *Handler) federationSkeleton() string {
	repo := "npm-internal"
	if len(h.cfg.Repositories) > 0 {
		repo = h.cfg.Repositories[0].Name
	}
	audience := h.cfg.Server.BaseURL
	if audience == "" {
		audience = "https://stowhouse.example.com"
	}
	b, err := config.MarshalFederationRuleJSON(config.FederationRule{
		Name: "ci-release", Issuer: config.GitHubActionsIssuer, Audience: audience,
		MaxTokenLifetime: config.Duration(config.DefaultMaxTokenLifetime),
		Claims: map[string]config.ClaimPatterns{
			"repository_owner_id": {"1234567"}, "repository": {"acme/app"}, "ref": {"refs/heads/main"},
		},
		Repositories: []string{repo}, Scopes: []string{config.ScopeRead},
	})
	if err != nil {
		return "{}"
	}
	return indentJSON(b)
}

// mayChangeFederation answers a caller who may not write federation rules.
func (h *Handler) mayChangeFederation(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if err := api.Authorize(id, api.ActionFederation); err != nil {
		h.fail(w, r, id, err)
		return false
	}
	return true
}

func (h *Handler) newFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if !h.mayChangeFederation(w, r, id) {
		return
	}
	h.render(w, r, http.StatusOK, "federationedit.html", federationEditView(id, federationEditPage{Spec: h.federationSkeleton()}))
}

func (h *Handler) createFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if !h.mayChangeFederation(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	p := federationEditPage{Spec: r.PostForm.Get(specField)}
	spec, err := config.ParseFederationRuleJSON([]byte(p.Spec))
	if err == nil {
		var rule admin.FederationRule
		if rule, err = h.svc.CreateFederation(r.Context(), id, spec); err == nil {
			http.Redirect(w, r, fedPath(rule.Name)+"?done=created", http.StatusSeeOther)
			return
		}
	}
	h.federationEditFailed(w, r, id, p, err)
}

// runtimeFederation returns the runtime rule an edit or delete page is
// for, or answers why there is none. With shadowed, a stored rule the file
// hides counts too: it can be deleted, never edited.
func (h *Handler) runtimeFederation(w http.ResponseWriter, r *http.Request, id session.Identity, shadowed bool) (admin.FederationRule, bool) {
	if !h.mayChangeFederation(w, r, id) {
		return admin.FederationRule{}, false
	}
	rule, err := h.svc.GetFederation(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fedFail(w, r, id, err)
		return admin.FederationRule{}, false
	}
	if rule.Source == admin.SourceRuntime {
		return rule, true
	}
	if shadowed {
		s, err := h.shadowedFederation(r, id, rule.Name)
		if err != nil {
			h.fedFail(w, r, id, err)
			return admin.FederationRule{}, false
		}
		if s != nil {
			return *s, true
		}
	}
	h.fail(w, r, id, fmt.Errorf("ui: federation rule %q: %w", rule.Name, admin.ErrFederationReadOnly))
	return admin.FederationRule{}, false
}

func (h *Handler) editFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.runtimeFederation(w, r, id, false)
	if !ok {
		return
	}
	// A stored rule that no longer decodes has an empty Config; start
	// from its name so the admin can write it again.
	spec := rule.Config
	if spec.Name == "" {
		spec.Name = rule.Name
	}
	h.render(w, r, http.StatusOK, "federationedit.html", federationEditView(id, federationEditPage{Edit: true, Name: rule.Name,
		Version: strconv.FormatInt(rule.Version, 10), Spec: fedJSON(spec)}))
}

func (h *Handler) updateFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.runtimeFederation(w, r, id, false)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	p := federationEditPage{Edit: true, Name: rule.Name, Version: r.PostForm.Get("version"), Spec: r.PostForm.Get(specField)}
	// Service refuses another name in the text (an omitted one is the
	// rule's own), so the name cannot change here either.
	spec, err := config.ParseFederationRuleJSON([]byte(p.Spec))
	if err == nil {
		_, err = h.svc.UpdateFederation(r.Context(), id, rule.Name, formVersion(r.PostForm), spec)
	}
	if err != nil {
		h.federationEditFailed(w, r, id, p, err)
		return
	}
	http.Redirect(w, r, fedPath(rule.Name)+"?done=updated", http.StatusSeeOther)
}

// federationEditFailed shows the editor again after a refused write, with
// the text as submitted, as jsonFailed does for a remote.
func (h *Handler) federationEditFailed(w http.ResponseWriter, r *http.Request, id session.Identity, p federationEditPage, err error) {
	prob := api.Status(err)
	if slices.Contains([]int{http.StatusInternalServerError, http.StatusForbidden, http.StatusNotFound}, prob.Status) {
		h.fedFail(w, r, id, err)
		return
	}
	if errors.Is(err, api.ErrStale) || errors.Is(err, api.ErrPreconditionRequired) {
		p.Conflict = true
	} else if fes := api.FieldErrors(err); len(fes) > 0 {
		for _, fe := range fes {
			p.Errors = append(p.Errors, fe.Path+": "+fe.Msg)
		}
	} else {
		p.Errors = []string{prob.Message}
	}
	h.render(w, r, prob.Status, "federationedit.html", federationEditView(id, p))
}

type federationDeletePage struct {
	Rule     admin.FederationRule
	Conflict bool
}

func (h *Handler) deleteFederationForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.runtimeFederation(w, r, id, true)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "federationdelete.html", view{Title: "Delete " + rule.Name, Nav: "federation", ID: id,
		Page: federationDeletePage{Rule: rule}})
}

func (h *Handler) removeFederation(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.runtimeFederation(w, r, id, true)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	err := h.svc.DeleteFederation(r.Context(), id, rule.Name, formVersion(r.PostForm))
	switch {
	case errors.Is(err, api.ErrStale), errors.Is(err, api.ErrPreconditionRequired):
		h.render(w, r, api.Status(err).Status, "federationdelete.html", view{Title: "Delete " + rule.Name, Nav: "federation", ID: id,
			Page: federationDeletePage{Rule: rule, Conflict: true}})
	case err != nil:
		h.fedFail(w, r, id, err)
	default:
		http.Redirect(w, r, FederationPath+"?done=deleted", http.StatusSeeOther)
	}
}

// exportFederationDownload serves the runtime federation rules' YAML as a
// file to save, as exportRulesDownload does the policy rules'.
func (h *Handler) exportFederationDownload(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := h.svc.ExportFederation(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	writeYAML(w, "federation.yaml", b)
}

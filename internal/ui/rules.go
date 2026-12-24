package ui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The policy pages list the rules of both sources, show one rule with its
// history, and let an admin create, edit and delete runtime rules. They
// follow the remote pages: a plain form per write, the CSRF field, and the
// version field standing in for If-Match. A rule's pages live under
// /ui/rules/<name>; the new-rule form is /ui/policies/new so that no fixed
// segment under /ui/rules/ shadows a rule name.
//
// The file wins, so a file rule's edit page does not write: it validates
// the edit as a write would and shows it as the YAML to put in the
// configuration file, with its diff against the rule now.

type policiesPage struct {
	Rules          []admin.Rule
	RuntimeEnabled bool
}

func (h *Handler) policies(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rules, err := h.svc.ListRules(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	v := view{Title: "Policies", Nav: "policies", ID: id,
		Page: policiesPage{Rules: rules, RuntimeEnabled: h.cfg.RuntimeRepositories.Enabled}}
	if d := r.URL.Query().Get("deleted"); d != "" {
		v.Notice = fmt.Sprintf("Rule %s was deleted. Every replica stops applying it within %s.", d, h.cfg.RuntimeRepositories.PollInterval.Std())
	}
	h.render(w, r, http.StatusOK, "policies.html", v)
}

type rulePage struct {
	Rule    admin.Rule
	History []admin.RuleChange
	// Writable is whether the rule can be edited here: a runtime rule
	// with runtime state enabled.
	Writable bool
	// Params is the rule's parameter block as indented JSON, or "".
	Params string
}

func (h *Handler) rule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	rule, err := h.svc.GetRule(ctx, id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	p := rulePage{Rule: rule, Writable: rule.Source == admin.SourceRuntime && !rule.Replicated && h.cfg.RuntimeRepositories.Enabled}
	// A rule that validated encodes; if not, its Problem already says so.
	p.Params, _ = config.MarshalRuleParamsJSON(rule.Config)
	if rule.Source == admin.SourceRuntime {
		if p.History, err = h.svc.RuleHistory(ctx, id, rule.Name, historyLimit); err != nil {
			h.fail(w, r, id, err)
			return
		}
	}
	v := view{Title: rule.Name, Nav: "policies", ID: id, Page: p}
	poll := h.cfg.RuntimeRepositories.PollInterval.Std()
	switch r.URL.Query().Get("done") {
	case "created":
		v.Notice = fmt.Sprintf("Rule created. Remotes can name it now; every replica knows it within %s.", poll)
	case "updated":
		v.Notice = fmt.Sprintf("Changes saved. This replica applies them now; every other replica within %s.", poll)
	case "restored":
		v.Notice = fmt.Sprintf("Version restored. This replica applies it now; every other replica within %s.", poll)
	}
	h.render(w, r, http.StatusOK, "rule.html", v)
}

// ruleFormPage is the data of ruleform.html, the new and edit rule forms.
type ruleFormPage struct {
	// Edit is set for the edit form, which shows Rule's name without
	// letting it change.
	Edit     bool
	Rule     admin.Rule
	Action   string
	Form     ruleForm
	Types    []string
	OnErrors []string
	// Stages are the stages a rule may be limited to.
	Stages []string
	// Blocks are the parameter block keys of the rule types (ruleBlocks);
	// the parameters field is shown only when there is one.
	Blocks []string
	// Errors are field errors by field name; General the others.
	Errors  map[string]string
	General []string
	// Conflict is set when the rule changed since the form was rendered.
	Conflict bool
	// File is set for the edit form of a file rule, which proposes a
	// change to the configuration file instead of saving one.
	File bool
}

// ruleFormView builds the rule form page for f.
func ruleFormView(id session.Identity, edit bool, rule admin.Rule, f ruleForm, errs map[string]string) view {
	p := ruleFormPage{Edit: edit, Rule: rule, Form: f, Types: ruleTypes(), OnErrors: onErrorChoices, Stages: config.RuleStages,
		Blocks: ruleBlocks(), Errors: errs, Action: NewRulePath}
	title := "New rule"
	if edit {
		p.Action = rulePath(rule.Name, "edit")
		title = "Edit " + rule.Name
	}
	if rule.Source == admin.SourceFile {
		// The file may use every type, also those a runtime rule may not.
		p.File, p.Types, p.Blocks = true, config.RuleTypes(), ruleBlocksOf(config.RuleTypes())
	}
	return view{Title: title, Nav: "policies", ID: id, Page: p}
}

func (h *Handler) newRuleForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.forbidden(w, r, id) {
		return
	}
	if !h.cfg.RuntimeRepositories.Enabled {
		h.fail(w, r, id, admin.ErrDisabled)
		return
	}
	f := ruleForm{Type: config.RuleMinAge, MinAge: "72h", OnError: config.FailClosed}
	h.render(w, r, http.StatusOK, "ruleform.html", ruleFormView(id, false, admin.Rule{}, f, map[string]string{}))
}

func (h *Handler) createRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.forbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := readRuleForm(r.PostForm)
	spec, errs := f.spec()
	if len(errs) > 0 {
		h.render(w, r, http.StatusBadRequest, "ruleform.html", ruleFormView(id, false, admin.Rule{}, f, errs))
		return
	}
	rule, err := h.svc.CreateRule(r.Context(), id, spec)
	if err != nil {
		h.ruleFormFailed(w, r, id, false, admin.Rule{}, f, err)
		return
	}
	http.Redirect(w, r, rulePath(rule.Name)+"?done=created", http.StatusSeeOther)
}

// ruleFormFailed shows the rule form again after a refused write, as
// formFailed does the remote form.
func (h *Handler) ruleFormFailed(w http.ResponseWriter, r *http.Request, id session.Identity, edit bool, rule admin.Rule, f ruleForm, err error) {
	p := api.Status(err)
	if p.Status == http.StatusInternalServerError || p.Status == http.StatusForbidden || p.Status == http.StatusNotFound {
		h.fail(w, r, id, err)
		return
	}
	v := ruleFormView(id, edit, rule, f, nil)
	fp := v.Page.(ruleFormPage)
	if errors.Is(err, api.ErrStale) || errors.Is(err, api.ErrPreconditionRequired) {
		fp.Conflict, fp.Errors = true, map[string]string{}
	} else {
		fp.Errors, fp.General = ruleFormErrors(err)
	}
	v.Page = fp
	h.render(w, r, p.Status, "ruleform.html", v)
}

// editableRule returns the rule for an edit page: a file rule, or a
// runtime rule with runtime state enabled. Otherwise it answers why there
// is none to edit.
func (h *Handler) editableRule(w http.ResponseWriter, r *http.Request, id session.Identity) (admin.Rule, bool) {
	if h.forbidden(w, r, id) {
		return admin.Rule{}, false
	}
	rule, err := h.svc.GetRule(r.Context(), id, r.PathValue("name"))
	switch {
	case err != nil:
		h.fail(w, r, id, err)
		return admin.Rule{}, false
	case rule.Replicated:
		h.fail(w, r, id, fmt.Errorf("ui: rule %q: %w", rule.Name, admin.ErrRuleReplicated))
		return admin.Rule{}, false
	case rule.Source == admin.SourceRuntime && !h.cfg.RuntimeRepositories.Enabled:
		h.fail(w, r, id, admin.ErrDisabled)
		return admin.Rule{}, false
	}
	return rule, true
}

// runtimeRule returns the runtime rule for a delete page, or answers why
// there is none to delete.
func (h *Handler) runtimeRule(w http.ResponseWriter, r *http.Request, id session.Identity) (admin.Rule, bool) {
	rule, ok := h.editableRule(w, r, id)
	if ok && rule.Source != admin.SourceRuntime {
		h.fail(w, r, id, fmt.Errorf("ui: rule %q: %w", rule.Name, admin.ErrRuleReadOnly))
		return admin.Rule{}, false
	}
	return rule, ok
}

func (h *Handler) editRuleForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.editableRule(w, r, id)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "ruleform.html", ruleFormView(id, true, rule, formFromRule(rule), map[string]string{}))
}

func (h *Handler) updateRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.editableRule(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := readRuleForm(r.PostForm)
	f.Name = rule.Name
	if rule.Source == admin.SourceFile && r.PostForm.Has("revise") {
		// "Change it again" from the preview: the form with these values.
		h.render(w, r, http.StatusOK, "ruleform.html", ruleFormView(id, true, rule, f, map[string]string{}))
		return
	}
	spec, errs := f.spec()
	if len(errs) > 0 {
		h.render(w, r, http.StatusBadRequest, "ruleform.html", ruleFormView(id, true, rule, f, errs))
		return
	}
	if rule.Source == admin.SourceFile {
		h.previewFileRule(w, r, id, rule, f, spec)
		return
	}
	if _, err := h.svc.UpdateRule(r.Context(), id, rule.Name, formVersion(r.PostForm), spec); err != nil {
		h.ruleFormFailed(w, r, id, true, rule, f, err)
		return
	}
	http.Redirect(w, r, rulePath(rule.Name)+"?done=updated", http.StatusSeeOther)
}

// fileRulePage is the data of rulefile.html, a proposed edit of a file
// rule.
type fileRulePage struct {
	// Rule is the file's rule now.
	Rule admin.Rule
	Edit admin.FileRuleEdit
	Diff []diffRow
	// Changed is whether the edit differs from the rule now.
	Changed bool
	// Form is the edit as submitted, posted again by the download and
	// change-again buttons.
	Form ruleForm
	// File is the download's file name.
	File string
}

// previewFileRule answers a valid edit of a file rule: the edited rule as
// the file's YAML and its diff, or, for the download button, the YAML as a
// file. Nothing is stored or audited.
func (h *Handler) previewFileRule(w http.ResponseWriter, r *http.Request, id session.Identity, rule admin.Rule, f ruleForm, spec config.Rule) {
	e, err := h.svc.PreviewFileRule(r.Context(), id, rule.Name, spec)
	if err != nil {
		h.ruleFormFailed(w, r, id, true, rule, f, err)
		return
	}
	file := rule.Name + ".yaml"
	if r.PostForm.Has("download") {
		writeYAML(w, file, []byte(e.YAML))
		return
	}
	h.render(w, r, http.StatusOK, "rulefile.html", view{Title: "Edit " + rule.Name + " in the file", Nav: "policies", ID: id,
		Page: fileRulePage{Rule: rule, Edit: e, Diff: diffRows(e.Diff), Form: f, File: file,
			Changed: slices.ContainsFunc(e.Diff, func(l admin.DiffLine) bool { return l.Op != admin.DiffSame })}})
}

type ruleDeletePage struct {
	Rule admin.Rule
	// Version is the version the confirmation was rendered from.
	Version  int64
	Conflict bool
	// InUse is the refusal of a delete of a rule that runtime
	// repositories name, or "".
	InUse string
}

func (h *Handler) deleteRuleForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.runtimeRule(w, r, id)
	if !ok {
		return
	}
	h.render(w, r, http.StatusOK, "ruledelete.html", view{Title: "Delete " + rule.Name, Nav: "policies", ID: id,
		Page: ruleDeletePage{Rule: rule, Version: rule.Version}})
}

func (h *Handler) removeRule(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rule, ok := h.runtimeRule(w, r, id)
	if !ok {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	err := h.svc.DeleteRule(r.Context(), id, rule.Name, formVersion(r.PostForm))
	var inUse *admin.InUseError
	page := ruleDeletePage{Rule: rule, Version: rule.Version}
	switch {
	case errors.Is(err, api.ErrStale), errors.Is(err, api.ErrPreconditionRequired):
		page.Conflict = true
	case errors.As(err, &inUse):
		page.InUse = api.Status(err).Message
	case err != nil:
		h.fail(w, r, id, err)
		return
	default:
		http.Redirect(w, r, PoliciesPath+"?"+url.Values{"deleted": {rule.Name}}.Encode(), http.StatusSeeOther)
		return
	}
	h.render(w, r, api.Status(err).Status, "ruledelete.html", view{Title: "Delete " + rule.Name, Nav: "policies", ID: id, Page: page})
}

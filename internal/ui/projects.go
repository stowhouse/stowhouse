package ui

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/usage"
)

// ProjectsPath lists the projects (ADR 0156) and is the prefix of a
// project's page, /ui/projects/<key>.
const ProjectsPath = "/ui/projects"

func (h *Handler) projectRoutes() []route {
	p := ProjectsPath + "/{key}"
	return []route{
		{"GET " + ProjectsPath, h.projects},
		{"POST " + ProjectsPath, h.createProject},
		{"GET " + p, h.project},
		{"POST " + p, h.updateProject},
		{"POST " + p + "/delete", h.deleteProject},
		{"POST " + p + "/repositories", h.createProjectRepository},
		{"POST " + p + "/repositories/{name}/sharing", h.shareProjectRepository},
		{"POST " + p + "/repositories/{name}/delete", h.deleteProjectRepository},
		{"POST " + p + "/assignments", h.assignProjectRepository},
		{"POST " + p + "/assignments/{name}/remove", h.unassignProjectRepository},
		{"POST " + p + "/members", h.addProjectMember},
		{"POST " + p + "/members/{id}", h.setProjectMemberRole},
		{"POST " + p + "/members/{id}/remove", h.removeProjectMember},
		{"POST " + p + "/role-bindings", h.createProjectRoleBinding},
		{"POST " + p + "/role-bindings/{id}/delete", h.deleteProjectRoleBinding},
		{"POST " + p + "/tokens", h.createProjectToken},
		{"POST " + p + "/tokens/{name}/revoke", h.revokeProjectToken},
	}
}

func projectPath(key string) string { return ProjectsPath + "/" + url.PathEscape(key) }

// projectsPage is the list of projects the caller may see.
type projectsPage struct {
	Projects []projectRow
	// Own is whether the caller makes and deletes projects.
	Own     bool
	Form    admin.ProjectSpec
	Errors  map[string]string
	General []string
}

type projectRow struct {
	meta.Project
	Manage bool
}

var projectFields = []string{"key", "name", "description", "quota_bytes", "max_repositories"}

func (h *Handler) projectsOn() bool { return h.cfg.Projects.Enabled }

// projectsOff answers a request for a project on a server without them.
func (h *Handler) projectsOff(w http.ResponseWriter, r *http.Request, id session.Identity) bool {
	if h.projectsOn() {
		return false
	}
	h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "Projects are off on this server (projects.enabled)."})
	return true
}

func (h *Handler) renderProjects(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p projectsPage, notice string) {
	p.Own = h.svc.CanWrite(id)
	if p.Errors == nil {
		p.Errors = map[string]string{}
	}
	ps, err := h.svc.ListProjects(r.Context(), id)
	if err != nil {
		h.fail(w, r, id, err)
		return
	}
	for _, pr := range ps {
		p.Projects = append(p.Projects, projectRow{pr, api.AdministersProject(id, pr.Key)})
	}
	h.render(w, r, status, "projects.html", view{Title: "Projects", Nav: "projects", ID: id, Page: p, Notice: notice})
}

func (h *Handler) projects(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.projectsOff(w, r, id) {
		return
	}
	notice := ""
	if r.URL.Query().Get("done") == "deleted" {
		notice = "Project deleted. Its members lost what it gave, and its tokens are revoked."
	}
	h.renderProjects(w, r, id, http.StatusOK, projectsPage{}, notice)
}

// readProjectSpec reads a project's form. A number that is none is a
// problem at its field.
func readProjectSpec(f url.Values) (admin.ProjectSpec, error) {
	spec := admin.ProjectSpec{Key: strings.TrimSpace(f.Get("key")), Name: strings.TrimSpace(f.Get("name")), Description: strings.TrimSpace(f.Get("description"))}
	var errs []error
	if v := strings.TrimSpace(f.Get("quota_bytes")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			errs = append(errs, &config.FieldError{Path: "quota_bytes", Msg: "must be a whole number of bytes, or empty for none"})
		}
		spec.QuotaBytes = n
	}
	if v := strings.TrimSpace(f.Get("max_repositories")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			errs = append(errs, &config.FieldError{Path: "max_repositories", Msg: "must be a whole number, or empty for no limit"})
		}
		spec.MaxRepositories = n
	}
	return spec, errors.Join(errs...)
}

func (h *Handler) createProject(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.projectsOff(w, r, id) || h.forbidden(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	spec, err := readProjectSpec(r.PostForm)
	if err == nil {
		_, err = h.svc.CreateProject(r.Context(), id, spec)
	}
	if err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		p := projectsPage{Form: spec}
		p.Errors, p.General = accessFormErrors(err, projectFields)
		h.renderProjects(w, r, id, status, p, "")
		return
	}
	http.Redirect(w, r, projectPath(spec.Key)+"?done=created", http.StatusSeeOther) //nolint:gosec // A path on this server with a checked key in it.
}

// projectPage is one project as its members see it, and with Manage, as
// its administrators change it.
type projectPage struct {
	Project meta.Project
	// Manage is whether the caller administers the project; Own whether
	// they are an admin, who alone sets its limits, assigns repositories
	// and deletes it.
	Manage, Own  bool
	Repositories []admin.ProjectRepository
	// Others are the keys of the other projects the caller knows of, for
	// sharing.
	Others []string
	Usage  *usage.ProjectEntry
	// The rest is set for those who manage.
	Members      []admin.ProjectMember
	Groups       []meta.UserGroup
	Bindings     []admin.RoleBinding
	MoreBindings bool
	Tokens       []meta.RobotToken
	Audit        []meta.AuditEvent
	Limits       config.ProjectRepositories
	Types        []string
	Prefix       string
	// Secret is a token just made, shown once, and SecretName its name.
	Secret, SecretName string
	// Problem is why the last form was refused.
	Problem string
	Quota   string
}

func (h *Handler) loadProject(w http.ResponseWriter, r *http.Request, id session.Identity) (projectPage, bool) {
	ctx, key := r.Context(), r.PathValue("key")
	if h.projectsOff(w, r, id) {
		return projectPage{}, false
	}
	pr, err := h.svc.GetProject(ctx, id, key)
	if err != nil {
		h.fail(w, r, id, err)
		return projectPage{}, false
	}
	p := projectPage{Project: pr, Manage: api.AdministersProject(id, key), Own: h.svc.CanWrite(id), Limits: h.cfg.Projects.Repositories,
		Types: h.cfg.Projects.Repositories.AllowedTypes(), Prefix: meta.ProjectPrefix(key)}
	if pr.QuotaBytes > 0 {
		p.Quota = strconv.FormatInt(pr.QuotaBytes, 10)
	}
	fail := func(err error) (projectPage, bool) {
		h.fail(w, r, id, err)
		return projectPage{}, false
	}
	if p.Repositories, err = h.svc.ListProjectRepositories(ctx, id, key); err != nil {
		return fail(err)
	}
	all, err := h.svc.ListProjects(ctx, id)
	if err != nil {
		return fail(err)
	}
	for _, o := range all {
		if o.Key != key {
			p.Others = append(p.Others, o.Key)
		}
	}
	if h.projectUsage != nil {
		if e, err := h.projectUsage.Get(ctx, key); err == nil {
			p.Usage = &e
		} else if !errors.Is(err, meta.ErrNotFound) {
			return fail(err)
		}
	}
	if !p.Manage {
		return p, true
	}
	if p.Members, err = h.svc.ListProjectMembers(ctx, id, key); err != nil {
		return fail(err)
	}
	if p.Groups, err = h.svc.ProjectGroups(ctx, id, key); err != nil {
		return fail(err)
	}
	if p.Bindings, p.MoreBindings, err = h.svc.ListProjectRoleBindings(ctx, id, key); err != nil {
		return fail(err)
	}
	if p.Tokens, err = h.svc.ListProjectTokens(ctx, id, key); err != nil {
		return fail(err)
	}
	if p.Audit, err = h.svc.ProjectAudit(ctx, id, key, 0, 20); err != nil {
		return fail(err)
	}
	return p, true
}

func (h *Handler) renderProject(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p projectPage, notice string) {
	h.render(w, r, status, "project.html", view{Title: "Project " + p.Project.Name, Nav: "projects", ID: id, Page: p, Notice: notice})
}

var projectNotices = map[string]string{
	"created":  "Project created. Add its first members and repositories below.",
	"changed":  "Saved.",
	"repo":     "Repository created in the project.",
	"norepo":   "Repository deleted.",
	"assigned": "Repository assigned to the project. Its members have their roles on it from their next request.",
	"released": "Repository taken out of the project. Its members lost what the project gave them on it.",
	"shared":   "Sharing saved.",
	"member":   "Member added. They have what the project gives from their next request.",
	"role":     "Role changed, from the member's next request.",
	"nomember": "Member removed. They lose what the project gave at their next request.",
	"bound":    "Role binding created.",
	"unbound":  "Role binding deleted.",
	"revoked":  "Token revoked.",
}

func (h *Handler) project(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p, ok := h.loadProject(w, r, id)
	if !ok {
		return
	}
	h.renderProject(w, r, id, http.StatusOK, p, projectNotices[r.URL.Query().Get("done")])
}

// projectForm runs one of a project's forms: fn does the change, and its
// refusal for what was typed is shown on the project's page, which is
// loaded again after it.
func (h *Handler) projectForm(w http.ResponseWriter, r *http.Request, id session.Identity, done string, fn func(f url.Values) error) {
	key := r.PathValue("key")
	if h.projectsOff(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	if err := fn(r.PostForm); err != nil {
		status, ok := h.refusedForm(w, r, id, err)
		if !ok {
			return
		}
		p, ok := h.loadProject(w, r, id)
		if !ok {
			return
		}
		p.Problem = projectProblem(err)
		h.renderProject(w, r, id, status, p, "")
		return
	}
	http.Redirect(w, r, projectPath(key)+"?done="+done, http.StatusSeeOther) //nolint:gosec // A path on this server; the key named a project.
}

// projectProblem is err as a sentence for the page.
func projectProblem(err error) string {
	fes := api.FieldErrors(err)
	if len(fes) == 0 {
		return api.Status(err).Message
	}
	parts := make([]string, 0, len(fes))
	for _, fe := range fes {
		parts = append(parts, fe.Path+": "+fe.Msg)
	}
	return strings.Join(parts, "; ")
}

func (h *Handler) updateProject(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "changed", func(f url.Values) error {
		spec, err := readProjectSpec(f)
		if err != nil {
			return err
		}
		spec.Key = ""
		_, err = h.svc.UpdateProject(r.Context(), id, key, spec)
		return err
	})
}

func (h *Handler) deleteProject(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.projectsOff(w, r, id) || h.forbidden(w, r, id) {
		return
	}
	if err := h.svc.DeleteProject(r.Context(), id, r.PathValue("key")); err != nil {
		h.fail(w, r, id, err)
		return
	}
	http.Redirect(w, r, ProjectsPath+"?done=deleted", http.StatusSeeOther)
}

func (h *Handler) createProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "repo", func(f url.Values) error {
		spec := config.Repository{Name: strings.TrimSpace(f.Get("name")), Format: strings.TrimSpace(f.Get("format")), Type: strings.TrimSpace(f.Get("type"))}
		switch spec.Type {
		case config.TypeGroup:
			spec.Group = &config.Group{Members: strings.Fields(strings.ReplaceAll(f.Get("members"), ",", " "))}
		case config.TypeProxy:
			spec.Upstream.URL = strings.TrimSpace(f.Get("upstream"))
			fallthrough
		default:
			// The rules every repository of a project starts with.
			spec.Policy = slices.Clone(h.cfg.Projects.Repositories.RequiredPolicy)
		}
		_, err := h.svc.CreateProjectRepository(r.Context(), id, key, spec)
		return err
	})
}

func (h *Handler) deleteProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key, name := r.PathValue("key"), r.PathValue("name")
	h.projectForm(w, r, id, "norepo", func(url.Values) error {
		repo, err := h.svc.GetProjectRepository(r.Context(), id, key, name)
		if err != nil {
			return err
		}
		// A repository of the file has no version; the answer for it is
		// that the file defines it, not that a version is missing.
		return h.svc.DeleteProjectRepository(r.Context(), id, key, name, max(repo.Version, 1))
	})
}

func (h *Handler) shareProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key, name := r.PathValue("key"), r.PathValue("name")
	h.projectForm(w, r, id, "shared", func(f url.Values) error {
		all := f.Get("share") == "all"
		var with []string
		if f.Get("share") == "some" {
			with = strings.Fields(strings.ReplaceAll(f.Get("projects"), ",", " "))
		}
		_, err := h.svc.ShareProjectRepository(r.Context(), id, key, name, all, with)
		return err
	})
}

func (h *Handler) assignProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "assigned", func(f url.Values) error {
		_, err := h.svc.AssignProjectRepository(r.Context(), id, key, strings.TrimSpace(f.Get("repository")))
		return err
	})
}

func (h *Handler) unassignProjectRepository(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key, name := r.PathValue("key"), r.PathValue("name")
	h.projectForm(w, r, id, "released", func(url.Values) error {
		return h.svc.RemoveProjectRepository(r.Context(), id, key, name)
	})
}

// formID reads a positive whole number of a form, 0 for none.
func formID(f url.Values, name string) (int64, error) {
	v := strings.TrimSpace(f.Get(name))
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0, &config.FieldError{Path: name, Msg: "must be the number of a user or group"}
	}
	return n, nil
}

func (h *Handler) addProjectMember(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "member", func(f url.Values) error {
		user, err := formID(f, "user_id")
		if err != nil {
			return err
		}
		group, err := formID(f, "group_id")
		if err != nil {
			return err
		}
		_, err = h.svc.AddProjectMember(r.Context(), id, key, admin.ProjectMemberSpec{UserID: user, GroupID: group, Role: meta.RepositoryRole(strings.TrimSpace(f.Get("role")))})
		return err
	})
}

// pathID reads the positive number the path names, or answers that there
// is no such thing.
func pathID(r *http.Request, missing error) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		return 0, missing
	}
	return n, nil
}

func (h *Handler) setProjectMemberRole(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "role", func(f url.Values) error {
		n, err := pathID(r, admin.ErrProjectMemberNotFound)
		if err != nil {
			return err
		}
		_, err = h.svc.SetProjectMemberRole(r.Context(), id, key, n, meta.RepositoryRole(strings.TrimSpace(f.Get("role"))))
		return err
	})
}

func (h *Handler) removeProjectMember(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "nomember", func(url.Values) error {
		n, err := pathID(r, admin.ErrProjectMemberNotFound)
		if err != nil {
			return err
		}
		return h.svc.RemoveProjectMember(r.Context(), id, key, n)
	})
}

func (h *Handler) createProjectRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "bound", func(f url.Values) error {
		user, err := formID(f, "user_id")
		if err != nil {
			return err
		}
		group, err := formID(f, "group_id")
		if err != nil {
			return err
		}
		_, err = h.svc.CreateProjectRoleBinding(r.Context(), id, key, admin.RoleBindingSpec{Repository: strings.TrimSpace(f.Get("repository")),
			UserID: user, GroupID: group, ClaimValue: strings.TrimSpace(f.Get("claim_value")), Role: meta.RepositoryRole(strings.TrimSpace(f.Get("role")))})
		return err
	})
}

func (h *Handler) deleteProjectRoleBinding(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	h.projectForm(w, r, id, "unbound", func(url.Values) error {
		n, err := pathID(r, admin.ErrRoleBindingNotFound)
		if err != nil {
			return err
		}
		return h.svc.DeleteProjectRoleBinding(r.Context(), id, key, n)
	})
}

// createProjectToken makes a token of the project and shows its secret,
// once, on the project's page.
func (h *Handler) createProjectToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key := r.PathValue("key")
	if h.projectsOff(w, r, id) {
		return
	}
	if err := parseForm(w, r); err != nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusBadRequest, Message: "The form could not be read."})
		return
	}
	f := r.PostForm
	created, err := h.svc.CreateProjectToken(r.Context(), id, key, admin.TokenSpec{Name: strings.TrimSpace(f.Get("name")),
		Repositories: f["repositories"], Scopes: f["scopes"]})
	status := http.StatusOK
	if err != nil {
		var ok bool
		if status, ok = h.refusedForm(w, r, id, err); !ok {
			return
		}
	}
	p, ok := h.loadProject(w, r, id)
	if !ok {
		return
	}
	if err != nil {
		p.Problem = projectProblem(err)
	} else {
		p.Secret, p.SecretName = created.Secret, created.Token.Name
	}
	w.Header().Set("Cache-Control", "no-store")
	h.renderProject(w, r, id, status, p, "")
}

func (h *Handler) revokeProjectToken(w http.ResponseWriter, r *http.Request, id session.Identity) {
	key, name := r.PathValue("key"), r.PathValue("name")
	h.projectForm(w, r, id, "revoked", func(url.Values) error {
		_, err := h.svc.RevokeProjectToken(r.Context(), id, key, name)
		return err
	})
}

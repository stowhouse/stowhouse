package ui

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// Webhooks made at runtime, and the notification rules a user is in (ADR
// 0146).

// NotificationsPath shows a user the notification rules that can send
// them mail.
const NotificationsPath = "/ui/notifications"

func (h *Handler) runtimeWebhookRoutes() []route {
	return []route{
		{"GET " + WebhooksPath + "/new", h.newWebhookForm},
		{"POST " + WebhooksPath, h.createWebhook},
		{"GET " + WebhooksPath + "/edit/{name}", h.editWebhookForm},
		{"POST " + WebhooksPath + "/{name}", h.updateWebhook},
		{"POST " + WebhooksPath + "/{name}/delete", h.deleteWebhook},
		{"GET " + NotificationsPath, h.notificationsPage},
	}
}

// runtimeWebhooks is what the pages need beside api.RuntimeWebhooks.
type runtimeWebhooks interface {
	api.RuntimeWebhooks
	GetDefinition(name string) (webhook.Definition, int64, error)
}

type subscriber interface {
	Subscriptions(email string, roles []string) []webhook.Subscription
}

// runtimeReady is webhookReady for the pages that change webhooks.
func (h *Handler) runtimeReady(w http.ResponseWriter, r *http.Request, id session.Identity) (runtimeWebhooks, bool) {
	if !h.webhookReady(w, r, id, api.ActionWebhooks) {
		return nil, false
	}
	rt, ok := h.webhooks.(runtimeWebhooks)
	if !ok || !rt.RuntimeEnabled() {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound,
			Message: "Webhooks cannot be made here: webhooks.runtime.enabled is off. Define them in the configuration file."})
		return nil, false
	}
	return rt, true
}

type webhookFormView struct {
	// Edit is set for a change of the webhook Name at Version.
	Edit         bool
	Name         string
	Version      int64
	Def          webhook.Definition
	Repositories string
	Events       []string
	Severities   []string
	Problems     []string
}

func (h *Handler) renderWebhookForm(w http.ResponseWriter, r *http.Request, id session.Identity, status int, p webhookFormView) {
	p.Events, p.Severities = config.WebhookEvents, config.WebhookSeverities
	p.Repositories = strings.Join(p.Def.Repositories, ", ")
	if p.Def.MinSeverity == "" {
		p.Def.MinSeverity = config.DefaultWebhook().MinSeverity
	}
	title := "New webhook"
	if p.Edit {
		title = "Webhook " + p.Name
	}
	h.render(w, r, status, "webhookform.html", view{Title: title, Nav: "webhooks", ID: id, Page: p})
}

func (h *Handler) newWebhookForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if _, ok := h.runtimeReady(w, r, id); !ok {
		return
	}
	h.renderWebhookForm(w, r, id, http.StatusOK, webhookFormView{})
}

func (h *Handler) editWebhookForm(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rt, ok := h.runtimeReady(w, r, id)
	if !ok {
		return
	}
	d, version, err := rt.GetDefinition(r.PathValue("name"))
	if err != nil {
		h.failRuntimeWebhook(w, r, id, err)
		return
	}
	h.renderWebhookForm(w, r, id, http.StatusOK, webhookFormView{Edit: true, Name: d.Name, Version: version, Def: d})
}

// webhookFromForm reads a definition from the posted form.
func webhookFromForm(r *http.Request, name string) webhook.Definition {
	d := webhook.Definition{Name: name, URL: strings.TrimSpace(r.PostFormValue("url")), Events: slices.Clone(r.PostForm["events"]),
		MinSeverity: r.PostFormValue("min_severity"), BodyTemplate: strings.TrimSpace(r.PostFormValue("body_template"))}
	d.Repositories = append(d.Repositories, strings.FieldsFunc(r.PostFormValue("repositories"),
		func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' })...)
	return d
}

func (h *Handler) failRuntimeWebhook(w http.ResponseWriter, r *http.Request, id session.Identity, err error) {
	if p, ok := api.RuntimeWebhookProblem(err); ok {
		h.problem(w, r, id, p)
		return
	}
	h.fail(w, r, id, err)
}

// webhookWritten answers a create or an update: with the page that shows
// a secret the server made, once, or back at the list.
func (h *Handler) webhookWritten(w http.ResponseWriter, r *http.Request, id session.Identity, info webhook.Info, secret, done string) {
	if secret == "" {
		http.Redirect(w, r, WebhooksPath+"?"+url.Values{"webhook": {info.Name}, "done": {done}}.Encode(), http.StatusSeeOther)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, r, http.StatusOK, "webhookcreated.html", view{Title: "Webhook " + info.Name, Nav: "webhooks", ID: id,
		Page: struct {
			Name, Secret string
			Rotated      bool
		}{info.Name, secret, done == "updated"}})
}

func (h *Handler) createWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rt, ok := h.runtimeReady(w, r, id)
	if !ok {
		return
	}
	d := webhookFromForm(r, strings.TrimSpace(r.PostFormValue("name")))
	info, secret, err := rt.Create(r.Context(), id.Principal, d, strings.TrimSpace(r.PostFormValue("secret")))
	if inv := (*webhook.InvalidError)(nil); asInvalid(err, &inv) {
		d.URL = "" // Not shown again: it may hold a token.
		h.renderWebhookForm(w, r, id, http.StatusUnprocessableEntity, webhookFormView{Name: d.Name, Def: d, Problems: inv.Problems})
		return
	}
	if err != nil {
		h.failRuntimeWebhook(w, r, id, err)
		return
	}
	h.webhookWritten(w, r, id, info, secret, "created")
}

func (h *Handler) updateWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rt, ok := h.runtimeReady(w, r, id)
	if !ok {
		return
	}
	name := r.PathValue("name")
	d := webhookFromForm(r, name)
	version, _ := strconv.ParseInt(r.PostFormValue("version"), 10, 64)
	secret := strings.TrimSpace(r.PostFormValue("secret"))
	rotate := r.PostFormValue("rotate_secret") != "" || secret != ""
	info, made, err := rt.Update(r.Context(), id.Principal, d, version, rotate, secret)
	if inv := (*webhook.InvalidError)(nil); asInvalid(err, &inv) {
		d.URL = ""
		h.renderWebhookForm(w, r, id, http.StatusUnprocessableEntity, webhookFormView{Edit: true, Name: name, Version: version, Def: d, Problems: inv.Problems})
		return
	}
	if err != nil {
		h.failRuntimeWebhook(w, r, id, err)
		return
	}
	h.webhookWritten(w, r, id, info, made, "updated")
}

func (h *Handler) deleteWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rt, ok := h.runtimeReady(w, r, id)
	if !ok {
		return
	}
	version, _ := strconv.ParseInt(r.PostFormValue("version"), 10, 64)
	if err := rt.Delete(r.Context(), id.Principal, r.PathValue("name"), version); err != nil {
		h.failRuntimeWebhook(w, r, id, err)
		return
	}
	http.Redirect(w, r, WebhooksPath+"?done=deleted", http.StatusSeeOther)
}

// notificationsPage shows the caller the notification rules that can send
// them mail: recipients are chosen by admins, so this is where a user
// learns what they are in. Everybody who is signed in may see their own.
func (h *Handler) notificationsPage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	p := struct {
		Email string
		Subs  []webhook.Subscription
	}{Email: id.Email}
	if s, ok := h.webhooks.(subscriber); ok {
		var roles []string
		for _, role := range id.RepositoryRoles {
			if !slices.Contains(roles, string(role)) {
				roles = append(roles, string(role))
			}
		}
		p.Subs = s.Subscriptions(id.Email, roles)
	}
	h.render(w, r, http.StatusOK, "notifications.html", view{Title: "Notifications", ID: id, Page: p})
}

// asInvalid reports whether err is a definition's problems.
func asInvalid(err error, inv **webhook.InvalidError) bool { return errors.As(err, inv) }

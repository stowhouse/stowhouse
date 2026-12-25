package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// WebhooksPath lists the webhooks and their deliveries (ADR 0068); a
// delivery is under it.
const WebhooksPath = "/ui/webhooks"

// webhookDeliveriesPage is how many deliveries the page lists.
const webhookDeliveriesPage = 50

func (h *Handler) webhookRoutes() []route {
	return []route{
		{"GET " + WebhooksPath, h.webhooksPage},
		{"POST " + WebhooksPath + "/{name}/test", h.testWebhook},
		{"GET " + WebhooksPath + "/deliveries/{id}", h.webhookDelivery},
		{"POST " + WebhooksPath + "/deliveries/{id}/redeliver", h.redeliverWebhook},
	}
}

type webhooksView struct {
	Enabled bool
	CanSend bool
	// Runtime is whether webhooks can be made here (ADR 0146).
	Runtime    bool
	Webhooks   []webhook.Info
	Deliveries []meta.WebhookDelivery
	Filter     meta.WebhookFilter
	Filtered   bool
	States     []string
	Events     []string
	NextURL    string
}

// hideWebhookError replaces a delivery's error text for a caller who may
// not see it, as the API does.
func hideWebhookError(d meta.WebhookDelivery, full bool) meta.WebhookDelivery {
	if d.Error != "" && !full {
		d.Error = "The attempt failed; an admin can see why."
	}
	return d
}

func (h *Handler) webhooksPage(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if err := api.Authorize(id, api.ActionAudit); err != nil {
		h.fail(w, r, id, err)
		return
	}
	q := r.URL.Query()
	p := webhooksView{Enabled: h.webhooks != nil, CanSend: api.Authorize(id, api.ActionWebhooks) == nil,
		States: api.WebhookStates, Events: append(slices.Clone(config.WebhookEvents), meta.EventTest),
		Filter: meta.WebhookFilter{Webhook: q.Get("webhook"), State: q.Get("state"), Event: q.Get("event"), Limit: webhookDeliveriesPage}}
	p.Filtered = p.Filter.Webhook != "" || p.Filter.State != "" || p.Filter.Event != ""
	if n, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil && n > 0 {
		p.Filter.BeforeID = n
	}
	v := view{Title: "Webhooks", Nav: "webhooks", ID: id}
	switch q.Get("done") {
	case "tested":
		v.Notice = "Test event queued. It is listed below; reload the page to see how its delivery went."
	case "created":
		v.Notice = "Webhook created. Other replicas send to it within a few seconds."
	case "updated":
		v.Notice = "Webhook saved."
	case "deleted":
		v.Notice = "Webhook deleted."
	}
	if rt, ok := h.webhooks.(api.RuntimeWebhooks); ok {
		p.Runtime = rt.RuntimeEnabled()
	}
	if p.Enabled {
		var err error
		if p.Webhooks, err = h.webhooks.Webhooks(r.Context()); err != nil {
			h.fail(w, r, id, err)
			return
		}
		ds, err := h.webhooks.Deliveries(r.Context(), p.Filter)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		for _, d := range ds {
			p.Deliveries = append(p.Deliveries, hideWebhookError(d, p.CanSend))
		}
		if len(ds) == webhookDeliveriesPage {
			next := url.Values{"webhook": {p.Filter.Webhook}, "state": {p.Filter.State}, "event": {p.Filter.Event},
				"before": {strconv.FormatInt(ds[len(ds)-1].ID, 10)}}
			p.NextURL = WebhooksPath + "?" + next.Encode()
		}
	}
	v.Page = p
	h.render(w, r, http.StatusOK, "webhooks.html", v)
}

// webhookReady answers a request on a server without webhooks, or by a
// caller who may not do a, and reports whether to go on.
func (h *Handler) webhookReady(w http.ResponseWriter, r *http.Request, id session.Identity, a api.Action) bool {
	if err := api.Authorize(id, a); err != nil {
		h.fail(w, r, id, err)
		return false
	}
	if h.webhooks == nil {
		h.problem(w, r, id, api.Problem{Status: http.StatusNotFound, Message: "Webhooks are not available on this server."})
		return false
	}
	return true
}

func (h *Handler) failWebhook(w http.ResponseWriter, r *http.Request, id session.Identity, err error) {
	if p, ok := api.WebhookProblem(err); ok {
		h.problem(w, r, id, p)
		return
	}
	h.fail(w, r, id, err)
}

func (h *Handler) testWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if !h.webhookReady(w, r, id, api.ActionWebhooks) {
		return
	}
	name := r.PathValue("name")
	if _, err := h.webhooks.Test(r.Context(), id.Principal, name); err != nil {
		h.failWebhook(w, r, id, err)
		return
	}
	http.Redirect(w, r, WebhooksPath+"?"+url.Values{"webhook": {name}, "done": {"tested"}}.Encode(), http.StatusSeeOther)
}

type webhookDeliveryView struct {
	Delivery meta.WebhookDelivery
	// Body is the JSON sent, indented for reading.
	Body    string
	CanSend bool
}

func (h *Handler) webhookDelivery(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if !h.webhookReady(w, r, id, api.ActionAudit) {
		return
	}
	n, _ := runID(r) // 0 or less is no delivery's.
	d, err := h.webhooks.Delivery(r.Context(), n)
	if err != nil {
		h.failWebhook(w, r, id, err)
		return
	}
	p := webhookDeliveryView{CanSend: api.Authorize(id, api.ActionWebhooks) == nil}
	p.Delivery = hideWebhookError(d, p.CanSend)
	var b bytes.Buffer
	if json.Indent(&b, d.Body, "", "  ") == nil {
		p.Body = b.String()
	}
	v := view{Title: "Delivery " + strconv.FormatInt(d.ID, 10), Nav: "webhooks", ID: id, Page: p}
	if r.URL.Query().Get("done") == "redelivered" {
		v.Notice = "Queued to be sent again."
	}
	h.render(w, r, http.StatusOK, "webhookdelivery.html", v)
}

func (h *Handler) redeliverWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if !h.webhookReady(w, r, id, api.ActionWebhooks) {
		return
	}
	n, _ := runID(r)
	if _, err := h.webhooks.Redeliver(r.Context(), id.Principal, n); err != nil {
		h.failWebhook(w, r, id, err)
		return
	}
	http.Redirect(w, r, WebhooksPath+"/deliveries/"+strconv.FormatInt(n, 10)+"?done=redelivered", http.StatusSeeOther)
}

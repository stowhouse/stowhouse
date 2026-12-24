package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// Webhooks is what the admin API does with webhooks (ADR 0068). They are
// defined in the configuration file only.
type Webhooks interface {
	Webhooks(ctx context.Context) ([]webhook.Info, error)
	Deliveries(ctx context.Context, f meta.WebhookFilter) ([]meta.WebhookDelivery, error)
	Delivery(ctx context.Context, id int64) (meta.WebhookDelivery, error)
	// Redeliver and Test act for principal, whom the audit log names.
	Redeliver(ctx context.Context, principal string, id int64) (meta.WebhookDelivery, error)
	Test(ctx context.Context, principal, name string) (string, error)
}

// SetWebhooks enables the webhook routes. Without it they answer 404.
func (h *Handler) SetWebhooks(w Webhooks) { h.webhooks = w }

// WebhookErrorHidden is the error a viewer sees for a failed attempt: the
// full text can name internal addresses and files.
const WebhookErrorHidden = "the attempt failed; an admin can see why"

type webhookJSON struct {
	Name string `json:"name"`
	// Target is the receiver's scheme and host; its path and query may
	// hold a token and are never shown.
	Target                string     `json:"target"`
	Events                []string   `json:"events"`
	Repositories          []string   `json:"repositories"`
	MinSeverity           string     `json:"min_severity"`
	AllowPrivateAddresses bool       `json:"allow_private_addresses"`
	Pending               int64      `json:"pending"`
	Dead                  int64      `json:"dead"`
	OldestPendingAt       *time.Time `json:"oldest_pending_at"`
}

type webhookDeliveryJSON struct {
	ID            int64      `json:"id"`
	Webhook       string     `json:"webhook"`
	EventID       string     `json:"event_id"`
	Event         string     `json:"event"`
	State         string     `json:"state"`
	Attempts      int        `json:"attempts"`
	CreatedAt     time.Time  `json:"created_at"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	AttemptedAt   *time.Time `json:"attempted_at"`
	FinishedAt    *time.Time `json:"finished_at"`
	StatusCode    int        `json:"status_code"`
	Error         string     `json:"error"`
	// Payload is the body sent; only one delivery's answer has it.
	Payload json.RawMessage `json:"payload,omitempty"`
}

func toWebhookDeliveryJSON(d meta.WebhookDelivery, id session.Identity) webhookDeliveryJSON {
	out := webhookDeliveryJSON{ID: d.ID, Webhook: d.Webhook, EventID: d.EventID, Event: d.Event, State: d.State, Attempts: d.Attempts,
		CreatedAt: d.CreatedAt, AttemptedAt: timePtr(d.AttemptedAt), FinishedAt: timePtr(d.FinishedAt),
		StatusCode: d.StatusCode, Error: d.Error, Payload: d.Body}
	if d.State == meta.WebhookPending {
		out.NextAttemptAt = timePtr(d.NextAttemptAt)
	}
	if out.Error != "" && Authorize(id, ActionWebhooks) != nil {
		out.Error = WebhookErrorHidden
	}
	return out
}

// webhookRoute wraps a handler that needs the webhooks and action a.
func (h *Handler) webhookRoute(a Action, fn func(w http.ResponseWriter, r *http.Request, id session.Identity)) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if err := Authorize(id, a); err != nil {
			h.fail(w, r, err)
			return
		}
		if h.webhooks == nil {
			writeError(w, Problem{Status: http.StatusNotFound, Message: "webhooks are not available on this server"})
			return
		}
		fn(w, r, id)
	}
}

// WebhookProblem describes an error of Webhooks to its caller; ok is false
// for one that is not the caller's doing.
func WebhookProblem(err error) (p Problem, ok bool) {
	switch {
	case errors.Is(err, webhook.ErrUnknown):
		return Problem{Status: http.StatusNotFound, Message: "no webhook of that name is configured"}, true
	case errors.Is(err, meta.ErrNotFound):
		return Problem{Status: http.StatusNotFound, Message: "no such delivery"}, true
	case errors.Is(err, meta.ErrConflict):
		return Problem{Status: http.StatusConflict, Message: "the delivery is still pending: it is sent again by itself"}, true
	case errors.Is(err, webhook.ErrFull):
		return Problem{Status: http.StatusConflict, Message: webhook.ErrFull.Error()}, true
	}
	return Problem{}, false
}

func (h *Handler) failWebhook(w http.ResponseWriter, r *http.Request, err error) {
	if p, ok := WebhookProblem(err); ok {
		writeError(w, p)
		return
	}
	h.fail(w, r, err)
}

func (h *Handler) listWebhooks(w http.ResponseWriter, r *http.Request, _ session.Identity) {
	hooks, err := h.webhooks.Webhooks(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Webhooks []webhookJSON `json:"webhooks"`
	}{Webhooks: make([]webhookJSON, 0, len(hooks))}
	for _, i := range hooks {
		out.Webhooks = append(out.Webhooks, webhookJSON{Name: i.Name, Target: i.Target, Events: append([]string{}, i.Events...),
			Repositories: append([]string{}, i.Repositories...), MinSeverity: i.MinSeverity, AllowPrivateAddresses: i.AllowPrivateAddresses,
			Pending: i.Pending, Dead: i.Dead, OldestPendingAt: timePtr(i.OldestPending)})
	}
	writeJSON(w, http.StatusOK, out)
}

// WebhookStates are the states a delivery list can be filtered by.
var WebhookStates = []string{meta.WebhookPending, meta.WebhookDelivered, meta.WebhookDead}

func (h *Handler) listWebhookDeliveries(w http.ResponseWriter, r *http.Request, id session.Identity) {
	q := r.URL.Query()
	f := meta.WebhookFilter{Webhook: q.Get("webhook"), State: q.Get("state"), Event: q.Get("event"), Limit: meta.MaxWebhookPage}
	if f.State != "" && !slices.Contains(WebhookStates, f.State) {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "state must be pending, delivered or dead", Field: "state"})
		return
	}
	var err error
	if f.BeforeID, err = queryInt(q, "before"); err == nil {
		f.AfterID, err = queryInt(q, "after")
	}
	if err == nil {
		f.Oldest, err = parseCreatedSort(q.Get("sort"), f.BeforeID, f.AfterID)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if q.Has("limit") {
		n, err := queryInt(q, "limit")
		if err != nil || n < 1 || n > meta.MaxWebhookPage {
			writeError(w, Problem{Status: http.StatusBadRequest, Message: "limit must be 1 to " + strconv.Itoa(meta.MaxWebhookPage), Field: "limit"})
			return
		}
		f.Limit = int(n)
	}
	ds, err := h.webhooks.Deliveries(r.Context(), f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := struct {
		Deliveries []webhookDeliveryJSON `json:"deliveries"`
	}{Deliveries: make([]webhookDeliveryJSON, 0, len(ds))}
	for _, d := range ds {
		out.Deliveries = append(out.Deliveries, toWebhookDeliveryJSON(d, id))
	}
	writeJSON(w, http.StatusOK, out)
}

// deliveryID is the {id} of a delivery route, or 0 for anything that is no
// delivery's.
func deliveryID(r *http.Request) int64 {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n < 1 {
		return 0
	}
	return n
}

func (h *Handler) getWebhookDelivery(w http.ResponseWriter, r *http.Request, id session.Identity) {
	d, err := h.webhooks.Delivery(r.Context(), deliveryID(r))
	if err != nil {
		h.failWebhook(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toWebhookDeliveryJSON(d, id))
}

func (h *Handler) redeliverWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	d, err := h.webhooks.Redeliver(r.Context(), id.Principal, deliveryID(r))
	if err != nil {
		h.failWebhook(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, toWebhookDeliveryJSON(d, id))
}

func (h *Handler) testWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	event, err := h.webhooks.Test(r.Context(), id.Principal, r.PathValue("name"))
	if err != nil {
		h.failWebhook(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, struct {
		EventID string `json:"event_id"`
	}{event})
}

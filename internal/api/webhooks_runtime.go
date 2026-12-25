package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// RuntimeWebhooks is what the admin API does with webhooks made at
// runtime (ADR 0146). The Webhooks passed to SetWebhooks implements it
// where they can be made; where it does not, the routes answer 404.
type RuntimeWebhooks interface {
	RuntimeEnabled() bool
	Create(ctx context.Context, principal string, d webhook.Definition, secret string) (webhook.Info, string, error)
	Update(ctx context.Context, principal string, d webhook.Definition, version int64, rotate bool, secret string) (webhook.Info, string, error)
	Delete(ctx context.Context, principal, name string, version int64) error
}

// webhookRequestJSON is the body of a create or an update. The URL and the
// secret are write-only: no answer returns them, but the answer to the
// request that made a secret, once.
type webhookRequestJSON struct {
	Name           string   `json:"name"`
	URL            string   `json:"url"`
	Events         []string `json:"events"`
	Repositories   []string `json:"repositories"`
	MinSeverity    string   `json:"min_severity"`
	BodyTemplate   string   `json:"body_template"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	MaxAttempts    int      `json:"max_attempts"`
	MaxPending     int      `json:"max_pending"`
	// Secret is the signing secret; empty lets the server make one.
	Secret string `json:"secret"`
	// Version and RotateSecret are an update's: the version read, and
	// whether to replace the secret.
	Version      int64 `json:"version"`
	RotateSecret bool  `json:"rotate_secret"`
}

type webhookWrittenJSON struct {
	Webhook webhookJSON `json:"webhook"`
	// Secret is the signing secret the server made. It is shown here and
	// never again.
	Secret string `json:"secret,omitempty"`
}

func toWebhookJSON(i webhook.Info) webhookJSON {
	return webhookJSON{Name: i.Name, Target: i.Target, Events: append([]string{}, i.Events...),
		Repositories: append([]string{}, i.Repositories...), MinSeverity: i.MinSeverity, AllowPrivateAddresses: i.AllowPrivateAddresses,
		Source: i.Source, Version: i.Version, BodyTemplate: i.Template,
		Pending: i.Pending, Dead: i.Dead, OldestPendingAt: timePtr(i.OldestPending)}
}

// runtimeWebhooks returns the runtime side of the webhooks, or answers 404.
func (h *Handler) runtimeWebhooks(w http.ResponseWriter) (RuntimeWebhooks, bool) {
	rt, ok := h.webhooks.(RuntimeWebhooks)
	if !ok || !rt.RuntimeEnabled() {
		writeError(w, Problem{Status: http.StatusNotFound, Message: webhook.ErrRuntimeDisabled.Error()})
		return nil, false
	}
	return rt, true
}

func readWebhookRequest(w http.ResponseWriter, r *http.Request) (webhookRequestJSON, error) {
	var req webhookRequestJSON
	b, err := readJSONBody(w, r)
	if err != nil {
		return req, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		return req, &bodyError{status: http.StatusBadRequest, msg: "the body is not a valid JSON webhook"}
	}
	return req, nil
}

func (q webhookRequestJSON) definition(name string) webhook.Definition {
	return webhook.Definition{Name: name, URL: q.URL, Events: q.Events, Repositories: q.Repositories, MinSeverity: q.MinSeverity,
		BodyTemplate: q.BodyTemplate, TimeoutSeconds: q.TimeoutSeconds, MaxAttempts: q.MaxAttempts, MaxPending: q.MaxPending}
}

// RuntimeWebhookProblem describes an error of RuntimeWebhooks to its
// caller; ok is false for one that is not the caller's doing.
func RuntimeWebhookProblem(err error) (p Problem, ok bool) {
	var inv *webhook.InvalidError
	switch {
	case errors.As(err, &inv):
		field := ""
		if len(inv.Problems) > 0 {
			field, _, _ = strings.Cut(inv.Problems[0], ":")
			if strings.ContainsAny(field, " ") {
				field = ""
			}
		}
		return Problem{Status: http.StatusBadRequest, Message: inv.Error(), Field: field}, true
	case errors.Is(err, webhook.ErrFileDefined):
		return Problem{Status: http.StatusConflict, Message: webhook.ErrFileDefined.Error()}, true
	case errors.Is(err, webhook.ErrRuntimeDisabled):
		return Problem{Status: http.StatusNotFound, Message: webhook.ErrRuntimeDisabled.Error()}, true
	case errors.Is(err, webhook.ErrUnknown), errors.Is(err, meta.ErrNotFound):
		return Problem{Status: http.StatusNotFound, Message: "no webhook of that name"}, true
	case errors.Is(err, meta.ErrConflict):
		return Problem{Status: http.StatusConflict,
			Message: "the name is in use, there are as many webhooks as there can be, or the webhook changed since it was read: read it again"}, true
	case errors.Is(err, meta.ErrInvalid):
		return Problem{Status: http.StatusBadRequest, Message: "the webhook cannot be stored as it is"}, true
	}
	return Problem{}, false
}

func (h *Handler) failRuntimeWebhook(w http.ResponseWriter, r *http.Request, err error) {
	if p, ok := RuntimeWebhookProblem(err); ok {
		writeError(w, p)
		return
	}
	h.fail(w, r, err)
}

func (h *Handler) createWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rt, ok := h.runtimeWebhooks(w)
	if !ok {
		return
	}
	req, err := readWebhookRequest(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	info, secret, err := rt.Create(r.Context(), id.Principal, req.definition(req.Name), req.Secret)
	if err != nil {
		h.failRuntimeWebhook(w, r, err)
		return
	}
	// The answer may hold a secret.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, webhookWrittenJSON{Webhook: toWebhookJSON(info), Secret: secret})
}

func (h *Handler) updateWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rt, ok := h.runtimeWebhooks(w)
	if !ok {
		return
	}
	req, err := readWebhookRequest(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	name := r.PathValue("name")
	if req.Name != "" && req.Name != name {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "a webhook cannot be renamed", Field: "name"})
		return
	}
	if req.Secret != "" && !req.RotateSecret {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "set rotate_secret to replace the secret", Field: "secret"})
		return
	}
	info, secret, err := rt.Update(r.Context(), id.Principal, req.definition(name), req.Version, req.RotateSecret, req.Secret)
	if err != nil {
		h.failRuntimeWebhook(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, webhookWrittenJSON{Webhook: toWebhookJSON(info), Secret: secret})
}

func (h *Handler) deleteWebhook(w http.ResponseWriter, r *http.Request, id session.Identity) {
	rt, ok := h.runtimeWebhooks(w)
	if !ok {
		return
	}
	version, err := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
	if err != nil || version < 1 {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "version is required: the version of the webhook that was read", Field: "version"})
		return
	}
	if err := rt.Delete(r.Context(), id.Principal, r.PathValue("name"), version); err != nil {
		h.failRuntimeWebhook(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

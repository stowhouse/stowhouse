package meta

import (
	"context"
	"time"
)

// Audit actions of webhooks made at runtime (ADR 0146); their Coordinates
// are those of ActionWebhookTest.
const (
	ActionWebhookCreate = "webhook_create"
	ActionWebhookUpdate = "webhook_update"
	ActionWebhookDelete = "webhook_delete"
)

// MaxRuntimeWebhookSpec bounds a RuntimeWebhook's Spec.
const MaxRuntimeWebhookSpec = 32 << 10

// RuntimeWebhook is a webhook made through the admin API (ADR 0146).
type RuntimeWebhook struct {
	Name string
	// Spec is the definition as JSON; the store does not interpret it.
	Spec []byte
	// Secret is the signing secret, sealed by the caller. The store never
	// sees it open. UpdateRuntimeWebhook keeps the stored one when it is
	// nil.
	Secret []byte
	// Version is the generation that last wrote the webhook. An update and
	// a delete name the one they read.
	Version              int64
	CreatedBy, UpdatedBy string
	CreatedAt, UpdatedAt time.Time
}

func (w RuntimeWebhook) validate(create bool) error {
	switch {
	case w.Name == "" || w.UpdatedBy == "" || w.UpdatedAt.IsZero():
		return invalid("runtime webhook: a name, an actor and a time are required")
	case len(w.Spec) == 0 || len(w.Spec) > MaxRuntimeWebhookSpec:
		return invalid("runtime webhook %q: the definition has %d bytes, want 1 to %d", w.Name, len(w.Spec), MaxRuntimeWebhookSpec)
	case create && len(w.Secret) == 0:
		return invalid("runtime webhook %q: a sealed secret is required", w.Name)
	}
	return checkStorable("runtime webhook", "name", w.Name, "actor", w.UpdatedBy, "definition", string(w.Spec))
}

// RuntimeWebhooks stores the webhooks made at runtime. A store that has an
// outbox (WebhookOutbox) implements it.
type RuntimeWebhooks interface {
	// CreateRuntimeWebhook stores w. It wraps ErrConflict when the name is
	// taken or limit webhooks exist already.
	CreateRuntimeWebhook(ctx context.Context, w RuntimeWebhook, limit int) (RuntimeWebhook, error)
	// UpdateRuntimeWebhook replaces the definition of the webhook at
	// w.Version, and its secret unless w.Secret is nil. It wraps
	// ErrNotFound, or ErrConflict when the version is another.
	UpdateRuntimeWebhook(ctx context.Context, w RuntimeWebhook) (RuntimeWebhook, error)
	// DeleteRuntimeWebhook deletes the webhook at version, as
	// UpdateRuntimeWebhook finds it.
	DeleteRuntimeWebhook(ctx context.Context, name string, version int64) error
	// ListRuntimeWebhooks returns the webhooks by name, with their sealed
	// secrets, and the generation they were read at.
	ListRuntimeWebhooks(ctx context.Context) ([]RuntimeWebhook, int64, error)
	// RuntimeWebhookGeneration returns the generation, which every change
	// raises.
	RuntimeWebhookGeneration(ctx context.Context) (int64, error)
}

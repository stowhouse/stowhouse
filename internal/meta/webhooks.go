package meta

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Webhooks (ADR 0068). The store keeps an outbox of webhook deliveries.
// Methods that change repository content describe the change as a
// StoreEvent, ask the WebhookSource which deliveries it causes, and write
// them in the same transaction. internal/webhook is the source, and sends
// what the outbox holds.

// Webhook event types.
const (
	EventPublished = "package.published"
	EventDeleted   = "package.deleted"
	EventPromoted  = "package.promoted"
	// EventReleasePromoted is about a release (ADR 0127), after the
	// EventPromoted of each version the promotion wrote.
	EventReleasePromoted = "release.promoted"
	EventRefused         = "package.refused"
	EventFinding         = "finding.detected"
	// EventTest is sent only when an admin asks for it; no webhook
	// subscribes to it.
	EventTest = "webhook.test"
)

// Audit actions of webhooks. Their Coordinates are
// {Ecosystem: AuditEcosystemWebhook, Name: <webhook name>}.
const (
	ActionWebhookTest      = "webhook_test"
	ActionWebhookRedeliver = "webhook_redeliver"
	AuditEcosystemWebhook  = "webhook"
)

// States of a delivery.
const (
	WebhookPending   = "pending"
	WebhookDelivered = "delivered"
	// WebhookDead is a delivery whose attempts all failed. Only an admin's
	// redelivery sends it again.
	WebhookDead = "dead"
)

// Bounds of the outbox.
const (
	// MaxWebhookBody bounds a delivery's body.
	MaxWebhookBody = 64 << 10
	// MaxWebhookError bounds the error text kept with a delivery.
	MaxWebhookError = 500
	// MaxWebhookPage bounds one ListWebhookDeliveries page.
	MaxWebhookPage = 100
	// MaxEventFindings bounds the findings a StoreEvent lists.
	MaxEventFindings = 50
	// maxEventRepos bounds the repositories a finding's StoreEvent names.
	maxEventRepos = 1000
)

// EventFile is a file a StoreEvent concerns.
type EventFile struct {
	Path   string
	Digest blob.Digest
	Size   int64
	// SourcePath is PromotedFile's.
	SourcePath string
}

// StoreEvent is one committed change the store reports, in the terms of
// the store. Fields that do not apply are zero.
type StoreEvent struct {
	Type string
	// Repos are the repositories concerned: the one written to, both of a
	// promotion (the target first), every one of a release's promotion, or
	// every one holding what a finding is about.
	Repos []string
	// Ecosystem is set for findings only: the store does not know a
	// hosted repository's.
	Ecosystem     string
	Name, Version string
	// Tags are the npm dist-tags or image tags set, or removed with a
	// deletion.
	Tags  []string
	Files []EventFile
	// Replaced reports a publish or promotion that replaced content, Moved
	// a promotion that removed the version from its source.
	Replaced, Moved bool
	// VersionDeleted is false for a deletion that left the version there
	// (one of its files, or a tag).
	VersionDeleted bool
	// Retention reports a deletion by a retention rule.
	Retention bool
	// Actor is who made the change, or "" when the store was not told.
	Actor string

	// Of a finding event: who reported it, how many findings are new per
	// severity, and the most severe MaxEventFindings of them.
	Scanner      string
	SeverityNew  map[string]int
	Findings     []ScanFinding
	ArtifactHash blob.Digest

	// Data is the event's data for the types of events_more.go (ADR 0146):
	// a value that marshals to a JSON object. Nil for the types above.
	Data any
	// ID, when set, is the event's id: the same event noticed twice, or by
	// two replicas, is then written once. Empty for a random one.
	ID string
}

// WebhookEnqueue is a delivery to write to the outbox.
type WebhookEnqueue struct {
	Webhook string
	// EventID identifies the event in every delivery and attempt.
	EventID string
	Event   string
	Body    []byte
	// MaxPending is how many deliveries of the webhook may wait: one more
	// is dropped (EnqueueFull) instead of written.
	MaxPending int
}

// EnqueueOutcome is what became of a WebhookEnqueue.
type EnqueueOutcome string

// Enqueue outcomes.
const (
	EnqueueStored EnqueueOutcome = "stored"
	// EnqueueDuplicate means the webhook has the event already.
	EnqueueDuplicate EnqueueOutcome = "duplicate"
	// EnqueueFull means MaxPending deliveries were waiting.
	EnqueueFull EnqueueOutcome = "full"
)

// WebhookSource decides which deliveries a change causes. Its methods are
// called inside the change's transaction, so they must be fast and use
// neither the store nor the network, and once more when the transaction is
// retried.
type WebhookSource interface {
	// WantsEvent reports whether any webhook subscribes to event type t.
	WantsEvent(t string) bool
	// PlanEvent returns the deliveries e causes. ctx is the store
	// method's, which says who is acting.
	PlanEvent(ctx context.Context, e StoreEvent) []WebhookEnqueue
	// Enqueued reports what became of a delivery PlanEvent returned. The
	// transaction can still fail to commit after it.
	Enqueued(d WebhookEnqueue, o EnqueueOutcome)
}

// WebhookDelivery is a delivery in the outbox.
type WebhookDelivery struct {
	ID      int64
	Webhook string
	EventID string
	Event   string
	Body    []byte
	State   string
	// Attempts counts the attempts since the delivery was created or last
	// redelivered.
	Attempts int
	// NextAttemptAt is when a pending delivery is due; while one is being
	// sent (Sending), when another replica would take it over.
	NextAttemptAt time.Time
	Sending       bool
	CreatedAt     time.Time
	// AttemptedAt and FinishedAt are zero until there was an attempt, and
	// while the delivery is pending.
	AttemptedAt, FinishedAt time.Time
	// StatusCode is the last answer's HTTP status, 0 for none, and Error
	// why the last attempt failed.
	StatusCode int
	Error      string

	// lease is the token of the attempt ClaimWebhookDeliveries started.
	lease string
}

// WebhookResult is the outcome of one attempt.
type WebhookResult struct {
	StatusCode int
	// Error is "" for a delivery the receiver accepted.
	Error string
	// Retry is how long to wait before the next attempt; Dead makes the
	// failure final instead.
	Retry time.Duration
	Dead  bool
}

// WebhookFilter selects deliveries, newest first, or oldest first with
// Oldest. Zero fields do not filter.
type WebhookFilter struct {
	Webhook  string
	State    string
	Event    string
	BeforeID int64
	// Oldest orders the deliveries by ascending ID, and AfterID returns only
	// those with a larger ID: the cursor of a page in that order.
	Oldest  bool
	AfterID int64
	// Limit is at most MaxWebhookPage, which zero means too.
	Limit int
}

// WebhookStats are one webhook's counts.
type WebhookStats struct {
	Pending, Dead int64
	// OldestPending is when the oldest pending delivery was created; zero
	// for none.
	OldestPending time.Time
}

// WebhookOutbox is the store's side of webhooks, implemented by a store
// that shares its state between replicas (Postgres).
type WebhookOutbox interface {
	// SetWebhookSource makes the store write the deliveries s plans. Call
	// it before the store is used by requests; without it no change writes
	// an event.
	SetWebhookSource(s WebhookSource)
	// EnqueueWebhooks writes deliveries that belong to no transaction and
	// returns each one's outcome.
	EnqueueWebhooks(ctx context.Context, ds []WebhookEnqueue) ([]EnqueueOutcome, error)
	// ClaimWebhookDeliveries starts an attempt at up to limit due
	// deliveries of webhook and returns them. No other call returns them
	// until lease has passed. One that is due with maxAttempts attempts
	// behind it (its last sender died) is made dead instead.
	ClaimWebhookDeliveries(ctx context.Context, webhook string, limit, maxAttempts int, lease time.Duration) ([]WebhookDelivery, error)
	// FinishWebhookDelivery records the outcome of d's attempt. It returns
	// false, changing nothing, when the lease was lost meanwhile.
	FinishWebhookDelivery(ctx context.Context, d WebhookDelivery, r WebhookResult) (bool, error)
	// ReleaseWebhookDelivery gives d's attempt back uncounted, due now.
	ReleaseWebhookDelivery(ctx context.Context, d WebhookDelivery) error
	// RedeliverWebhook makes a finished delivery pending again with its
	// attempts reset. A pending one is an error wrapping ErrConflict, a
	// missing one ErrNotFound.
	RedeliverWebhook(ctx context.Context, id int64) (WebhookDelivery, error)
	GetWebhookDelivery(ctx context.Context, id int64) (WebhookDelivery, error)
	// ListWebhookDeliveries returns deliveries without their Body.
	ListWebhookDeliveries(ctx context.Context, f WebhookFilter) ([]WebhookDelivery, error)
	WebhookStats(ctx context.Context, webhooks []string) (map[string]WebhookStats, error)
	// PruneWebhookDeliveries deletes up to limit deliveries that finished,
	// or fell due and were taken by nobody, longer than retention ago.
	PruneWebhookDeliveries(ctx context.Context, retention time.Duration, limit int) (int64, error)
}

func (d WebhookEnqueue) validate() error {
	switch {
	case d.Webhook == "" || d.EventID == "" || d.Event == "":
		return invalid("webhook delivery needs a webhook, an event id and an event")
	case len(d.Body) == 0 || len(d.Body) > MaxWebhookBody:
		return invalid("webhook delivery body has %d bytes, want 1 to %d", len(d.Body), MaxWebhookBody)
	case d.MaxPending < 1:
		return invalid("webhook delivery needs a positive bound on pending deliveries")
	}
	return checkStorable("webhook delivery", "webhook", d.Webhook, "event id", d.EventID, "event", d.Event, "body", string(d.Body))
}

// eventFiles are the files of a StoreEvent.
func eventFiles(files []HostedFile) []EventFile {
	out := make([]EventFile, len(files))
	for i, f := range files {
		out[i] = EventFile{Path: f.Path, Digest: f.Digest, Size: f.Size}
	}
	return out
}

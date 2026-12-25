package webhook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Bounds of the memory refusals use on one replica.
const (
	maxPendingRefusals = 2000
	maxSeenRefusals    = 20000
	// refusalFlush is how long refusals are gathered before they are
	// written, so that the versions one listing refuses are one event.
	refusalFlush = 5 * time.Second
	refusalBatch = 100
)

// refusalKey is what one package.refused event per window is about.
type refusalKey struct {
	Operation, Repo, Ecosystem, Name, Decision, Rule string
}

type refusal struct {
	first    meta.AuditEvent
	window   time.Time
	versions []string
}

// refusals gathers refusals in memory. A request only takes the mutex and
// touches a map: a blocked package that a thousand clients ask for costs
// one row an hour, and no request waits for the database. What is gathered
// is lost when the process dies; the audit log has every refusal.
type refusals struct {
	mu      sync.Mutex
	pending map[refusalKey]*refusal
	// seen holds the window an event was last gathered for, by key.
	seen map[refusalKey]time.Time
	// pruned is the window seen was last cleared of older ones in: once
	// per window, so that a full map costs a request no scan.
	pruned time.Time
}

// ObserveAudit gathers the refusals among audit events (audit.Options.Sink).
// It is called on request goroutines.
func (s *Service) ObserveAudit(e meta.AuditEvent) {
	if !s.WantsEvent(meta.EventRefused) {
		return
	}
	k := refusalKey{Repo: e.Repo, Ecosystem: e.Coordinates.Ecosystem, Name: e.Coordinates.Name, Decision: e.Decision, Rule: e.Rule}
	switch e.Action {
	case meta.ActionDecision:
		if e.Decision != string(policy.Deny) && e.Decision != string(policy.Hold) {
			return
		}
		k.Operation = OperationRead
	case meta.ActionHostedRefuse:
		k.Operation = OperationPublish
	case meta.ActionPromoteRefuse:
		k.Operation = OperationPromotion
	case meta.ActionImportRefuse:
		k.Operation = OperationImport
	default:
		return
	}
	if !slices.ContainsFunc(s.hooks(), func(h *hook) bool { return h.wants(meta.EventRefused) && h.covers(e.Repo) }) {
		return
	}
	window := e.Time.UTC().Truncate(s.o.Config.RefusalWindow.Std())
	r := &s.refusals
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.pending[k]; p != nil && p.window.Equal(window) {
		if v := e.Coordinates.Version; v != "" && len(p.versions) < maxVersions && !slices.Contains(p.versions, v) {
			p.versions = append(p.versions, v)
		}
		s.o.Metrics.coalesce()
		return
	}
	if r.seen[k].Equal(window) {
		s.o.Metrics.coalesce()
		return
	}
	if len(r.seen) >= maxSeenRefusals && r.pruned.Before(window) {
		r.pruned = window
		for old, w := range r.seen {
			if w.Before(window) {
				delete(r.seen, old)
			}
		}
	}
	if len(r.pending) >= maxPendingRefusals || len(r.seen) >= maxSeenRefusals || r.pending[k] != nil {
		for _, h := range s.hooks() {
			if h.wants(meta.EventRefused) && h.covers(e.Repo) {
				s.o.Metrics.drop(h.c.Name, "buffer_full")
			}
		}
		return
	}
	p := &refusal{first: e, window: window}
	if v := e.Coordinates.Version; v != "" {
		p.versions = []string{v}
	}
	r.pending[k], r.seen[k] = p, window
}

// refusalID is the same on every replica for the same refusals, so the
// outbox keeps one event however many replicas saw them.
func refusalID(k refusalKey, window time.Time) string {
	b, _ := json.Marshal(struct {
		K refusalKey
		W int64
	}{k, window.Unix()})
	sum := sha256.Sum256(b)
	return "evt_" + hex.EncodeToString(sum[:16])
}

// flushRefusals writes what was gathered to the outbox. On an error it
// keeps the rest for the next flush.
func (s *Service) flushRefusals(ctx context.Context) error {
	r := &s.refusals
	r.mu.Lock()
	pending := r.pending
	r.pending = map[refusalKey]*refusal{}
	r.mu.Unlock()

	type item struct {
		key refusalKey
		id  string
		ds  []meta.WebhookEnqueue
	}
	var items []item
	for k, p := range pending {
		items = append(items, item{k, refusalID(k, p.window), s.planRefusal(k, p)})
	}
	// Replicas write the same ids; one order keeps them from deadlocking.
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(a.id, b.id) })
	for batch := range slices.Chunk(items, refusalBatch) {
		var ds []meta.WebhookEnqueue
		for _, it := range batch {
			ds = append(ds, it.ds...)
		}
		var out []meta.EnqueueOutcome
		var err error
		if len(ds) > 0 {
			out, err = s.o.Outbox.EnqueueWebhooks(ctx, ds)
		}
		if err != nil {
			r.mu.Lock()
			for k, p := range pending {
				if r.pending[k] == nil {
					r.pending[k] = p
				}
			}
			r.mu.Unlock()
			return err
		}
		for i, o := range out {
			s.Enqueued(ds[i], o)
		}
		for _, it := range batch {
			delete(pending, it.key)
		}
	}
	return nil
}

func (s *Service) planRefusal(k refusalKey, p *refusal) []meta.WebhookEnqueue {
	e := p.first
	actor := e.Principal
	if actor == "" {
		actor = meta.AuditPrincipalSystem
	}
	pl := Payload{Version: PayloadVersion, ID: refusalID(k, p.window), Type: meta.EventRefused, Time: e.Time.UTC(),
		Repositories: []string{k.Repo}, Actor: actor,
		Data: RefusedData{Ecosystem: k.Ecosystem, Name: k.Name, Versions: first(p.versions, maxVersions), Operation: k.Operation,
			Decision: k.Decision, Rule: k.Rule, Reason: clip(e.Reason), WindowEnd: p.window.Add(s.o.Config.RefusalWindow.Std())}}
	var out []meta.WebhookEnqueue
	for _, h := range s.hooks() {
		if h.wants(meta.EventRefused) && h.covers(k.Repo) {
			// Half the outbox: refusals never crowd out the other events.
			out = s.plan(out, h, pl, h.c.MaxPending/2)
		}
	}
	return out
}

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/mfa"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// setupWebhooks creates the webhook service and makes the store, ms, write
// its deliveries (ADR 0068). A store without an outbox runs no webhooks,
// and refuses a configuration that has some.
func (s *Server) setupWebhooks(ms meta.Store) error {
	outbox, ok := ms.(meta.WebhookOutbox)
	if !ok {
		switch {
		case len(s.cfg.Webhooks.Endpoints) > 0:
			return errors.New("server: webhooks: the metadata store has no outbox for deliveries")
		case s.cfg.Webhooks.Runtime.Enabled:
			return errors.New("server: webhooks.runtime: the metadata store has no outbox for deliveries")
		case len(s.cfg.Notifications.Rules) > 0:
			return errors.New("server: notifications: the metadata store has no outbox for deliveries")
		}
		return nil
	}
	o := webhook.Options{
		Outbox: outbox, Config: s.cfg.Webhooks, Audit: s.audit, Metrics: webhook.NewMetrics(s.registry), Logger: s.log, Jobs: s.jobRuns,
		Notifications: s.cfg.Notifications, BaseURL: s.cfg.Server.BaseURL, Recipients: s.mailRecipients,
		Ecosystem: func(repo string) string {
			if s.router == nil {
				return ""
			}
			if r := s.router.snapshot()[repo]; r != nil {
				return r.repo.Ecosystem()
			}
			return ""
		},
	}
	if rt := s.cfg.Webhooks.Runtime; rt.Enabled {
		store, ok := ms.(meta.RuntimeWebhooks)
		if !ok {
			return errors.New("server: webhooks.runtime: the metadata store cannot hold webhooks")
		}
		keys, err := webhookKeyring(rt, os.Getenv)
		if err != nil {
			return fmt.Errorf("server: %w", err)
		}
		o.Runtime, o.Keys = store, keys
	}
	w, err := webhook.New(o)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	s.webhooks = w
	outbox.SetWebhookSource(w)
	return nil
}

// webhookKeyring reads the keys that seal the signing secrets of webhooks
// made at runtime. Its errors name the variable, never its value.
func webhookKeyring(rt config.WebhooksRuntime, getenv func(string) string) (*mfa.Keyring, error) {
	var keys []string
	for _, env := range rt.KeyEnvs {
		v := getenv(env)
		if v == "" {
			return nil, fmt.Errorf("webhooks.runtime.key_envs: environment variable %s is unset or empty", env)
		}
		if _, err := mfa.NewKeyring(v); err != nil {
			return nil, fmt.Errorf("webhooks.runtime.key_envs: environment variable %s: %w", env, err)
		}
		keys = append(keys, v)
	}
	k, err := mfa.NewKeyring(keys...)
	if err != nil {
		return nil, fmt.Errorf("webhooks.runtime.key_envs: %w", err)
	}
	return k, nil
}

// observeAudit passes audit events to the webhooks, which send refusals.
func (s *Server) observeAudit(e meta.AuditEvent) {
	if s.webhooks != nil {
		s.webhooks.ObserveAudit(e)
	}
}

// mailRecipients finds the addresses of a notification rule's roles and
// actor (ADR 0146): the users who hold one of the roles on a repository of
// the event through a binding of their own, and the user who caused it.
// A user without an address, a disabled one and a deleted one get no mail.
func (s *Server) mailRecipients(ctx context.Context, q webhook.RecipientQuery) ([]string, error) {
	var out []string
	add := func(u meta.User) {
		if u.Email != "" && !u.Disabled() && !u.Deleted() {
			out = append(out, u.Email)
		}
	}
	for _, repo := range q.Repositories {
		for _, role := range q.Rule.Roles {
			bs, err := s.meta.ListRoleBindings(ctx, meta.RoleBindingFilter{Repository: repo, Role: meta.RepositoryRole(role), Limit: meta.MaxRoleBindingList})
			if err != nil {
				return nil, err
			}
			for _, b := range bs {
				if b.Subject.UserID == 0 {
					continue
				}
				u, err := s.meta.GetUser(ctx, b.Subject.UserID)
				if errors.Is(err, meta.ErrNotFound) {
					continue
				}
				if err != nil {
					return nil, err
				}
				add(u)
			}
		}
	}
	if q.Rule.Actor && q.Actor != "" && q.Actor != meta.AuditPrincipalSystem {
		u, err := s.actorUser(ctx, q.Actor)
		switch {
		case err == nil:
			add(u)
		case !errors.Is(err, meta.ErrNotFound):
			return nil, err
		}
	}
	return out, nil
}

// actorUser returns the user an event's actor is: a local user, or the
// owner of the token of that name. It wraps meta.ErrNotFound for anyone
// else, an SSO user included, whose subject alone does not name a row.
func (s *Server) actorUser(ctx context.Context, actor string) (meta.User, error) {
	if name, ok := strings.CutPrefix(actor, meta.LocalPrincipalPrefix); ok {
		return s.meta.GetLocalUser(ctx, name)
	}
	t, err := s.meta.GetRobotToken(ctx, actor)
	if err != nil {
		return meta.User{}, err
	}
	if t.OwnerUserID == 0 {
		return meta.User{}, meta.ErrNotFound
	}
	return s.meta.GetUser(ctx, t.OwnerUserID)
}

// Events a replica notices by itself, outside any transaction of the
// store (ADR 0146).
const (
	eventSweepInterval = 10 * time.Minute
	// tokenExpiryLead is how long before a token's end token.expiring is
	// sent.
	tokenExpiryLead = 7 * 24 * time.Hour
	eventTimeout    = 10 * time.Second
)

// eventID is the id of an event that replicas notice each on their own:
// the same parts give the same id, and the outbox keeps one delivery.
func eventID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "evt_" + hex.EncodeToString(sum[:16])
}

// runEventSweeps sends token.expiring and quota.threshold_crossed until
// ctx ends.
func (s *Server) runEventSweeps(ctx context.Context) {
	bands := map[string]int{}
	first := true
	t := time.NewTicker(eventSweepInterval)
	defer t.Stop()
	for ctx.Err() == nil {
		if s.webhooks.WantsEvent(meta.EventTokenExpiring) {
			if err := s.sweepExpiringTokens(ctx, time.Now()); err != nil && ctx.Err() == nil {
				s.log.Warn("webhook: look for tokens about to expire", "err", err)
			}
		}
		if s.webhooks.WantsEvent(meta.EventQuotaThreshold) {
			if err := s.sweepQuotas(ctx, bands, first, time.Now()); err != nil && ctx.Err() == nil {
				s.log.Warn("webhook: compare usage with quotas", "err", err)
			}
			first = false
		}
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}

// sweepExpiringTokens sends token.expiring for each token whose end came
// within tokenExpiryLead since the last look. The event's id is made of
// the token and its end, so replicas and repeated looks send it once; the
// look back is no longer than deliveries are kept, after which the outbox
// would not know the event any more.
func (s *Server) sweepExpiringTokens(ctx context.Context, now time.Time) error {
	back := min(24*time.Hour, s.cfg.Webhooks.Retention.Std())
	ts, _, err := s.meta.ListUnrevokedRobotTokens(ctx)
	if err != nil {
		return err
	}
	for _, t := range ts {
		if t.ExpiresAt.IsZero() || !t.ExpiresAt.After(now) {
			continue
		}
		crossed := t.ExpiresAt.Add(-tokenExpiryLead)
		if crossed.After(now) || crossed.Before(now.Add(-back)) {
			continue
		}
		exp := t.ExpiresAt.UTC()
		if err := s.webhooks.Emit(ctx, meta.StoreEvent{Type: meta.EventTokenExpiring, Actor: meta.AuditPrincipalSystem,
			ID:   eventID("token.expiring", t.Name, strconv.FormatInt(exp.Unix(), 10)),
			Data: meta.TokenEventData{Name: t.Name, Owner: t.OwnerUserID, Repositories: nonNilStrings(t.Repositories), Scopes: nonNilStrings(t.Scopes), Expires: &exp}}); err != nil {
			return err
		}
	}
	return nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// quotaBand is the highest threshold usage has reached: 0, 80 or 100.
func quotaBand(bytes, limit int64) int {
	switch {
	case limit <= 0:
		return 0
	case bytes >= limit:
		return 100
	case bytes >= limit/100*80+limit%100*80/100:
		return 80
	}
	return 0
}

// sweepQuotas sends quota.threshold_crossed for each hosted repository
// whose usage rose past 80% or 100% of its quota since the last look.
// bands is what this replica saw last; seed records it without sending,
// so a restart does not announce what was crossed long ago. The id names
// the repository, the threshold, the quota and the day, so replicas that
// see the same crossing send one event.
func (s *Server) sweepQuotas(ctx context.Context, bands map[string]int, seed bool, now time.Time) error {
	us, err := s.meta.ListUsage(ctx)
	if err != nil {
		return err
	}
	routes := s.router.snapshot()
	seen := map[string]bool{}
	for _, u := range us {
		r := routes[u.Repo]
		if r == nil {
			continue
		}
		limit := r.repo.QuotaBytes()
		band := quotaBand(u.Bytes, limit)
		prev := bands[u.Repo]
		bands[u.Repo], seen[u.Repo] = band, true
		if seed || band <= prev {
			continue
		}
		if err := s.webhooks.Emit(ctx, meta.StoreEvent{Type: meta.EventQuotaThreshold, Repos: []string{u.Repo}, Actor: meta.AuditPrincipalSystem,
			ID:   eventID("quota", u.Repo, strconv.Itoa(band), strconv.FormatInt(limit, 10), now.UTC().Format(time.DateOnly)),
			Data: meta.QuotaEventData{Repository: u.Repo, Threshold: band, Bytes: u.Bytes, MaxBytes: limit}}); err != nil {
			return err
		}
	}
	for repo := range bands {
		if !seen[repo] {
			delete(bands, repo)
		}
	}
	return nil
}

// breakerEvents sends upstream.breaker_opened and upstream.breaker_closed
// (ADR 0146). A breaker is one replica's, and so is its event.
type breakerEvents struct {
	upstream.NopObserver
	s  *Server
	wg sync.WaitGroup
}

// ObserveBreaker implements upstream.Observer. It is called on request
// goroutines and must not wait for the database.
func (b *breakerEvents) ObserveBreaker(repo string, from, to upstream.BreakerState) {
	w := b.s.webhooks
	if w == nil {
		return
	}
	typ := ""
	switch {
	case to == upstream.BreakerOpen && from != upstream.BreakerOpen:
		typ = meta.EventBreakerOpened
	case to == upstream.BreakerClosed && from != upstream.BreakerClosed:
		typ = meta.EventBreakerClosed
	}
	if typ == "" || !w.WantsEvent(typ) {
		return
	}
	host, _ := os.Hostname()
	e := meta.StoreEvent{Type: typ, Repos: []string{repo}, Actor: meta.AuditPrincipalSystem,
		Data: meta.BreakerEventData{Repository: repo, Replica: host, From: from.String(), To: to.String()}}
	b.wg.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), eventTimeout)
		defer cancel()
		if err := w.Emit(ctx, e); err != nil {
			b.s.log.Warn("webhook: write a breaker's event", "repository", repo, "err", err)
		}
	})
}

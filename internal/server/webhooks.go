package server

import (
	"errors"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// setupWebhooks creates the webhook service and makes the store, ms, write
// its deliveries (ADR 0068). A store without an outbox runs no webhooks,
// and refuses a configuration that has some.
func (s *Server) setupWebhooks(ms meta.Store) error {
	outbox, ok := ms.(meta.WebhookOutbox)
	if !ok {
		if len(s.cfg.Webhooks.Endpoints) > 0 {
			return errors.New("server: webhooks: the metadata store has no outbox for deliveries")
		}
		return nil
	}
	w, err := webhook.New(webhook.Options{
		Outbox: outbox, Config: s.cfg.Webhooks, Audit: s.audit, Metrics: webhook.NewMetrics(s.registry), Logger: s.log, Jobs: s.jobRuns,
		Ecosystem: func(repo string) string {
			if s.router == nil {
				return ""
			}
			if r := s.router.snapshot()[repo]; r != nil {
				return r.repo.Ecosystem()
			}
			return ""
		},
	})
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	s.webhooks = w
	outbox.SetWebhookSource(w)
	return nil
}

// observeAudit passes audit events to the webhooks, which send refusals.
func (s *Server) observeAudit(e meta.AuditEvent) {
	if s.webhooks != nil {
		s.webhooks.ObserveAudit(e)
	}
}

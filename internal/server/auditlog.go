package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/stowhouse/stowhouse/internal/auditlog"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// setupAuditLog creates the audit log's retention and forwarding (ADR 0077).
// A store that cannot do either refuses a configuration that asks for it.
func (s *Server) setupAuditLog(ms meta.Store) error {
	c := s.cfg.Audit
	if c.Retention == 0 && len(c.Forward) == 0 {
		return nil
	}
	store, ok := ms.(meta.AuditMaintenance)
	if !ok {
		return errors.New("server: audit: the metadata store supports neither audit.retention nor audit.forward")
	}
	m := auditlog.NewMetrics(s.registry)
	var err error
	if len(c.Forward) > 0 {
		if s.auditForwarder, err = auditlog.NewForwarder(auditlog.ForwarderOptions{
			Store: store, Sinks: c.Forward, Metrics: m, Logger: s.log,
		}); err != nil {
			return fmt.Errorf("server: %w", err)
		}
	}
	if c.Retention > 0 {
		names := make([]string, len(c.Forward))
		for i, f := range c.Forward {
			names[i] = f.Name
		}
		if s.auditPruner, err = auditlog.NewPruner(auditlog.PrunerOptions{
			Store: store, Audit: s.audit, Keep: c.Retention.Std(), Sinks: names, Metrics: m, Logger: s.log, Jobs: s.jobRuns,
		}); err != nil {
			return fmt.Errorf("server: %w", err)
		}
	}
	return nil
}

// runAuditLog starts what setupAuditLog created.
func (s *Server) runAuditLog(ctx context.Context, wg *sync.WaitGroup) {
	if s.auditForwarder != nil {
		wg.Go(func() { s.auditForwarder.Run(ctx) })
	}
	if s.auditPruner != nil {
		s.log.LogAttrs(ctx, slog.LevelInfo, "audit retention is on: older rows of the audit log are deleted",
			slog.String("retention", s.cfg.Audit.Retention.String()))
		wg.Go(func() { s.auditPruner.Run(ctx) })
	}
}

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"

	"github.com/stowhouse/stowhouse/internal/auditlog"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// setupAuditLog creates the audit log's retention and forwarding (ADR 0077).
// A store that cannot do either refuses a configuration that asks for it.
func (s *Server) setupAuditLog(ms meta.Store) error {
	c := s.cfg.Audit
	if ch, ok := ms.(meta.AuditChain); ok && !c.Chain.Enabled {
		s.auditChainOff = ch
	}
	if c.Retention == 0 && len(c.Forward) == 0 && !c.Chain.Enabled {
		return nil
	}
	m := auditlog.NewMetrics(s.registry)
	var chain meta.AuditChain
	if c.Chain.Enabled {
		var ok bool
		if chain, ok = ms.(meta.AuditChain); !ok {
			return errors.New("server: audit: the metadata store does not support audit.chain")
		}
		signer, keys, err := auditlog.ChainKeys(c.Chain.SigningKeyEnvs, c.Chain.TrustedKeys, os.Getenv, os.ReadFile)
		if err != nil {
			return fmt.Errorf("server: %w", err)
		}
		if s.auditSealer, err = auditlog.NewSealer(auditlog.SealerOptions{
			Store: chain, Signer: signer, Audit: s.audit, Interval: c.Chain.CheckpointInterval.Std(), Metrics: m, Logger: s.log,
		}); err != nil {
			return fmt.Errorf("server: %w", err)
		}
		s.auditChain, s.auditChainKeys = chain, keys
	}
	if c.Retention == 0 && len(c.Forward) == 0 {
		return nil
	}
	store, ok := ms.(meta.AuditMaintenance)
	if !ok {
		return errors.New("server: audit: the metadata store supports neither audit.retention nor audit.forward")
	}
	var err error
	if len(c.Forward) > 0 {
		if s.auditForwarder, err = auditlog.NewForwarder(auditlog.ForwarderOptions{
			Store: store, Chain: chain, Sinks: c.Forward, Metrics: m, Logger: s.log,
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
			Store: store, Chain: chain, Audit: s.audit, Keep: c.Retention.Std(), Sinks: names, Metrics: m, Logger: s.log, Jobs: s.jobRuns,
		}); err != nil {
			return fmt.Errorf("server: %w", err)
		}
	}
	return nil
}

// verifyAuditChain walks the audit log's hash chain (ADR 0146).
func (s *Server) verifyAuditChain(ctx context.Context) (any, error) {
	return auditlog.Verify(ctx, auditlog.VerifyOptions{Store: s.auditChain, Keys: s.auditChainKeys, Keep: s.cfg.Audit.Retention.Std()})
}

// runAuditLog starts what setupAuditLog created.
func (s *Server) runAuditLog(ctx context.Context, wg *sync.WaitGroup) {
	switch chain := s.auditChainOff; {
	case s.auditSealer != nil:
		s.log.LogAttrs(ctx, slog.LevelInfo, "the audit log is chained: its rows get hashes and signed checkpoints",
			slog.String("checkpoint_interval", s.cfg.Audit.Chain.CheckpointInterval.String()))
		wg.Go(func() { s.auditSealer.Run(ctx) })
	case chain != nil:
		// Off: retention is not held to an anchor any more.
		if err := chain.SetAuditChainActive(ctx, false); err != nil {
			s.log.LogAttrs(ctx, slog.LevelWarn, "audit chain: could not record that it is off", slog.Any("err", err))
		}
	}
	if s.auditForwarder != nil {
		wg.Go(func() { s.auditForwarder.Run(ctx) })
	}
	if s.auditPruner != nil {
		s.log.LogAttrs(ctx, slog.LevelInfo, "audit retention is on: older rows of the audit log are deleted",
			slog.String("retention", s.cfg.Audit.Retention.String()))
		wg.Go(func() { s.auditPruner.Run(ctx) })
	}
}

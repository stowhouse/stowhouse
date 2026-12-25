package server

import (
	"context"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/inspector"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/scan"
)

// newScanning builds vulnerability rescanning (ADR 0042) when scan.enabled:
// the rescan loop Serve runs and the scan results the vulnerability rule
// reads. Without it both stay nil and no scanner is ever run.
func (s *Server) newScanning() error {
	cfg := s.cfg.Scan
	if !cfg.Enabled {
		return nil
	}
	names := make([]string, len(cfg.Scanners))
	for i, sc := range cfg.Scanners {
		names[i] = sc.Name
	}
	s.scanFacts = scan.NewFacts(s.meta, names)
	r, err := scan.New(scan.Options{Config: cfg, Store: s.meta, Blobs: s.blobs, Logger: s.log, Metrics: scan.NewMetrics(s.registry), Jobs: s.jobRuns,
		OSV: s.meta, OSVEcosystems: s.cfg.OSV.Ecosystems})
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	s.rescanner = r
	return nil
}

// newInspecting builds content inspection (ADR 0140) when inspect.enabled:
// the loop Serve runs. Without it nothing stored is ever opened.
func (s *Server) newInspecting() error {
	if !s.cfg.Inspect.Enabled {
		return nil
	}
	i, err := inspector.New(inspector.Options{Config: s.cfg.Inspect, Repositories: s.repositories, Store: s.meta, Blobs: s.blobs,
		Audit: s.audit, Logger: s.log, Metrics: inspector.NewMetrics(s.registry), Jobs: s.jobRuns})
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	s.inspector = i
	return nil
}

// policyFacts is the stored facts every policy engine reads: attestation
// evidence (stored, plus what the repository's sources fetch), plus scan
// results when scanning is on.
func (s *Server) policyFacts(sources ...provenance.Source) policy.Facts {
	pf := provenance.NewFacts(s.meta, s.blobs, s.sigstore, sources...)
	if s.scanFacts == nil {
		return pf
	}
	return nodeFacts{Facts: pf, scans: s.scanFacts}
}

// nodeFacts serves both the provenance rules (provenance.Evidence, through
// the embedded Facts) and the vulnerability rule (scan.Evidence),
// dispatching StoredFacts by kind.
type nodeFacts struct {
	*provenance.Facts
	scans *scan.Facts
}

var (
	_ provenance.Evidence = nodeFacts{}
	_ scan.Evidence       = nodeFacts{}
)

// StoredFacts implements policy.Facts.
func (f nodeFacts) StoredFacts(ctx context.Context, kind policy.FactKind, c coord.Coordinates, digest string) ([]policy.Fact, error) {
	if kind == policy.FactScan {
		return f.scans.StoredFacts(ctx, kind, c, digest)
	}
	return f.Facts.StoredFacts(ctx, kind, c, digest)
}

// Assess implements scan.Evidence.
func (f nodeFacts) Assess(ctx context.Context, c coord.Coordinates, digest string) (scan.Assessment, error) {
	return f.scans.Assess(ctx, c, digest)
}

// VEX implements scan.Evidence.
func (f nodeFacts) VEX(ctx context.Context, c coord.Coordinates, by []string) ([]meta.VEXDocument, error) {
	return f.scans.VEX(ctx, c, by)
}

// ScanGeneration implements scan.Evidence.
func (f nodeFacts) ScanGeneration(ctx context.Context) (int64, error) {
	return f.scans.ScanGeneration(ctx)
}

// Scanners implements scan.Evidence.
func (f nodeFacts) Scanners() []string { return f.scans.Scanners() }

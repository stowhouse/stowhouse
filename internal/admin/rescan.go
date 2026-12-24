package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Rescans holds the full vulnerability rescan an admin can ask for (ADR
// 0055). The metadata store implements it.
type Rescans interface {
	RequestRescan(ctx context.Context, actor string, at time.Time) (meta.Rescan, bool, error)
	RescanState(ctx context.Context) (meta.Rescan, error)
}

var (
	// ErrScanDisabled is returned by the rescan operations of a server
	// without scanning (scan.enabled).
	ErrScanDisabled = errors.New("vulnerability scanning is not enabled on this server")
	// ErrRescanPending is returned by RequestRescan while an earlier
	// request is waiting for the rescan loop or being worked through.
	ErrRescanPending = errors.New("a full rescan is already pending")
)

// ScanEnabled reports whether this server scans (scan.enabled).
func (s *Service) ScanEnabled() bool { return s.rescans != nil }

// RescanState returns the latest request for a full rescan.
func (s *Service) RescanState(ctx context.Context) (meta.Rescan, error) {
	if s.rescans == nil {
		return meta.Rescan{}, ErrScanDisabled
	}
	r, err := s.rescans.RescanState(ctx)
	if err != nil {
		return meta.Rescan{}, fmt.Errorf("admin: rescan state: %w", err)
	}
	return r, nil
}

// RequestRescan asks the rescan loop to scan every stored SBOM again with
// every scanner, whatever its last scan's age and database (ADR 0055), and
// audits the request. The loop takes it up within scan.poll_interval, on
// whichever replica holds the rescan lock, so one runs at a time; while one
// is pending the error wraps ErrRescanPending and nothing is recorded.
func (s *Service) RequestRescan(ctx context.Context, actor string) (meta.Rescan, error) {
	if s.rescans == nil {
		return meta.Rescan{}, ErrScanDisabled
	}
	r, ok, err := s.rescans.RequestRescan(ctx, actor, s.now())
	switch {
	case err != nil:
		return meta.Rescan{}, fmt.Errorf("admin: request rescan: %w", err)
	case !ok:
		return r, fmt.Errorf("admin: %w: %s asked at %s", ErrRescanPending, r.RequestedBy, r.RequestedAt.Format(time.RFC3339))
	}
	if s.audit != nil {
		err := s.audit.Activity(ctx, audit.Request{Principal: actor}, audit.Activity{
			Action:      meta.ActionScanRescan,
			Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemScan, Name: "rescan"},
			Reason:      "asked for a full vulnerability rescan of every stored SBOM through the admin API",
		})
		if err != nil {
			s.log.LogAttrs(ctx, slog.LevelError, "admin: audit rescan request", slog.String("error", err.Error()))
		}
	}
	return r, nil
}

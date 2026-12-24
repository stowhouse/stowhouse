package server

import (
	"context"
	"log/slog"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// auditAddressRefusal records a token used from outside its allowed_cidrs
// (ADR 0130): somebody else may have it.
func (s *Server) auditAddressRefusal(ctx context.Context, ref auth.AddressRefusal) {
	c := coord.Coordinates{Ecosystem: meta.AuditEcosystemToken, Name: ref.Principal}
	if workload, ok := strings.CutPrefix(ref.Principal, auth.PrincipalPrefix); ok {
		// A subject may have characters that no name in the audit log has.
		c.Ecosystem = meta.AuditEcosystemFederation
		c.Name, _, _ = strings.Cut(workload, ":")
	}
	err := s.audit.Activity(ctx, audit.Request{Repo: ref.Repo, ClientIP: ref.ClientIP, Principal: ref.Principal}, audit.Activity{
		Action: meta.ActionTokenRefuse, Coordinates: c,
		Reason: "the client's address is not in allowed_cidrs=" + strings.Join(ref.Allowed, ","),
		Attrs:  []slog.Attr{slog.Any("allowed_cidrs", ref.Allowed)},
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "server: audit refused token", slog.String("principal", ref.Principal), slog.String("error", err.Error()))
	}
}

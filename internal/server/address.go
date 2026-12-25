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
	} else if client, ok := strings.CutPrefix(ref.Principal, auth.CertificatePrincipalPrefix); ok {
		c.Ecosystem = meta.AuditEcosystemCertificate
		c.Name, _, _ = strings.Cut(client, ":")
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

// auditCertificate records a TLS client certificate that authenticated
// requests or was refused (ADR 0142): the event that says which certificate
// is behind a principal "cert:<rule>:<name>".
func (s *Server) auditCertificate(ctx context.Context, use auth.CertificateUse) {
	reason := use.Result
	if use.Certificate != "" {
		reason += ": " + use.Certificate
	}
	if use.Reason != "" {
		reason += "; " + use.Reason
	}
	// A name in a certificate may have characters that no name in the audit
	// log has: the coordinates name the rule, or nothing.
	err := s.audit.Activity(ctx, audit.Request{Repo: use.Repo, ClientIP: use.ClientIP, Principal: use.Principal}, audit.Activity{
		Action: meta.ActionClientCertificate, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemCertificate, Name: use.Rule},
		Reason: reason, Attrs: append([]slog.Attr{slog.String("result", use.Result)}, use.Attrs...),
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "server: audit client certificate", slog.String("principal", use.Principal), slog.String("error", err.Error()))
	}
}

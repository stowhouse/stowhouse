package admin

import (
	"context"
	"log/slog"
	"net/url"
	"slices"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// UpstreamCredentials are the credentials of upstream_credentials.dir (ADR
// 0088) as this replica has them, without their secrets.
type UpstreamCredentials struct {
	// Configured is whether the file sets upstream_credentials.dir.
	Configured  bool
	Credentials []upstream.CredentialInfo
	// Problem is why the directory cannot be read, or "".
	Problem string
}

// UpstreamCredentials lists the credentials of upstream_credentials.dir.
func (s *Service) UpstreamCredentials() UpstreamCredentials {
	infos, problem := s.creds.List()
	return UpstreamCredentials{Configured: s.creds != nil, Credentials: infos, Problem: problem}
}

// checkCredential refuses a repository that names a credential this
// replica cannot use for it: one that is not in upstream_credentials.dir,
// or that its file does not allow for the repository, its upstream or its
// token realms. The directory is read first, so that a credential added a
// moment ago is found. That a stored repository's credential is still
// allowed is the upstream client's to check, for every request; a write that
// leaves it, and where it goes, as stored is therefore not refused for it.
// Else a repository whose credential is gone could not even be taken offline
// without giving up the name, and be asked for anonymously from then on.
func (s *Service) checkCredential(ctx context.Context, r config.Repository) error {
	name := r.Upstream.CredentialName()
	if name == "" {
		return nil
	}
	if old := s.storedRepository(ctx, r); old.Upstream.CredentialName() == name && old.Format == r.Format &&
		old.Upstream.URL == r.Upstream.URL && slices.Equal(old.Upstream.TokenRealmHosts, r.Upstream.TokenRealmHosts) {
		return nil
	}
	// A failure leaves what was loaded before, which Check judges.
	_ = s.creds.Reload(ctx)
	return s.creds.Check(r)
}

func (s *Service) credentialProblem(r config.Repository) string {
	if err := s.creds.Check(r); err != nil {
		return err.Error()
	}
	return ""
}

// storedRepository returns the runtime repository eff replaces, for
// auditCredentialUse; zero when eff uses no credential or it cannot be
// read, which then counts as a new use.
func (s *Service) storedRepository(ctx context.Context, eff config.Repository) config.Repository {
	if eff.Upstream.CredentialName() == "" {
		return config.Repository{}
	}
	m, err := s.store.GetRuntimeRepository(ctx, eff.Name)
	if err != nil {
		return config.Repository{}
	}
	r, err := config.ParseRepositoryJSON(m.Spec)
	if err != nil {
		return config.Repository{}
	}
	return r
}

// auditCredentialUse records that a write made repository after use a
// credential of upstream_credentials.dir which before, what it replaced,
// did not use for the same upstream.
func (s *Service) auditCredentialUse(ctx context.Context, actor string, before, after config.Repository) {
	name, origin := after.Upstream.CredentialName(), originOf(after.Upstream.URL)
	if name == "" || s.audit == nil || before.Upstream.CredentialName() == name && originOf(before.Upstream.URL) == origin {
		return
	}
	err := s.audit.Activity(ctx, audit.Request{Repo: after.Name, Principal: actor}, audit.Activity{
		Action: meta.ActionUpstreamCredentialUse, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemCredential, Name: name},
		Reason: "used for " + origin, Attrs: []slog.Attr{slog.String("credential", name), slog.String("upstream", origin)},
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit upstream credential use", slog.String("repo", after.Name), slog.String("error", err.Error()))
	}
}

func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

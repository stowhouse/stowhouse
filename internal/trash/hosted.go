package trash

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Hosted returns the store a hosted repository's format handler deletes
// through: store itself for a repository the trash cannot cover, and
// otherwise store with its three deletes made under Context, as the
// request's principal and for meta.TrashCauseClient. Whether the trash is
// on is asked at each delete, so a runtime repository's setting applies
// without rebuilding its handler. Every other method is store's own.
//
// A handler's delete is a client's delete or unpublish, with a few
// exceptions the handlers make for themselves (the removal of a version
// left with no file, or of a half-written upload): those keep nothing,
// because the store keeps only deletes that removed a file, or keep what a
// client did send, which is as restorable as the rest.
func (s *Service) Hosted(store meta.Hosted, repo config.Repository) meta.Hosted {
	if s == nil || !config.TrashCovers(repo) {
		return store
	}
	return &hostedStore{Hosted: store, s: s, repo: repo.Name, eco: repo.Ecosystem()}
}

type hostedStore struct {
	meta.Hosted
	s    *Service
	repo string
	eco  string
}

func (h *hostedStore) ctx(ctx context.Context) (context.Context, audit.Request) {
	actor := auth.Principal(ctx)
	return h.s.Context(ctx, h.repo, actor, meta.TrashCauseClient), audit.Request{Repo: h.repo, Principal: actor}
}

// DeleteHostedVersion implements meta.Hosted.
func (h *hostedStore) DeleteHostedVersion(ctx context.Context, repo, name, version string) ([]meta.HostedFile, error) {
	if repo != h.repo {
		return h.Hosted.DeleteHostedVersion(ctx, repo, name, version)
	}
	tctx, req := h.ctx(ctx)
	files, err := h.Hosted.DeleteHostedVersion(tctx, repo, name, version)
	if err == nil {
		h.s.Moved(tctx, req, coord.Coordinates{Ecosystem: h.eco, Name: name, Version: version}, files)
	}
	return files, err
}

// DeleteHostedFile implements meta.Hosted.
func (h *hostedStore) DeleteHostedFile(ctx context.Context, repo, path string) (meta.HostedFile, error) {
	if repo != h.repo {
		return h.Hosted.DeleteHostedFile(ctx, repo, path)
	}
	tctx, req := h.ctx(ctx)
	f, err := h.Hosted.DeleteHostedFile(tctx, repo, path)
	if err == nil {
		h.s.Moved(tctx, req, coord.Coordinates{Ecosystem: h.eco, Name: f.Name, Version: f.Version}, []meta.HostedFile{f})
	}
	return f, err
}

// DeleteHostedPackage implements meta.Hosted.
func (h *hostedStore) DeleteHostedPackage(ctx context.Context, repo, name string) ([]meta.HostedFile, error) {
	if repo != h.repo {
		return h.Hosted.DeleteHostedPackage(ctx, repo, name)
	}
	tctx, req := h.ctx(ctx)
	files, err := h.Hosted.DeleteHostedPackage(tctx, repo, name)
	if err == nil {
		h.s.Moved(tctx, req, coord.Coordinates{Ecosystem: h.eco, Name: name}, files)
	}
	return files, err
}

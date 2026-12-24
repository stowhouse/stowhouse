package admin

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var (
	// ErrNotProxy is wrapped by errors for a cache operation on a
	// repository that does not exist or is not a proxy. It wraps
	// ErrNotFound.
	ErrNotProxy error = &kindError{"no proxy repository with that name", ErrNotFound}
	// errNoDocuments is the error of a cache operation on a Service built
	// without a document store.
	errNoDocuments = errors.New("admin: cache invalidation is not available")
)

const (
	// cachePage is how many documents an invalidation handles at a time.
	cachePage = 1000
	// expiryMargin is how much older than its lifetime an invalidated
	// document is made, for the difference between replicas' clocks and
	// for the documents a handler gives a lifetime of its own (at most a
	// minute). It comes off the time the document may still be served
	// stale.
	expiryMargin = 2 * time.Minute
)

// CacheInvalidation is what InvalidateCache did.
type CacheInvalidation struct {
	// Expired is how many documents the next request for each asks
	// upstream about again, Negatives how many remembered "not found"
	// answers were forgotten.
	Expired, Negatives int64
}

// InvalidateCache makes the cached upstream metadata of proxy repository
// repo expired as actor, so that every replica revalidates each document
// on its next request (ADR 0064): of the packages pattern matches
// (upstream.include syntax and names), or with "" of the whole repository.
// It removes negative-cache entries, but no document, blob, artifact or
// first-seen record. Documents that are never revalidated because their
// content cannot change are left alone; policy reads publish times from
// them. An invalid pattern is a *config.FieldError at "package".
func (s *Service) InvalidateCache(ctx context.Context, actor, repo, pattern string) (CacheInvalidation, error) {
	if s.documents == nil {
		return CacheInvalidation{}, errNoDocuments
	}
	r, err := s.Get(ctx, repo)
	switch {
	case errors.Is(err, ErrNotFound):
		return CacheInvalidation{}, fmt.Errorf("admin: %q: %w", repo, ErrNotProxy)
	case err != nil:
		return CacheInvalidation{}, err
	case r.Config.Type != config.TypeProxy:
		return CacheInvalidation{}, fmt.Errorf("admin: %q is a %s repository: %w", repo, cmp.Or(r.Config.Type, "broken"), ErrNotProxy)
	}
	var packager format.CachedPackager
	if s.packager != nil {
		packager = s.packager(r.Config.Format)
	}
	if pattern != "" {
		if packager == nil {
			return CacheInvalidation{}, &config.FieldError{Path: "package", Msg: fmt.Sprintf(
				"the metadata of a %s repository is not kept per package: leave package out to invalidate all of it", r.Config.Format)}
		}
		if config.IsLiteralName(pattern) {
			// A name, not a pattern: any spelling of it will do.
			pattern = format.NormalizePackage(r.Config.Format, pattern)
		}
		if err := config.ValidatePackagePattern(r.Config.Format, pattern); err != nil {
			return CacheInvalidation{}, &config.FieldError{Path: "package", Msg: err.Error()}
		}
	}

	var done CacheInvalidation
	to := s.now().Add(-r.Config.Upstream.MetadataTTL.Std() - expiryMargin)
	caches := []string{repo}
	if r.Config.Format == config.FormatGo {
		// The checksum database's documents (Server.repositoryHandler).
		caches = append(caches, repo+"/sumdb")
	}
	for _, cache := range caches {
		if err = s.invalidate(ctx, cache, r.Config, packager, pattern, to, &done); err != nil {
			break
		}
	}
	// A failure part way through has still invalidated what it reached.
	if err == nil || done != (CacheInvalidation{}) {
		s.auditInvalidation(ctx, actor, r.Config, pattern, done, err)
	}
	return done, err
}

// invalidate expires the documents cached under cache that belong to a
// package pattern matches, adding to done.
func (s *Service) invalidate(ctx context.Context, cache string, repo config.Repository, packager format.CachedPackager, pattern string, to time.Time, done *CacheInvalidation) error {
	after := ""
	for {
		page, err := s.documents.ListDocumentKeys(ctx, cache, after, cachePage)
		if err != nil {
			return fmt.Errorf("admin: invalidate the cache of %q: %w", repo.Name, err)
		}
		var keys []string
		for _, d := range page {
			var names []string
			fixed := false
			if packager != nil {
				names, fixed = packager.CachedPackage(repo, d.Key)
			}
			if fixed && !d.NotFound || pattern != "" && !slices.ContainsFunc(names, func(n string) bool {
				return format.MatchPackage(repo.Format, pattern, n)
			}) {
				continue
			}
			keys = append(keys, d.Key)
		}
		if len(keys) > 0 {
			expired, negatives, err := s.documents.ExpireDocuments(ctx, cache, keys, to)
			if err != nil {
				return fmt.Errorf("admin: invalidate the cache of %q: %w", repo.Name, err)
			}
			done.Expired += expired
			done.Negatives += negatives
		}
		if len(page) < cachePage {
			return nil
		}
		after = page[len(page)-1].Key
	}
}

func (s *Service) auditInvalidation(ctx context.Context, actor string, repo config.Repository, pattern string, done CacheInvalidation, failed error) {
	if s.audit == nil {
		return
	}
	reason := fmt.Sprintf("invalidated %d cached documents and %d negative entries through the admin API", done.Expired, done.Negatives)
	if failed != nil {
		reason += ", then failed"
	}
	err := s.audit.Activity(ctx, audit.Request{Repo: repo.Name, Principal: actor}, audit.Activity{
		Action:      meta.ActionCacheInvalidate,
		Coordinates: coord.Coordinates{Ecosystem: repo.Ecosystem(), Name: cmp.Or(pattern, config.AnySegments)},
		Reason:      reason,
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit cache invalidation", slog.String("repo", repo.Name), slog.String("error", err.Error()))
	}
}

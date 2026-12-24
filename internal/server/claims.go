package server

import (
	"context"
	"sync/atomic"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// claimNotifier is the server's metadata store with the hosted writes that
// add or release a claim (ADR 0019) moving gen once they succeed: a
// publish that claims its name, an oci write that claims its image name
// (ADR 0041, as amended), a claim import, and an admin's release. Every
// hosted handler, the admin layer and the replication puller write
// through it, so the proxies' dependency-confusion rules (ADR 0032)
// reload the claims on their next evaluation instead of serving a
// just-claimed name from the public registry for the rest of their cache
// lifetime. Other replicas do not see gen move; they pick up the claim
// within policy.DefaultClaimSetTTL.
//
// An oci write claims its name in the store's transaction unless it is
// claimed, and the store says which write inserted the claim
// (meta.ClaimReport): only that one moves gen, so the layers of a push
// do not each make every proxy reload the claims. The notifier keeps no
// record of its own of the names it has claimed. One would go stale with
// every release on another replica, and with a release here that
// overlaps a write.
type claimNotifier struct {
	meta.Store
	gen *atomic.Uint64
}

// claimed runs an oci write with a claim report and moves gen when the
// write succeeded and inserted the claim of its name.
func (s claimNotifier) claimed(ctx context.Context, write func(context.Context) error) error {
	ctx, report := meta.WithClaimReport(ctx)
	err := write(ctx)
	if err == nil && report.Inserted() {
		s.gen.Add(1)
	}
	return err
}

// CreateOCIUpload implements meta.OCIWrites.
func (s claimNotifier) CreateOCIUpload(ctx context.Context, u meta.OCIUpload, maxOpen int) error {
	return s.claimed(ctx, func(ctx context.Context) error { return s.Store.CreateOCIUpload(ctx, u, maxOpen) })
}

// ClaimOCIName implements meta.OCIWrites.
func (s claimNotifier) ClaimOCIName(ctx context.Context, c meta.HostedClaim) error {
	return s.claimed(ctx, func(ctx context.Context) error { return s.Store.ClaimOCIName(ctx, c) })
}

// LinkOCIBlob implements meta.OCI.
func (s claimNotifier) LinkOCIBlob(ctx context.Context, l meta.OCIBlobLink) error {
	return s.claimed(ctx, func(ctx context.Context) error { return s.Store.LinkOCIBlob(ctx, l) })
}

// PutOCIManifest implements meta.OCI.
func (s claimNotifier) PutOCIManifest(ctx context.Context, p meta.OCIManifestPut) (r meta.OCIPutResult, err error) {
	err = s.claimed(ctx, func(ctx context.Context) error {
		r, err = s.Store.PutOCIManifest(ctx, p)
		return err
	})
	return r, err
}

// PromoteOCI implements meta.Promotions: a promotion claims the image name
// in its target as a push does.
func (s claimNotifier) PromoteOCI(ctx context.Context, p meta.OCIPromotion) (r meta.OCIPromoteResult, err error) {
	err = s.claimed(ctx, func(ctx context.Context) error {
		r, err = s.Store.PromoteOCI(ctx, p)
		return err
	})
	return r, err
}

// PromoteHostedFile implements meta.Promotions: it claims the target path
// as a publish does.
func (s claimNotifier) PromoteHostedFile(ctx context.Context, p meta.FilePromotion) (meta.FilePromoteResult, error) {
	r, err := s.Store.PromoteHostedFile(ctx, p)
	if err == nil && !r.Unchanged {
		s.gen.Add(1)
	}
	return r, err
}

// ImportHostedClaim implements meta.Imports.
func (s claimNotifier) ImportHostedClaim(ctx context.Context, c meta.HostedClaim) (bool, error) {
	wrote, err := s.Store.ImportHostedClaim(ctx, c)
	if err == nil && wrote {
		s.gen.Add(1)
	}
	return wrote, err
}

// ReplaceHostedClaim implements meta.Imports. A claim whose writer and
// time were replaced claims what it claimed before: only a new one moves
// gen.
func (s claimNotifier) ReplaceHostedClaim(ctx context.Context, c meta.HostedClaim) (created, replaced bool, err error) {
	created, replaced, err = s.Store.ReplaceHostedClaim(ctx, c)
	if err == nil && created {
		s.gen.Add(1)
	}
	return created, replaced, err
}

// PutHosted implements meta.Hosted.
func (s claimNotifier) PutHosted(ctx context.Context, p meta.HostedPublish) (meta.HostedPutResult, error) {
	r, err := s.Store.PutHosted(ctx, p)
	if err == nil && p.Claim {
		s.gen.Add(1)
	}
	return r, err
}

// DeleteHostedClaim implements meta.Hosted.
func (s claimNotifier) DeleteHostedClaim(ctx context.Context, repo, name string) (meta.HostedClaim, error) {
	c, err := s.Store.DeleteHostedClaim(ctx, repo, name)
	if err == nil {
		s.gen.Add(1)
	}
	return c, err
}

// ClaimGeneration implements policy.ClaimSource.
func (c routerClaims) ClaimGeneration() uint64 { return c.s.claimGen.Load() }

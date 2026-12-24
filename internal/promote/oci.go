package promote

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// OCI promotion (ADR 0035, PROMO-3). The request names an image and a tag
// or manifest digest of it; what is copied is the image's closure
// (oci.PromotionClosure): its manifests, their referrers and cosign tags,
// and the blob links they reference. Each manifest the target's reads
// judge as itself is judged at the promote stage with the evidence the
// target will hold for it once the promotion commits (what it holds now
// and what the closure brings, read within the target reader's bounds),
// carried to the rules in the place of the target's own Source
// (provenance.WithBundles), and with the age reads will judge it by: the
// target's row when it holds the manifest already, which the copy keeps.
// Every manifest is judged at the publish stage, as a push of it would
// be. The store then copies the closure in one transaction
// (meta.PromoteOCI), charged to the target's quotas as a push is, after
// checking in that transaction that the target still holds everything
// the judgement read from it (oci.Closure.Target): a referrer, tag or
// manifest written to or deleted from the target in between is a 409.

// promoteOCI is steps 4 to 6 of Promote for an OCI image.
func (s *Service) promoteOCI(ctx context.Context, c Caller, req Request, pin *Pin, check bool, src, dst Repository, name, ref string) (Result, error) {
	if !oci.ValidName(name) {
		return Result{}, fmt.Errorf("%w: %q is not an OCI image name", ErrInvalid, name)
	}
	// A proxy's cache is read as the rows of a hosted repository
	// (oci.CacheStore), and every manifest of the closure through the
	// proxy's own handler (pullOCI).
	var store meta.OCI = s.store
	var cached *oci.CacheStore
	var pulls *cacheRead
	if src.Config.Type == config.TypeProxy {
		cached = oci.NewCacheStore(s.store, s.blobs, src.Config, name, c.Principal)
		store, pulls = cached, &cacheRead{s: s, c: c, src: src, dst: dst}
	}
	root, tag, err := s.ociRoot(ctx, store, pulls, req.From, name, ref)
	if err != nil {
		return Result{}, err
	}
	if pin != nil && pin.Digest != root {
		return Result{}, fmt.Errorf("%w: tag %s of %s in repository %s is no longer the image the %s recorded, %s", ErrConflict, tag, name, req.From, pin.owner(), pin.Digest)
	}
	cl, err := oci.PromotionClosure(ctx, store, s.blobs, req.From, req.To, name, root)
	if cached != nil && cached.Missing() != "" && (errors.Is(err, meta.ErrSourceChanged) || errors.Is(err, meta.ErrNotFound)) {
		return Result{}, incompleteCache(req.From, name, root, cached.Missing())
	}
	var me *oci.Error
	switch {
	case errors.Is(err, oci.ErrClosureTooLarge), errors.As(err, &me):
		// The latter is a manifest stored or cached before the parser
		// refused its like (oci.ParseManifest): retrying cannot help.
		return Result{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	case errors.Is(err, oci.ErrPromotionsBusy):
		return Result{}, fmt.Errorf("%w: %w; retry", ErrConflict, err)
	case errors.Is(err, meta.ErrTargetChanged):
		return Result{}, targetChanged(name, req.To)
	case errors.Is(err, meta.ErrSourceChanged):
		return Result{}, fmt.Errorf("%w: image %s in repository %s changed during the promotion; retry", ErrConflict, name, req.From)
	case errors.Is(err, meta.ErrNotFound):
		return Result{}, fmt.Errorf("%w: repository %s has no manifest %s of %s", ErrNotFound, req.From, root, name)
	case err != nil:
		return Result{}, fmt.Errorf("promote: %s: %w", req.From, err)
	}
	findings, reason, err := judgeOCI(ctx, dst, name, cl)
	if err != nil {
		return Result{}, err
	}
	if cached != nil {
		if err := pulls.pullOCI(ctx, name, cl, root, tag); err != nil {
			return Result{}, err
		}
	}
	p := meta.OCIPromotion{From: req.From, To: req.To, Name: name, Version: ref, Links: cl.Links, Judged: cl.Target,
		Actor: c.Principal, Time: s.now(), MaxBytes: dst.Config.QuotaBytes(), NamespaceMaxBytes: dst.Config.NamespaceQuotas()}
	if cached != nil {
		p.Cache = &meta.OCICachedSource{Name: cached.Upstream(), TagKeys: cached.TagKeys()}
	}
	for _, m := range cl.Manifests {
		p.Manifests = append(p.Manifests, m.OCIPromotedManifest)
		p.Forget = append(p.Forget, ociCoords(name, m.Manifest.Digest))
	}
	immutable := func(t string) bool { return dst.Config.OCI != nil && meta.MatchOCITag(dst.Config.OCI.ImmutableTags, t) }
	for _, t := range cl.Tags {
		t.MoveTag = !immutable(t.Tag)
		p.Tags = append(p.Tags, t)
	}
	if tag != "" {
		p.Tags = append(p.Tags, meta.OCIPromotedTag{Tag: tag, Digest: root, MoveTag: !immutable(tag)})
	}
	failed := func(err error) error {
		var qe *meta.QuotaError
		var te *meta.OCITagExistsError
		switch {
		case errors.As(err, &qe):
			return fmt.Errorf("%w: %s", ErrConflict, qe.Error())
		case errors.As(err, &te):
			return immutableTag(name, te.Tag, req.To, te.Digest)
		case errors.Is(err, meta.ErrSourceChanged):
			return fmt.Errorf("%w: image %s in repository %s changed during the promotion; retry", ErrConflict, name, req.From)
		case errors.Is(err, meta.ErrConflict):
			// meta.ErrTargetChanged, or a row of the target a concurrent
			// request deleted under the copy.
			return targetChanged(name, req.To)
		}
		return fmt.Errorf("promote: %w", err)
	}
	if check {
		return Result{Coordinates: ociCoords(name, root), DryRunFindings: findings, PolicyReason: reason,
			prepared: &prepared{unit: meta.ReleaseUnit{OCI: &p}, dst: dst, failed: failed}}, s.checkTags(ctx, p)
	}
	out, err := s.store.PromoteOCI(ctx, p)
	if err != nil {
		return Result{}, failed(err)
	}
	res := Result{Promotion: out.Promotion, Coordinates: ociCoords(name, root), DryRunFindings: findings, PolicyReason: reason}
	s.promoted(ctx, c, res)
	return res, nil
}

// targetChanged is the 409 of a promotion whose target did not stay as it
// was judged.
func targetChanged(name, to string) error {
	return fmt.Errorf("%w: image %s in repository %s changed during the promotion; retry", ErrConflict, name, to)
}

// incompleteCache is the error of a promotion out of the cache of proxy
// repository from whose image name, at manifest root, the cache does not
// hold all of: missing names the first manifest or blob it lacks.
func incompleteCache(from, name string, root blob.Digest, missing string) error {
	if missing == "manifest "+root.String() {
		return fmt.Errorf("%w: proxy repository %s has not cached manifest %s of %s: only what was pulled through it can be promoted",
			ErrNotFound, from, root, name)
	}
	return fmt.Errorf("%w: the cache of proxy repository %s holds only a part of %s@%s (not %s): a promotion copies a whole image and fetches nothing. "+
		"Pull all of it through the proxy first (every platform of an index, for example with crane copy or skopeo copy --all), "+
		"or promote one platform's manifest by its digest",
		ErrConflict, from, name, root, missing)
}

// pullOCI reads every manifest of cl, the closure of manifest root of
// image name in r's proxy, through the proxy's own handler, as a client
// pulls it: by the cosign tag that names it when the closure copies one
// (the proxy then judges it by its subject, as it does for a client),
// else by its digest. The proxy's rules judge each read; a manifest it
// refuses, or no longer serves from its cache, fails the promotion. tag
// is the tag root was read by already (ociRoot), or "".
func (r *cacheRead) pullOCI(ctx context.Context, name string, cl oci.Closure, root blob.Digest, tag string) error {
	byTag := map[blob.Digest]string{}
	for _, t := range cl.Tags {
		if _, ok := byTag[t.Digest]; !ok {
			byTag[t.Digest] = t.Tag
		}
	}
	for _, m := range cl.Manifests {
		d := m.Manifest.Digest
		if d == root && tag != "" {
			continue
		}
		ref := d.String()
		if t, ok := byTag[d]; ok {
			ref = t
		}
		if _, err := r.manifest(ctx, name, ref, d); err != nil {
			return err
		}
	}
	return nil
}

// manifest pulls the manifest ref (a tag or a digest) of image name
// through r's proxy and returns its digest, which must be want unless
// want is zero. A manifest the proxy's rules refuse is a *RefusedError.
func (r *cacheRead) manifest(ctx context.Context, name, ref string, want blob.Digest) (blob.Digest, error) {
	what := name + ":" + ref
	if strings.Contains(ref, ":") {
		what = name + "@" + ref
	}
	h := sha256.New()
	p, err := r.pull(ctx, name+"/manifests/"+ref, nil, true, h)
	switch {
	case err != nil:
		return blob.Digest{}, err
	case p.status == http.StatusNotFound && want.IsZero():
		return blob.Digest{}, fmt.Errorf("%w: proxy repository %s has no tag %s of %s", ErrNotFound, r.src.Config.Name, ref, name)
	case p.status != http.StatusOK:
		return blob.Digest{}, r.failed(p, what)
	}
	judged := false
	for _, j := range p.judged {
		if j.Repo == r.src.Config.Name {
			if j.Result.Refused() {
				return blob.Digest{}, r.refusal(p)
			}
			judged = judged || j.Version
		}
	}
	if !judged {
		return blob.Digest{}, fmt.Errorf("promote: proxy repository %s served %s without judging it", r.src.Config.Name, what)
	}
	d := blob.Digest(h.Sum(nil))
	if !want.IsZero() && d != want {
		return blob.Digest{}, fmt.Errorf("%w: %s in proxy repository %s is now %s, not the %s the promotion read; retry", ErrConflict, what, r.src.Config.Name, d, want)
	}
	return d, nil
}

// ociRoot returns the manifest ref names in image name of repo, read
// from store: ref itself when it is a digest, else the manifest tag ref
// points at, with the tag. For a proxy (pulls is not nil) the tag is
// read through the proxy's handler, which revalidates it with the
// upstream and judges its manifest as for a pull.
func (s *Service) ociRoot(ctx context.Context, store meta.OCI, pulls *cacheRead, repo, name, ref string) (blob.Digest, string, error) {
	if strings.Contains(ref, ":") {
		d, err := oci.ParseDigest(ref)
		if err != nil {
			return blob.Digest{}, "", fmt.Errorf("%w: %q is neither a tag nor a sha256 manifest digest", ErrInvalid, ref)
		}
		return d, "", nil
	}
	switch {
	case !oci.ValidTag(ref):
		return blob.Digest{}, "", fmt.Errorf("%w: %q is neither a tag nor a sha256 manifest digest", ErrInvalid, ref)
	case meta.IsFallbackTag(ref):
		return blob.Digest{}, "", fmt.Errorf("%w: %s is a cosign tag; promote the image it is about, which copies it", ErrInvalid, ref)
	}
	if pulls != nil {
		d, err := pulls.manifest(ctx, name, ref, blob.Digest{})
		if err != nil {
			return blob.Digest{}, "", err
		}
		// The tag's cached document, which the store checks at the commit.
		if got, err := store.GetOCITag(ctx, repo, name, ref); err != nil || got != d {
			return blob.Digest{}, "", fmt.Errorf("%w: tag %s of %s in proxy repository %s moved during the promotion; retry", ErrConflict, ref, name, repo)
		}
		return d, ref, nil
	}
	d, err := store.GetOCITag(ctx, repo, name, ref)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return blob.Digest{}, "", fmt.Errorf("%w: repository %s has no tag %s of %s", ErrNotFound, repo, ref, name)
	case err != nil:
		return blob.Digest{}, "", fmt.Errorf("promote: %s: %w", repo, err)
	}
	return d, ref, nil
}

// ociCoords are the coordinates of manifest d of image name, as reads
// judge it.
func ociCoords(name string, d blob.Digest) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatOCI, Name: name, Version: d.String()}
}

// judgeOCI is step 5 for an OCI image: each manifest of cl, in copy
// order, at the promote stage when reads judge it as itself, with its
// evidence, then at the publish stage, by dst's rules. A manifest dst
// holds already is judged by the creation time of dst's row, which the
// promotion keeps and reads judge by, not the source's
// (oci.PromotedManifest.Published). It reads nothing from dst's store:
// everything the verdict rests on is in cl, which names what was read
// (cl.Target) for the store to check when it copies. It returns the
// dry-run findings of the allowed promotion with their reason.
func judgeOCI(ctx context.Context, dst Repository, name string, cl oci.Closure) (findings []string, reason string, err error) {
	seen := map[string]bool{}
	note := func(r policy.Result) {
		for _, d := range r.DryRunFindings {
			if !seen[d] {
				seen[d] = true
				findings = append(findings, d)
				reason = r.Reason
			}
		}
	}
	for _, m := range cl.Manifests {
		cs := ociCoords(name, m.Manifest.Digest)
		info := policy.VersionInfo{Coordinates: cs, Published: m.Manifest.CreatedAt, ArtifactDigest: m.Manifest.Digest.String()}
		if m.Judged {
			info.Published = m.Published
			mctx := provenance.WithBundles(ctx, cs, info.ArtifactDigest, m.Evidence, m.EvidenceErr)
			res, err := dst.Policy.EvaluatePromote(mctx, cs, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
				return info, nil
			}))
			if err != nil {
				return nil, "", fmt.Errorf("promote: %s: promote policy: %w", dst.Config.Name, err)
			}
			if res.Refused() {
				return nil, "", &RefusedError{Repo: dst.Config.Name, Coordinates: cs, Stage: StagePromote, Rule: res.Rule, Reason: res.Reason}
			}
			note(res)
		}
		// The publish stage, as the target judges a push of the manifest
		// (oci.Handler.putManifest).
		res, err := dst.Policy.EvaluatePublish(ctx, policy.VersionInfo{Coordinates: cs, ArtifactDigest: info.ArtifactDigest})
		if err != nil {
			return nil, "", fmt.Errorf("promote: %s: publish policy: %w", dst.Config.Name, err)
		}
		if res.Refused() {
			return nil, "", &RefusedError{Repo: dst.Config.Name, Coordinates: cs, Stage: StagePublish, Rule: res.Rule, Reason: res.Reason}
		}
		note(res)
	}
	return findings, reason, nil
}

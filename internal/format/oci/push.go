package oci

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Manifest pushes and deletions (ADR 0021). A manifest PUT is checked
// (media type, strict parse, the digest a by-digest PUT names), judged by
// the repository's publish-stage policy rules as oci:<image>@<digest>
// (ADR 0024; blobs alone carry no package identity, so this is where an
// image is judged), its bytes stored as a blob, and its row, references
// and tag written in one store transaction that refuses a reference the
// image does not hold (MANIFEST_BLOB_UNKNOWN). Tags move freely unless they match the
// repository's oci.immutable_tags. Deletes need ActionDelete; a manifest
// or blob still referenced by a manifest of the image is refused (409).

// subjectHeader is the header a manifest PUT with a subject is answered
// with, naming it, so a client knows the registry indexed it for the
// referrers API.
const subjectHeader = "OCI-Subject"

// The tag query parameter and OCI-Tag header of a manifest push by digest
// (distribution-spec main branch, unreleased; ADR 0021's amendment). A
// client pushing <image>/manifests/<digest>?tag=a&tag=b asks for the
// manifest to be stored and those tags pointed at it in one request. Each
// tag set is echoed in an OCI-Tag response header, which is how the
// client learns the registry honoured the parameter rather than ignoring
// it.
const (
	tagParam  = "tag"
	tagHeader = "OCI-Tag"
	// MaxPushTags bounds the tag parameters of one push, which are set in
	// one transaction. It is a bound on a request, as MaxManifestBytes is.
	MaxPushTags = 64
)

// pushTags returns the tags a push by digest names in its tag query
// parameters, in the order given, each once. A query that does not parse
// (a bad escape, a semicolon) is refused rather than read in part, since
// a tag it hid would silently not be set.
func pushTags(r *http.Request) ([]string, error) {
	if r.URL.RawQuery == "" {
		return nil, nil
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, invalidManifest("malformed query of a manifest push: " + err.Error())
	}
	var tags []string
	for _, t := range q[tagParam] {
		if !ValidTag(t) {
			return nil, invalidManifest("invalid tag " + quote(t) + " in the tag query parameter")
		}
		if slices.Contains(tags, t) {
			continue
		}
		// Refused at the first tag past the bound, so the scan above never
		// covers more than MaxPushTags.
		if len(tags) == MaxPushTags {
			return nil, invalidManifest(fmt.Sprintf("more than the %d tags one push may set in tag query parameters", MaxPushTags))
		}
		tags = append(tags, t)
	}
	return tags, nil
}

// immutable reports whether tag cannot move (oci.immutable_tags).
func (h *Handler) immutable(tag string) bool { return meta.MatchOCITag(h.immutableTags, tag) }

// putManifest answers PUT <image>/manifests/<tag or digest>.
func (h *Handler) putManifest(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	if err := h.hosted.Authorize(r, auth.ActionWrite, rt.Name); err != nil {
		h.hosted.FailUpload(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.FailUpload(w, r, c, err)
		return
	}
	var want blob.Digest
	var tags []string
	var err error
	tag := rt.Reference
	if strings.Contains(rt.Reference, ":") {
		d, err := ParseDigest(rt.Reference)
		if err != nil {
			h.refuse(w, r, c, err, true)
			return
		}
		want, tag = d, ""
		// The parameter belongs to a push by digest; on a push by tag it
		// is ignored, as any unknown parameter is, and no OCI-Tag header
		// is sent.
		if tags, err = pushTags(r); err != nil {
			h.refuse(w, r, c, err, true)
			return
		}
	} else if !ValidTag(tag) {
		h.refuse(w, r, c, invalidManifest("invalid tag "+quote(tag)), true)
		return
	}
	if r.ContentLength > MaxManifestBytes {
		h.refuse(w, r, c, errorf(http.StatusRequestEntityTooLarge, CodeSizeInvalid, "manifest larger than 4 MiB"), true)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxManifestBytes+1))
	if err != nil {
		h.hosted.FailUpload(w, r, c, fmt.Errorf("oci: reading manifest of %s: %w", rt.Name, err))
		return
	}
	m, err := ParseManifest(r.Header.Get("Content-Type"), body)
	if err != nil {
		h.refuse(w, r, c, err, true)
		return
	}
	d := blob.Sum(body)
	c = coords(rt.Name, d)
	if !want.IsZero() && want != d {
		h.refuse(w, r, c, errorf(http.StatusBadRequest, CodeDigestInvalid,
			fmt.Sprintf("manifest has digest %s, not the %s it was pushed as", d, want)), true)
		return
	}
	// Judged before anything is stored: a refused manifest leaves no blob,
	// row, reference or tag, so the blobs it names stay unreferenced.
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: c, ArtifactDigest: d.String()})
	if err != nil {
		h.hosted.FailUpload(w, r, c, err)
		return
	}
	info, err := h.deps.Blobs.Put(ctx, bytes.NewReader(body), d)
	if err != nil {
		h.hosted.FailUpload(w, r, c, fmt.Errorf("oci: storing manifest %s of %s: %w", d, rt.Name, err))
		return
	}
	annotations, err := storedAnnotations(m.Annotations)
	if err != nil {
		h.hosted.FailUpload(w, r, c, fmt.Errorf("oci: annotations of manifest %s of %s: %w", d, rt.Name, err))
		return
	}
	extra := make([]meta.OCITagPut, len(tags))
	for i, t := range tags {
		extra[i] = meta.OCITagPut{Tag: t, Move: !h.immutable(t)}
	}
	res, err := h.store.PutOCIManifest(ctx, meta.OCIManifestPut{
		Manifest: meta.OCIManifest{Repo: h.repo, Name: rt.Name, Digest: d, MediaType: m.MediaType, ArtifactType: m.ArtifactType,
			Subject: m.Subject, Annotations: annotations, Size: int64(len(body))},
		Refs: m.Refs(), Tag: tag, MoveTag: !h.immutable(tag), Tags: extra, Actor: auth.Principal(ctx), Time: h.now(), Pin: info.Pin,
		MaxBytes: h.hosted.MaxBytes(), NamespaceMaxBytes: h.hosted.NamespaceMaxBytes(),
	})
	var ue *meta.OCIRefUnknownError
	var te *meta.OCITagExistsError
	var qe *meta.QuotaError
	switch {
	case errors.As(err, &qe):
		h.hosted.FailUpload(w, r, c, hosted.OverQuota(qe))
		return
	case errors.As(err, &ue):
		h.refuse(w, r, c, errorf(http.StatusBadRequest, CodeManifestBlobUnknown,
			fmt.Sprintf("manifest references %s %s, which %s does not hold: push it first", ue.Ref.Kind, ue.Ref.Digest, rt.Name)), true)
		return
	case errors.As(err, &te):
		h.refuse(w, r, c, errorf(http.StatusConflict, CodeDenied,
			fmt.Sprintf("tag %s:%s is immutable (oci.immutable_tags) and points at %s", rt.Name, te.Tag, te.Digest)), true)
		return
	case errors.Is(err, meta.ErrInvalid):
		h.refuse(w, r, c, invalidManifest(err.Error()), true)
		return
	case errors.Is(err, meta.ErrConflict):
		h.refuse(w, r, c, errorf(http.StatusConflict, CodeDenied, "manifest "+d.String()+" was deleted while it was pushed; push it again"), true)
		return
	case err != nil:
		h.hosted.FailUpload(w, r, c, fmt.Errorf("oci: manifest %s of %s: %w", d, rt.Name, err))
		return
	}
	result, action, verb := hosted.ResultCreated, meta.ActionHostedPublish, "published"
	if !res.Moved.IsZero() || len(res.MovedTags) > 0 {
		result, action, verb = hosted.ResultReplaced, meta.ActionHostedOverwrite, "moved"
	}
	h.count(result, int64(len(body)))
	attrs := []slog.Attr{slog.String("digest", d.String()), slog.Int64("size", int64(len(body)))}
	attrs = append(attrs, check.Attrs()...)
	what := rt.Name + "@" + d.String()
	if tag != "" {
		attrs = append(attrs, slog.String("tag", tag))
		what = rt.Name + ":" + tag + " to " + d.String()
		if !res.Moved.IsZero() {
			attrs = append(attrs, slog.String("previous", res.Moved.String()))
		}
	}
	if len(tags) > 0 {
		attrs = append(attrs, slog.Any("tags", tags))
		what = rt.Name + ":" + strings.Join(tags, ",") + " to " + d.String()
		if len(res.MovedTags) > 0 {
			prev := make([]string, len(res.MovedTags))
			for i, mv := range res.MovedTags {
				prev[i] = mv.Tag + "=" + mv.From.String()
			}
			attrs = append(attrs, slog.Any("previous_tags", prev))
		}
	}
	h.audited(r, action, c, verb+" "+what, attrs...)
	// A legacy cosign tag (sha256-<hex>.sig) names its subject, whether
	// the push was by that tag or named it in a tag parameter.
	pushed := tags
	if tag != "" {
		pushed = []string{tag}
	}
	h.recordPushed(ctx, rt.Name, pushed, m, body)
	h.indexSBOMs(ctx, rt.Name, pushed, m, body)
	hdr := w.Header()
	hdr.Set("Location", h.mount+rt.Name+"/manifests/"+d.String())
	hdr.Set("Docker-Content-Digest", d.String())
	if !m.Subject.IsZero() {
		hdr.Set(subjectHeader, m.Subject.String())
	}
	for _, t := range tags {
		hdr.Add(tagHeader, t)
	}
	hdr.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// deleteManifest answers DELETE <image>/manifests/<tag or digest>: a tag
// is untagged, a digest deletes the manifest and every tag pointing at
// it (202 either way).
func (h *Handler) deleteManifest(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	if err := h.hosted.Authorize(r, auth.ActionDelete, rt.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	unknown := errorf(http.StatusNotFound, CodeManifestUnknown, "manifest unknown: "+rt.Name+manifestSuffix(rt.Reference))
	ref, err := ParseReference(rt.Reference)
	if err != nil {
		h.refuse(w, r, c, err, false)
		return
	}
	if ref.Tag != "" {
		if h.immutable(ref.Tag) {
			h.refuse(w, r, c, errorf(http.StatusConflict, CodeDenied,
				fmt.Sprintf("tag %s:%s is immutable (oci.immutable_tags)", rt.Name, ref.Tag)), false)
			return
		}
		d, err := h.store.DeleteOCITag(ctx, h.repo, rt.Name, ref.Tag)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			h.refuse(w, r, c, unknown, false)
			return
		case err != nil:
			h.hosted.Fail(w, r, c, fmt.Errorf("oci: tag %s:%s: %w", rt.Name, ref.Tag, err))
			return
		}
		c = coords(rt.Name, d)
		h.audited(r, meta.ActionHostedDelete, c, "untagged "+rt.Name+":"+ref.Tag,
			slog.String("tag", ref.Tag), slog.String("digest", d.String()))
		accepted(w)
		return
	}
	c = coords(rt.Name, ref.Digest)
	tags, err := h.store.DeleteOCIManifest(ctx, meta.OCIManifestDelete{Repo: h.repo, Name: rt.Name, Digest: ref.Digest, Immutable: h.immutableTags})
	var re *meta.OCIReferencedError
	var ie *meta.OCITagImmutableError
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.refuse(w, r, c, unknown, false)
		return
	case errors.As(err, &re):
		h.refuse(w, r, c, errorf(http.StatusConflict, CodeDenied,
			fmt.Sprintf("manifest %s is referenced by index %s; delete the index first", ref.Digest, re.By)), false)
		return
	case errors.As(err, &ie):
		h.refuse(w, r, c, errorf(http.StatusConflict, CodeDenied,
			fmt.Sprintf("immutable tag %s:%s (oci.immutable_tags) points at %s", rt.Name, ie.Tag, ref.Digest)), false)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, fmt.Errorf("oci: manifest %s of %s: %w", ref.Digest, rt.Name, err))
		return
	}
	h.audited(r, meta.ActionHostedDelete, c, "deleted "+rt.Name+"@"+ref.Digest.String(),
		slog.String("digest", ref.Digest.String()), slog.Any("tags", tags))
	accepted(w)
}

// deleteBlob answers DELETE <image>/blobs/<digest>: the blob is unlinked
// from the image (202) unless a manifest of the image references it.
func (h *Handler) deleteBlob(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	if err := h.hosted.Authorize(r, auth.ActionDelete, rt.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	d, err := ParseDigest(rt.Reference)
	if err != nil {
		h.refuse(w, r, c, err, false)
		return
	}
	err = h.store.DeleteOCIBlobLink(ctx, h.repo, rt.Name, d)
	var re *meta.OCIReferencedError
	switch {
	case errors.Is(err, meta.ErrNotFound):
		h.refuse(w, r, c, errorf(http.StatusNotFound, CodeBlobUnknown, "blob unknown: "+rt.Name+"@"+d.String()), false)
		return
	case errors.As(err, &re):
		h.refuse(w, r, c, errorf(http.StatusConflict, CodeDenied,
			fmt.Sprintf("blob %s is referenced by manifest %s; delete the manifest first", d, re.By)), false)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, fmt.Errorf("oci: blob %s of %s: %w", d, rt.Name, err))
		return
	}
	h.audited(r, meta.ActionHostedDelete, c, "deleted blob "+rt.Name+"@"+d.String(), slog.String("digest", d.String()))
	accepted(w)
}

// accepted answers a delete: 202 with no body.
func accepted(w http.ResponseWriter) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusAccepted)
}

// count observes one upload (a blob or a manifest) with its result and the
// bytes it stored.
func (h *Handler) count(result string, n int64) {
	if h.deps.Metrics != nil {
		h.deps.Metrics.HostedUpload(h.repo, config.FormatOCI, result, n)
	}
}

// audited records an activity event of the request, logging a failure to
// record it.
func (h *Handler) audited(r *http.Request, action string, c coord.Coordinates, reason string, attrs ...slog.Attr) {
	if c.Validate() != nil {
		return
	}
	ctx := r.Context()
	err := h.deps.Audit.Activity(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), audit.Activity{
		Action: action, Coordinates: c, Reason: reason, Attrs: attrs,
	})
	if err != nil {
		h.log.ErrorContext(ctx, "oci: audit", "repo", h.repo, "action", action, "coords", c.String(), "err", err)
	}
}

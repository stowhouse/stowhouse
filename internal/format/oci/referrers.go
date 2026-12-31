package oci

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The referrers API (distribution spec 1.1): GET
// <image>/referrers/<digest> lists the manifests of the image whose
// subject is the digest (signatures, attestations, SBOMs) as an image
// index, optionally only those of one artifactType. The subject need not
// exist: a signature may be pushed before what it signs, and a digest
// without referrers lists none. A subject the image holds is judged by
// policy first, as a pull of it is: the referrers of a refused manifest
// are refused (403), and listing them is no use of it, so it is not
// touched. A subject that is itself evidence is judged by its own subject
// (the referrers of a signature are listed when the image it signs
// passes). Referrers themselves are not filtered by policy, as tag
// listings are not; pulling a refused referrer is refused (a signature or
// attestation is judged by its subject, see signatures.go). On a group's
// read, an image name the repository does not hold is 404 NAME_UNKNOWN
// rather than an empty listing (ADR 0041). A listing of a subject it
// holds says so (format.HeaderOCISubjectHeld), and the group then lists
// this repository's signatures of it and no other member's.
//
// A listing is paged so that anyone who may push to the image cannot make
// it unbounded: a page holds at most maxReferrers descriptors and about
// maxReferrersBytes of JSON, each descriptor's annotations at most
// maxAnnotationBytes (a manifest with more is listed without them; the
// manifest itself keeps them). A page with more after it carries a Link
// header naming the next (rel="next", as the spec pages), whose ?last=
// is the last digest listed.

var (
	// maxReferrers bounds the descriptors of one page.
	maxReferrers = 1000
	// maxReferrersBytes bounds the JSON of one page's descriptors; a page
	// holds at least one.
	maxReferrersBytes = 4 << 20
	// maxAnnotationBytes bounds the annotations of one descriptor, as
	// JSON.
	maxAnnotationBytes = 16 << 10
)

// filtersHeader names the filters a referrers listing applied.
const filtersHeader = "OCI-Filters-Applied"

// referrerDescriptor is one entry of a referrers listing.
type referrerDescriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// referrerIndex is the body of a referrers listing.
type referrerIndex struct {
	SchemaVersion int                  `json:"schemaVersion"`
	MediaType     string               `json:"mediaType"`
	Manifests     []referrerDescriptor `json:"manifests"`
}

// storedAnnotations is the annotations column of a manifest: its
// annotations as a JSON object, or "" when it has none or when they are
// more than the referrers API lists.
func storedAnnotations(a map[string]string) (string, error) {
	if len(a) == 0 {
		return "", nil
	}
	b, err := json.Marshal(a, json.Deterministic(true))
	if err != nil || len(b) > maxAnnotationBytes {
		return "", err
	}
	return string(b), nil
}

// referrers answers GET <image>/referrers/<digest>[?artifactType=][&last=].
func (h *Handler) referrers(w http.ResponseWriter, r *http.Request, rt Route) {
	ctx := r.Context()
	c := coords(rt.Name, blob.Digest{})
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	d, err := ParseDigest(rt.Reference)
	if err != nil {
		writeErr(w, err)
		return
	}
	if format.GroupRead(r, h.repo) {
		// A group asks hosted members first and skips its proxies for an
		// image name one of them answers: an empty listing for a name this
		// repository does not hold would claim every name (ADR 0041).
		switch ok, err := h.store.HasOCIName(ctx, h.repo, rt.Name); {
		case err != nil:
			h.hosted.Fail(w, r, c, err)
			return
		case !ok:
			WriteError(w, http.StatusNotFound, CodeNameUnknown, "repository name not known to registry: "+h.repo+"/"+rt.Name)
			return
		}
	}
	// The subject, when the image holds it, is judged first: the
	// signatures of a manifest the rules refuse are not listed either.
	switch s, err := h.store.GetOCIManifest(ctx, h.repo, rt.Name, d); {
	case errors.Is(err, meta.ErrNotFound):
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	default:
		// An evidence manifest (a signature or attestation) is judged by
		// its subject, as a pull of it is: a client that walks the graph
		// (oras discover) lists the referrers of each signature, and a
		// signature is never signed itself.
		judged := s
		switch js, ok, err := h.hostedSubject(ctx, rt.Name, "", s); {
		case err != nil:
			h.hosted.Fail(w, r, c, err)
			return
		case ok:
			judged = js
		}
		if _, ok := h.judge(w, r, rt.Name, judged); !ok {
			return
		}
		if format.GroupRead(r, h.repo) {
			w.Header().Set(format.HeaderOCISubjectHeld, "1")
		}
	}
	q := r.URL.Query()
	f := meta.OCIReferrerFilter{Repo: h.repo, Name: rt.Name, Subject: d, ArtifactType: q.Get("artifactType"), Limit: maxReferrers + 1}
	if v := q.Get("last"); v != "" {
		if f.After, err = ParseDigest(v); err != nil {
			writeErr(w, err)
			return
		}
	}
	ms, err := h.store.ListOCIReferrers(ctx, f)
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("oci: referrers of %s@%s: %w", rt.Name, d, err))
		return
	}
	idx := referrerIndex{SchemaVersion: 2, MediaType: MediaTypeImageIndex, Manifests: make([]referrerDescriptor, 0, min(len(ms), maxReferrers))}
	size, more := 0, false
	for i, m := range ms {
		rd := h.referrer(r, rt, m)
		b, err := json.Marshal(rd, json.Deterministic(true))
		if err != nil {
			h.hosted.Fail(w, r, c, fmt.Errorf("oci: referrer %s of %s@%s: %w", m.Digest, rt.Name, d, err))
			return
		}
		if i == maxReferrers || (i > 0 && size+len(b)+1 > maxReferrersBytes) {
			more = true
			break
		}
		size += len(b) + 1
		idx.Manifests = append(idx.Manifests, rd)
	}
	hdr := w.Header()
	if f.ArtifactType != "" {
		hdr.Set(filtersHeader, "artifactType")
	}
	if more {
		next := url.Values{"last": {idx.Manifests[len(idx.Manifests)-1].Digest}}
		if f.ArtifactType != "" {
			next.Set("artifactType", f.ArtifactType)
		}
		hdr.Set("Link", "<"+h.mount+rt.Name+"/referrers/"+d.String()+"?"+next.Encode()+`>; rel="next"`)
	}
	b, err := json.Marshal(idx, json.Deterministic(true))
	if err != nil {
		h.hosted.Fail(w, r, c, fmt.Errorf("oci: referrers of %s@%s: %w", rt.Name, d, err))
		return
	}
	hdr.Set("Content-Type", MediaTypeImageIndex)
	hdr.Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// referrer is the descriptor of referrer m: with its stored annotations
// unless they are more than maxAnnotationBytes (stored by an older
// release) or unreadable.
func (h *Handler) referrer(r *http.Request, rt Route, m meta.OCIManifest) referrerDescriptor {
	rd := referrerDescriptor{MediaType: m.MediaType, Digest: m.Digest.String(), Size: m.Size, ArtifactType: m.ArtifactType}
	if m.Annotations == "" || len(m.Annotations) > maxAnnotationBytes {
		return rd
	}
	if err := json.Unmarshal([]byte(m.Annotations), &rd.Annotations); err != nil {
		rd.Annotations = nil
		h.log.ErrorContext(r.Context(), "oci: stored annotations", "repo", h.repo, "name", rt.Name, "digest", m.Digest.String(), "err", err)
	}
	return rd
}

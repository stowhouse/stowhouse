package provenance

import (
	"errors"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// OCI signatures and attestations (M4-SIG-5, ADR 0034's OCI section) are
// OCI artifacts of their own, attached to the manifest they sign: found
// through the referrers API (sigstore bundles) or cosign's legacy tags
// sha256-<hex>.sig and .att, read by the oci format's Sources, and judged
// against the manifest's digest like any other bundle.

// Sources of OCI bundles.
const (
	// SourceReferrer is a sigstore bundle found as a referrer of the
	// manifest (cosign v3, or v2 with --new-bundle-format).
	SourceReferrer = "referrer"
	// SourceCosignTag is a legacy cosign signature or attestation found
	// under the manifest's sha256-<hex>.sig or .att tag.
	SourceCosignTag = "cosign-tag"
	// SourceOCIPush is a bundle recorded when a hosted repository stored
	// the signature or attestation manifest carrying it.
	SourceOCIPush = "oci-push"
)

// ErrEvidenceUnreadable is wrapped by a Source's error when it knows
// bundles exist for the artifact (a referrer or a cosign tag is listed)
// but could not read them. The rules then refuse, uncached: the evidence
// is known to exist and was not verified, so on_error, which is for a
// source that could say nothing, does not decide.
var ErrEvidenceUnreadable = errors.New("provenance: attestations are listed but could not be read")

// ociPublishReason is why the rules allow every OCI publish.
const ociPublishReason = "OCI signatures and attestations are pushed after the image they sign; judged when it is pulled"

// ociPublish reports whether in is the publish of an OCI manifest, which
// the rules allow: a signature or attestation is a manifest of its own,
// pushed after the image it names, so no image could be pushed to a
// repository whose publish stage required one. The rules judge the image
// when it is pulled.
func ociPublish(in *policy.Input) bool {
	return in.Stage == policy.StagePublish && in.Coordinates.Ecosystem == config.FormatOCI
}

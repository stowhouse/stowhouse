package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// SBOM is a software bill of materials stowhouse holds for one artifact of
// one package version (ADR 0036): an SPDX or CycloneDX document a builder
// attached, from an upload, an attestation or an OCI referrer. The
// document is a blob, kept as received for export and rescans; this row
// records what it describes, and its components are indexed beside it
// (SBOMComponent), so a scanner or a rule reads them without reparsing.
//
// Identity: (Coordinates, ArtifactDigest, DocumentDigest); storing the same
// document for the same artifact again returns the existing row.
//
// Invariants: Coordinates pass Validate and have a Version; ArtifactDigest
// and DocumentDigest are non-zero; Format is SBOMFormatSPDX or
// SBOMFormatCycloneDX, and Encoding one that format has
// (ValidSBOMEncoding); SpecVersion and Source are non-empty;
// DocumentSize is 1 to MaxSBOMDocumentBytes; Components is the number of
// components stored with it, at most MaxSBOMComponents; CreatedAt is
// non-zero; CreatedBy is non-empty; strings are storable.
type SBOM struct {
	// ID is assigned by PutSBOM.
	ID          int64
	Coordinates coord.Coordinates
	// ArtifactDigest is the sha256 of the bytes the SBOM describes: a
	// hosted or cached file, or an OCI manifest.
	ArtifactDigest blob.Digest
	// Format is the document's format and SpecVersion its version
	// ("2.3", "1.6").
	Format      string
	SpecVersion string
	// Encoding is how the document is serialised: SBOMEncodingJSON (the
	// zero value) or another SBOMEncoding* value its format has.
	Encoding string
	// Name is the document's own name (SPDX name, CycloneDX metadata
	// component), and Tool the tool that wrote it; either may be "".
	Name string
	Tool string
	// DocumentDigest is the blob holding the document, and DocumentSize
	// its length in bytes.
	DocumentDigest blob.Digest
	DocumentSize   int64
	// Pin is the writer's pin of DocumentDigest, the one its blob Put
	// returned (blob.Info.Pin), for the blob guard (ADR 0038); zero claims
	// an existing reference. It is not stored: a stored SBOM has none.
	Pin blob.PinID
	// Components is how many components the document lists.
	Components int
	// Source says where the document came from (SBOMSourceUpload, ...);
	// the store does not interpret it.
	Source string
	// CreatedAt is when it was first stored, and CreatedBy who stored it
	// (a token name, or the subsystem that ingested it).
	CreatedAt time.Time
	CreatedBy string
}

// SBOMComponent is one component an SBOM lists: a package, by name,
// version and package URL, with the licences the document declares.
//
// Invariants: Name is non-empty; at most MaxSBOMComponentLicences
// licences, none empty; strings are storable.
type SBOMComponent struct {
	Name    string
	Version string
	// PURL is the component's package URL, or "".
	PURL string
	// Licences are SPDX licence identifiers or expressions, as the
	// document gives them.
	Licences []string
}

// SBOM formats.
const (
	SBOMFormatSPDX      = "spdx"
	SBOMFormatCycloneDX = "cyclonedx"
)

// SBOM encodings: how a document is serialised. JSON, which every SBOM
// stored before the others were read is in, is the zero value, so a row
// or a bundle record written without an encoding reads as JSON.
const (
	// SBOMEncodingJSON is SPDX 2 JSON, SPDX 3 JSON-LD and CycloneDX JSON.
	SBOMEncodingJSON = ""
	// SBOMEncodingTagValue is SPDX 2 tag-value.
	SBOMEncodingTagValue = "tag-value"
	// SBOMEncodingRDFXML is SPDX 2 RDF/XML.
	SBOMEncodingRDFXML = "rdf-xml"
	// SBOMEncodingXML is CycloneDX XML.
	SBOMEncodingXML = "xml"
)

// ValidSBOMEncoding reports whether format has the serialisation encoding.
func ValidSBOMEncoding(format, encoding string) bool {
	switch encoding {
	case SBOMEncodingJSON:
		return format == SBOMFormatSPDX || format == SBOMFormatCycloneDX
	case SBOMEncodingTagValue, SBOMEncodingRDFXML:
		return format == SBOMFormatSPDX
	case SBOMEncodingXML:
		return format == SBOMFormatCycloneDX
	}
	return false
}

// SBOM sources: where a document came from.
const (
	SBOMSourceUpload      = "upload"
	SBOMSourceAttestation = "attestation"
	SBOMSourceReferrer    = "oci-referrer"
	// SBOMSourceUpstream is a document that an oci proxy read from its
	// upstream unasked (ADR 0131). Nobody here vouched for it: see
	// SBOM.Trusted.
	SBOMSourceUpstream = "oci-upstream"
)

// Trusted reports whether s counts as evidence of what the artifact
// contains. An SBOM an upstream sent along does not: what it says may add a
// refusal, but never stand in for the SBOM that a rule asks for.
func (s SBOM) Trusted() bool { return s.Source != SBOMSourceUpstream }

// ActionSBOMUpload is the audit action of an SBOM stored through the
// upload API. Its Coordinates are the version and Reason names the
// document.
const ActionSBOMUpload = "sbom_upload"

// Safety bounds on what an SBOM can make the store hold (ADR 0036). They
// protect shared infrastructure from a hostile or broken client; they are
// not product limits (ADR 0008): the SBOM of a large container image is a
// few megabytes and a few thousand components.
const (
	// MaxSBOMDocumentBytes is the largest document stored.
	MaxSBOMDocumentBytes = 32 << 20
	// MaxSBOMComponents is the most components one document may list.
	MaxSBOMComponents = 50000
	// MaxSBOMComponentLicences is the most licences one component may
	// declare.
	MaxSBOMComponentLicences = 32
	// MaxSBOMsPerVersion is how many SBOMs one package version may have.
	// Storing one it already has is always allowed. Those of
	// SBOMSourceUpstream are counted apart, so that an upstream cannot use up
	// the places of the others.
	MaxSBOMsPerVersion = 32
	// MaxUpstreamSBOMsPerVersion is how many SBOMs of SBOMSourceUpstream
	// one package version may have.
	MaxUpstreamSBOMsPerVersion = 4
	// MaxStoredSBOMsPerVersion is the most a version has of either.
	MaxStoredSBOMsPerVersion = MaxSBOMsPerVersion + MaxUpstreamSBOMsPerVersion
)

// DefaultSBOMLimit is ListSBOMs' page size.
const DefaultSBOMLimit = 500

// SBOMFilter selects SBOMs. Coordinates are required: a version, or a
// whole package when Version is "".
type SBOMFilter struct {
	Coordinates coord.Coordinates
	// ArtifactDigest returns only SBOMs of this artifact.
	ArtifactDigest blob.Digest
	// Limit caps the number returned. Zero or negative means
	// DefaultSBOMLimit.
	Limit int
}

// SBOMs stores SBOMs and their components.
type SBOMs interface {
	// PutSBOM stores s with its components (len(components) must equal
	// s.Components) in one transaction and returns it as stored, with
	// created true; or, when the version already has the document for the
	// artifact, returns that row unchanged with created false. Storing a
	// new SBOM for a version that already has MaxSBOMsPerVersion (or
	// MaxUpstreamSBOMsPerVersion, for one of SBOMSourceUpstream) fails with
	// ErrInvalid.
	//
	// A document the version has from SBOMSourceUpstream only, stored again
	// from any other source, takes that source, CreatedAt and CreatedBy, moves
	// the scan generation, and is returned with created true; it counts
	// towards MaxSBOMsPerVersion like a new one. The other way round nothing
	// changes.
	PutSBOM(ctx context.Context, s SBOM, components []SBOMComponent) (stored SBOM, created bool, err error)
	// ListSBOMs returns the SBOMs f selects, ordered by ID; empty, not
	// nil, when there are none.
	ListSBOMs(ctx context.Context, f SBOMFilter) ([]SBOM, error)
	// ListSBOMsByDigest returns the SBOMs of one artifact across every
	// package, ordered by ID: what promotion copies.
	ListSBOMsByDigest(ctx context.Context, artifactDigest blob.Digest) ([]SBOM, error)
	// ListSBOMComponents returns the components of the SBOM with ID id
	// in document order, or ErrNotFound.
	ListSBOMComponents(ctx context.Context, id int64) ([]SBOMComponent, error)
}

// Validate checks s's invariants and the components PutSBOM would store
// with it (ID is ignored), and returns an error wrapping ErrInvalid. Stores
// call it; callers need not.
func (s SBOM) Validate(components []SBOMComponent) error {
	if err := validateVersioned(s.Coordinates); err != nil {
		return err
	}
	c := s.Coordinates
	switch {
	case s.ArtifactDigest.IsZero():
		return invalid("sbom for %s: artifact digest is required", c)
	case s.DocumentDigest.IsZero():
		return invalid("sbom for %s: document digest is required", c)
	case s.Format != SBOMFormatSPDX && s.Format != SBOMFormatCycloneDX:
		return invalid("sbom for %s: format %q is not %q or %q", c, s.Format, SBOMFormatSPDX, SBOMFormatCycloneDX)
	case !ValidSBOMEncoding(s.Format, s.Encoding):
		return invalid("sbom for %s: %s has no encoding %q", c, s.Format, s.Encoding)
	case s.SpecVersion == "":
		return invalid("sbom for %s: spec version is required", c)
	case s.DocumentSize <= 0 || s.DocumentSize > MaxSBOMDocumentBytes:
		return invalid("sbom for %s: document of %d bytes, want 1 to %d", c, s.DocumentSize, MaxSBOMDocumentBytes)
	case s.Components < 0 || s.Components > MaxSBOMComponents:
		return invalid("sbom for %s: %d components, want 0 to %d", c, s.Components, MaxSBOMComponents)
	case s.Components != len(components):
		return invalid("sbom for %s: says %d components, %d given", c, s.Components, len(components))
	case s.Source == "":
		return invalid("sbom for %s: source is required", c)
	case s.CreatedAt.IsZero():
		return invalid("sbom for %s: creation time is required", c)
	case s.CreatedBy == "":
		return invalid("sbom for %s: creator is required", c)
	}
	if err := checkStorable("sbom", "coordinates", c.String(), "spec version", s.SpecVersion, "name", s.Name,
		"tool", s.Tool, "source", s.Source, "creator", s.CreatedBy); err != nil {
		return err
	}
	for i, comp := range components {
		if err := comp.validate(); err != nil {
			return invalid("sbom for %s: component %d: %v", c, i, err)
		}
	}
	return nil
}

func (c SBOMComponent) validate() error {
	switch {
	case c.Name == "":
		return errors.New("name is required")
	case len(c.Licences) > MaxSBOMComponentLicences:
		return fmt.Errorf("%d licences, want at most %d", len(c.Licences), MaxSBOMComponentLicences)
	}
	for _, l := range c.Licences {
		if l == "" || !storable(l) {
			return fmt.Errorf("licence %q is empty, not valid UTF-8 or contains NUL", l)
		}
	}
	for _, v := range []string{c.Name, c.Version, c.PURL} {
		if !storable(v) {
			return fmt.Errorf("%q is not valid UTF-8 or contains NUL", v)
		}
	}
	return nil
}

// PerVersionCap is how many SBOMs like s, trusted or not, a version may have.
func (s SBOM) PerVersionCap() int {
	if s.Trusted() {
		return MaxSBOMsPerVersion
	}
	return MaxUpstreamSBOMsPerVersion
}

// errTooManySBOMs is the error for a new SBOM beyond its PerVersionCap.
func errTooManySBOMs(s SBOM) error {
	what := "SBOMs"
	if !s.Trusted() {
		what += " from upstream"
	}
	return invalid("sbom for %s: the version already has %d %s", s.Coordinates, s.PerVersionCap(), what)
}

// listable reports whether f can select anything, and its limit.
func (f SBOMFilter) listable() (int, bool) {
	c := f.Coordinates
	if c.Validate() != nil || !storable(c.String()) {
		return 0, false
	}
	if f.Limit <= 0 {
		return DefaultSBOMLimit, true
	}
	return f.Limit, true
}

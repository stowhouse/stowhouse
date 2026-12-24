package meta

import (
	"context"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// VEXDocument is a VEX document (ADR 0101) attached to one artifact of one
// package version: somebody's statements about which vulnerabilities affect
// it. It decides nothing by itself: a vulnerability rule counts it only when
// the rule names CreatedBy (config.VulnerabilityParams.VEXFrom) and it is not
// Personal.
//
// Invariants: Coordinates pass Validate and have a Version; the digests are
// non-zero; Format is VEXFormatOpenVEX or VEXFormatCycloneDX; DocumentSize is
// 1 to MaxVEXDocumentBytes; there are 1 to MaxVEXStatements Statements;
// Source is VEXSourceUpload or VEXSourceReferrer; CreatedAt is non-zero;
// CreatedBy is non-empty; strings are storable.
type VEXDocument struct {
	// ID is assigned by PutVEX. A higher one is newer.
	ID          int64
	Coordinates coord.Coordinates
	// ArtifactDigest is the sha256 of the bytes it is about: a hosted file,
	// or an OCI manifest.
	ArtifactDigest blob.Digest
	Format         string
	SpecVersion    string
	// Author is who the document says wrote it, or "": a claim nobody
	// checked.
	Author string
	// DocumentDigest and DocumentSize are those of the document as received,
	// which is not kept.
	DocumentDigest blob.Digest
	DocumentSize   int64
	// Statements are those about the version, in document order.
	Statements []VEXStatement
	Source     string
	CreatedAt  time.Time
	// CreatedBy is the principal that sent it.
	CreatedBy string
	// Personal is set when CreatedBy was a personal token (ADR 0062) then.
	// Everyone names their own, so the name says nothing about who it was.
	Personal bool
}

// CountsFor reports whether d is a document of one of the senders by.
func (d VEXDocument) CountsFor(by []string) bool {
	return !d.Personal && slices.Contains(by, d.CreatedBy)
}

// VEXStatement says what one vulnerability means for the version.
type VEXStatement struct {
	// Vulnerability is its identifier and Aliases its other ones.
	Vulnerability string   `json:"vulnerability"`
	Aliases       []string `json:"aliases,omitempty"`
	// Status is one of the VEXStatus constants.
	Status string `json:"status"`
	// Justification says in the document's vocabulary why it is not
	// affected, and Detail whatever else it says about that; either may be
	// "".
	Justification string `json:"justification,omitempty"`
	Detail        string `json:"detail,omitempty"`
	// Components are the package URLs of the components it is about; none
	// means the version as a whole.
	Components []string `json:"components,omitempty"`
}

// VEX document formats.
const (
	VEXFormatOpenVEX   = "openvex"
	VEXFormatCycloneDX = "cyclonedx"
)

// VEX statuses, in OpenVEX's words.
const (
	VEXAffected           = "affected"
	VEXNotAffected        = "not_affected"
	VEXFixed              = "fixed"
	VEXUnderInvestigation = "under_investigation"
)

// VEX sources: where a document came from.
const (
	VEXSourceUpload   = "upload"
	VEXSourceReferrer = "oci-referrer"
)

// ActionVEXUpload is the audit action of a VEX document stored through the
// upload API. Its Coordinates are the version.
const ActionVEXUpload = "vex_upload"

// Safety bounds on what a VEX document can make the store hold.
const (
	MaxVEXDocumentBytes = 1 << 20
	MaxVEXStatements    = 5000
	// MaxVEXReferrers is how many documents attached to one artifact as OCI
	// referrers one principal may have. The next one takes the oldest's
	// place: the newest is what counts.
	MaxVEXReferrers = 32
)

// MaxVEXListed is how many documents ListVEX returns at most when its filter
// names nobody.
const MaxVEXListed = 100

// VEXFilter selects VEX documents.
type VEXFilter struct {
	// Coordinates are a version's, and required.
	Coordinates coord.Coordinates
	// ArtifactDigest, when set, returns only documents about this artifact.
	ArtifactDigest blob.Digest
	// CreatedBy, when not nil, returns only documents that count for these
	// senders (VEXDocument.CountsFor), all of them.
	CreatedBy []string
}

// VEXDocuments stores VEX documents.
type VEXDocuments interface {
	// PutVEX stores d and returns it as stored, with created true. An upload
	// replaces the principal's earlier upload for the artifact; a referrer
	// is added to the newest MaxVEXReferrers-1 it has. When the principal's
	// newest document for the artifact has the same DocumentDigest, Source
	// and Personal, that is returned unchanged with
	// created false. Storing one moves the scan generation
	// (Scans.ScanGeneration).
	PutVEX(ctx context.Context, d VEXDocument) (stored VEXDocument, created bool, err error)
	// ListVEX returns the documents f selects, newest first; empty, not nil,
	// when there are none.
	ListVEX(ctx context.Context, f VEXFilter) ([]VEXDocument, error)
}

// Validate checks d's invariants (ID is ignored), and returns an error
// wrapping ErrInvalid. Stores call it; callers need not.
func (d VEXDocument) Validate() error {
	if err := validateVersioned(d.Coordinates); err != nil {
		return err
	}
	c := d.Coordinates
	switch {
	case d.ArtifactDigest.IsZero():
		return invalid("vex for %s: artifact digest is required", c)
	case d.DocumentDigest.IsZero():
		return invalid("vex for %s: document digest is required", c)
	case d.Format != VEXFormatOpenVEX && d.Format != VEXFormatCycloneDX:
		return invalid("vex for %s: format %q is not %q or %q", c, d.Format, VEXFormatOpenVEX, VEXFormatCycloneDX)
	case d.DocumentSize <= 0 || d.DocumentSize > MaxVEXDocumentBytes:
		return invalid("vex for %s: document of %d bytes, want 1 to %d", c, d.DocumentSize, MaxVEXDocumentBytes)
	case len(d.Statements) == 0 || len(d.Statements) > MaxVEXStatements:
		return invalid("vex for %s: %d statements, want 1 to %d", c, len(d.Statements), MaxVEXStatements)
	case d.Source != VEXSourceUpload && d.Source != VEXSourceReferrer:
		return invalid("vex for %s: source %q is not %q or %q", c, d.Source, VEXSourceUpload, VEXSourceReferrer)
	case d.CreatedAt.IsZero():
		return invalid("vex for %s: creation time is required", c)
	case d.CreatedBy == "":
		return invalid("vex for %s: creator is required", c)
	}
	if err := checkStorable("vex", "coordinates", c.String(), "spec version", d.SpecVersion, "author", d.Author, "creator", d.CreatedBy); err != nil {
		return err
	}
	for i, st := range d.Statements {
		switch st.Status {
		case VEXAffected, VEXNotAffected, VEXFixed, VEXUnderInvestigation:
		default:
			return invalid("vex for %s: statement %d has the status %q", c, i, st.Status)
		}
		if st.Vulnerability == "" {
			return invalid("vex for %s: statement %d names no vulnerability", c, i)
		}
		for _, v := range slices.Concat([]string{st.Vulnerability, st.Justification, st.Detail}, st.Aliases, st.Components) {
			if !storable(v) {
				return invalid("vex for %s: statement %d: %q is not valid UTF-8 or contains NUL", c, i, v)
			}
		}
	}
	return nil
}

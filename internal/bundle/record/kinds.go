package record

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The version-1 record of every kind. Field encoding (ADR 0039 section
// 1): digests as "sha256:<hex>", other hashes as lowercase hex, times as
// RFC 3339 in UTC with the stores' microsecond precision, JSON columns as
// embedded JSON, and HTTP header values (which may be any bytes) as
// base64. Each From function converts a store row and each Meta method
// converts back, so a row survives the round trip unchanged.

// utc returns t in UTC at the stores' precision.
func utc(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC().Truncate(time.Microsecond)
}

// isObject reports whether b is a JSON object.
func isObject(b []byte) bool {
	t := strings.TrimLeft(string(b), " \t\r\n")
	return len(t) > 0 && t[0] == '{' && json.Valid(b)
}

// RuntimeRule is a runtime_rule record. The rule's version is not carried:
// the target assigns its own generation.
type RuntimeRule struct {
	Name      string          `json:"name"`
	Spec      json.RawMessage `json:"spec"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedBy string          `json:"updated_by"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// FromRuntimeRule converts a runtime rule.
func FromRuntimeRule(r meta.RuntimeRule) *RuntimeRule {
	return &RuntimeRule{Name: r.Name, Spec: r.Spec, CreatedBy: r.CreatedBy, CreatedAt: utc(r.CreatedAt),
		UpdatedBy: r.UpdatedBy, UpdatedAt: utc(r.UpdatedAt)}
}

// Meta converts the record back; Version is zero.
func (r *RuntimeRule) Meta() meta.RuntimeRule {
	return meta.RuntimeRule{Name: r.Name, Spec: r.Spec, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt,
		UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt}
}

// Kind implements Record.
func (*RuntimeRule) Kind() string { return KindRuntimeRule }

// Key implements Record.
func (r *RuntimeRule) Key() []string { return []string{r.Name} }

// Digests implements Record.
func (*RuntimeRule) Digests() []blob.Digest { return nil }

// Validate implements Record.
func (r *RuntimeRule) Validate() error {
	return validateSpecRow(KindRuntimeRule, r.Name, r.Spec, r.CreatedBy, r.CreatedAt, r.UpdatedBy, r.UpdatedAt)
}

// Validate implements Record.
func (r *FederationRule) Validate() error {
	return validateSpecRow(KindFederationRule, r.Name, r.Spec, r.CreatedBy, r.CreatedAt, r.UpdatedBy, r.UpdatedAt)
}

// Kind implements Record.
func (*FederationRule) Kind() string { return KindFederationRule }

// Key implements Record.
func (r *FederationRule) Key() []string { return []string{r.Name} }

// Digests implements Record.
func (*FederationRule) Digests() []blob.Digest { return nil }

func validateSpecRow(kind, name string, spec []byte, createdBy string, createdAt time.Time, updatedBy string, updatedAt time.Time) error {
	what := ident(kind, name)
	if err := checkFields(what, "name", name, "created_by", createdBy, "updated_by", updatedBy); err != nil {
		return err
	}
	switch {
	case !isObject(spec):
		return invalid("%s: spec is not a JSON object", what)
	case createdAt.IsZero() || updatedAt.IsZero():
		return invalid("%s: created_at and updated_at are required", what)
	}
	return nil
}

// RuntimeRepository is a runtime_repository record.
type RuntimeRepository struct {
	Name string          `json:"name"`
	Spec json.RawMessage `json:"spec"`
	// RuleRefs are the runtime rules the spec names, sorted.
	RuleRefs  []string  `json:"rule_refs"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// FromRuntimeRepository converts a runtime repository.
func FromRuntimeRepository(r meta.RuntimeRepository) *RuntimeRepository {
	refs := r.RuleRefs
	if refs == nil {
		refs = []string{}
	}
	return &RuntimeRepository{Name: r.Name, Spec: r.Spec, RuleRefs: refs, CreatedBy: r.CreatedBy, CreatedAt: utc(r.CreatedAt),
		UpdatedBy: r.UpdatedBy, UpdatedAt: utc(r.UpdatedAt)}
}

// Meta converts the record back; Version is zero.
func (r *RuntimeRepository) Meta() meta.RuntimeRepository {
	return meta.RuntimeRepository{Name: r.Name, Spec: r.Spec, RuleRefs: r.RuleRefs, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt,
		UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt}
}

// Kind implements Record.
func (*RuntimeRepository) Kind() string { return KindRuntimeRepository }

// Key implements Record.
func (r *RuntimeRepository) Key() []string { return []string{r.Name} }

// Digests implements Record.
func (*RuntimeRepository) Digests() []blob.Digest { return nil }

// Validate implements Record.
func (r *RuntimeRepository) Validate() error {
	if err := validateSpecRow(KindRuntimeRepository, r.Name, r.Spec, r.CreatedBy, r.CreatedAt, r.UpdatedBy, r.UpdatedAt); err != nil {
		return err
	}
	for i, ref := range r.RuleRefs {
		if err := checkFields(ident(KindRuntimeRepository, r.Name), "rule_refs", ref); err != nil {
			return err
		}
		if i > 0 && r.RuleRefs[i-1] >= ref {
			return invalid("%s %q: rule_refs are not sorted and distinct", KindRuntimeRepository, r.Name)
		}
	}
	return nil
}

// FederationRule is a federation_rule record, shaped as RuntimeRule.
type FederationRule struct {
	Name      string          `json:"name"`
	Spec      json.RawMessage `json:"spec"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedBy string          `json:"updated_by"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// FromFederationRule converts a federation rule.
func FromFederationRule(r meta.FederationRule) *FederationRule {
	return &FederationRule{Name: r.Name, Spec: r.Spec, CreatedBy: r.CreatedBy, CreatedAt: utc(r.CreatedAt),
		UpdatedBy: r.UpdatedBy, UpdatedAt: utc(r.UpdatedAt)}
}

// Meta converts the record back; Version is zero.
func (r *FederationRule) Meta() meta.FederationRule {
	return meta.FederationRule{Name: r.Name, Spec: r.Spec, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt,
		UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt}
}

// Attestation is an attestation record. The verification fields are the
// source's last verification, informational on the target: its rules
// verify the bundle bytes again (ADR 0039 section 5).
type Attestation struct {
	Ecosystem      string          `json:"ecosystem"`
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	ArtifactDigest string          `json:"artifact_digest"`
	PredicateType  string          `json:"predicate_type"`
	BundleDigest   blob.Digest     `json:"bundle_digest"`
	BundleSize     int64           `json:"bundle_size"`
	Source         string          `json:"source"`
	Verified       bool            `json:"verified"`
	Result         json.RawMessage `json:"result"`
	TrustedRootID  string          `json:"trusted_root_id"`
	VerifiedAt     time.Time       `json:"verified_at,omitzero"`
	CreatedAt      time.Time       `json:"created_at"`
}

// FromAttestation converts an attestation; ID is not carried.
func FromAttestation(a meta.Attestation) *Attestation {
	c := a.Coordinates
	return &Attestation{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, ArtifactDigest: a.ArtifactDigest,
		PredicateType: a.PredicateType, BundleDigest: a.BundleDigest, BundleSize: a.BundleSize, Source: a.Source,
		Verified: a.Verified, Result: a.Result, TrustedRootID: a.TrustedRootID, VerifiedAt: utc(a.VerifiedAt), CreatedAt: utc(a.CreatedAt)}
}

// Meta converts the record back.
func (a *Attestation) Meta() meta.Attestation {
	return meta.Attestation{Coordinates: coord.Coordinates{Ecosystem: a.Ecosystem, Name: a.Name, Version: a.Version},
		ArtifactDigest: a.ArtifactDigest, PredicateType: a.PredicateType, BundleDigest: a.BundleDigest, BundleSize: a.BundleSize,
		Source: a.Source, Verified: a.Verified, Result: a.Result, TrustedRootID: a.TrustedRootID, VerifiedAt: a.VerifiedAt, CreatedAt: a.CreatedAt}
}

// Kind implements Record.
func (*Attestation) Kind() string { return KindAttestation }

// Key implements Record.
func (a *Attestation) Key() []string {
	return []string{a.Ecosystem, a.Name, a.Version, a.ArtifactDigest, digestText(a.BundleDigest)}
}

// Digests implements Record.
func (a *Attestation) Digests() []blob.Digest { return nonZero(a.BundleDigest) }

// Validate implements Record with meta.Attestation.Validate.
func (a *Attestation) Validate() error {
	if err := a.Meta().Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// SBOM is an sbom record (ADR 0036): an SBOM's metadata with its
// sbom_components rows nested in document order. The document itself is
// a blob the bundle carries. Encoding is left out for JSON, so the record
// of a JSON SBOM is the line it was before other serialisations were
// stored.
type SBOM struct {
	Ecosystem      string          `json:"ecosystem"`
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	ArtifactDigest blob.Digest     `json:"artifact_digest"`
	Format         string          `json:"format"`
	SpecVersion    string          `json:"spec_version"`
	Encoding       string          `json:"encoding,omitempty"`
	DocumentName   string          `json:"document_name"`
	Tool           string          `json:"tool"`
	DocumentDigest blob.Digest     `json:"document_digest"`
	DocumentSize   int64           `json:"document_size"`
	Source         string          `json:"source"`
	CreatedAt      time.Time       `json:"created_at"`
	CreatedBy      string          `json:"created_by"`
	Components     []SBOMComponent `json:"components"`
}

// SBOMComponent is one component nested in an SBOM record.
type SBOMComponent struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	PURL     string   `json:"purl"`
	Licences []string `json:"licences"`
}

// FromSBOM converts an SBOM and its components; ID is not carried, and
// the component count is the components' length.
func FromSBOM(s meta.SBOM, components []meta.SBOMComponent) *SBOM {
	c := s.Coordinates
	r := &SBOM{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, ArtifactDigest: s.ArtifactDigest, Format: s.Format,
		SpecVersion: s.SpecVersion, Encoding: s.Encoding, DocumentName: s.Name, Tool: s.Tool, DocumentDigest: s.DocumentDigest, DocumentSize: s.DocumentSize,
		Source: s.Source, CreatedAt: utc(s.CreatedAt), CreatedBy: s.CreatedBy, Components: make([]SBOMComponent, len(components))}
	for i, comp := range components {
		lic := comp.Licences
		if lic == nil {
			lic = []string{}
		}
		r.Components[i] = SBOMComponent{Name: comp.Name, Version: comp.Version, PURL: comp.PURL, Licences: lic}
	}
	return r
}

// Meta converts the record back; an empty licence list reads as nil, as
// the stores return it.
func (s *SBOM) Meta() (meta.SBOM, []meta.SBOMComponent) {
	m := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: s.Ecosystem, Name: s.Name, Version: s.Version},
		ArtifactDigest: s.ArtifactDigest, Format: s.Format, SpecVersion: s.SpecVersion, Encoding: s.Encoding, Name: s.DocumentName, Tool: s.Tool,
		DocumentDigest: s.DocumentDigest, DocumentSize: s.DocumentSize, Components: len(s.Components), Source: s.Source,
		CreatedAt: s.CreatedAt, CreatedBy: s.CreatedBy}
	comps := make([]meta.SBOMComponent, len(s.Components))
	for i, c := range s.Components {
		var lic []string
		if len(c.Licences) > 0 {
			lic = c.Licences
		}
		comps[i] = meta.SBOMComponent{Name: c.Name, Version: c.Version, PURL: c.PURL, Licences: lic}
	}
	return m, comps
}

// Kind implements Record.
func (*SBOM) Kind() string { return KindSBOM }

// Key implements Record.
func (s *SBOM) Key() []string {
	return []string{s.Ecosystem, s.Name, s.Version, digestText(s.ArtifactDigest), digestText(s.DocumentDigest)}
}

// Digests implements Record: the document. The artifact digest names the
// bytes the SBOM describes, which other records carry.
func (s *SBOM) Digests() []blob.Digest { return nonZero(s.DocumentDigest) }

// Validate implements Record with meta.SBOM.Validate.
func (s *SBOM) Validate() error {
	for _, c := range s.Components {
		if c.Licences == nil {
			return invalid("%s: component %q: licences are required", ident(KindSBOM, s.Key()...), c.Name)
		}
	}
	m, comps := s.Meta()
	if err := m.Validate(comps); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// HostedName is a hosted_name record: a hosted repository's claim of a
// package name.
type HostedName struct {
	Repo      string    `json:"repo"`
	Name      string    `json:"name"`
	ClaimedAt time.Time `json:"claimed_at"`
	ClaimedBy string    `json:"claimed_by"`
}

// FromHostedClaim converts a claim.
func FromHostedClaim(c meta.HostedClaim) *HostedName {
	return &HostedName{Repo: c.Repo, Name: c.Name, ClaimedAt: utc(c.ClaimedAt), ClaimedBy: c.ClaimedBy}
}

// Meta converts the record back.
func (n *HostedName) Meta() meta.HostedClaim {
	return meta.HostedClaim{Repo: n.Repo, Name: n.Name, ClaimedAt: n.ClaimedAt, ClaimedBy: n.ClaimedBy}
}

// Kind implements Record.
func (*HostedName) Kind() string { return KindHostedName }

// Key implements Record.
func (n *HostedName) Key() []string { return []string{n.Repo, n.Name} }

// Digests implements Record.
func (*HostedName) Digests() []blob.Digest { return nil }

// Validate implements Record.
func (n *HostedName) Validate() error {
	what := ident(KindHostedName, n.Repo, n.Name)
	if err := checkFields(what, "repo", n.Repo, "name", n.Name, "claimed_by", n.ClaimedBy); err != nil {
		return err
	}
	if n.ClaimedAt.IsZero() {
		return invalid("%s: claimed_at is required", what)
	}
	return nil
}

// File is a hosted file nested in a HostedVersion; its repository, name
// and version are the version's.
type File struct {
	Path        string      `json:"path"`
	Digest      blob.Digest `json:"digest"`
	Size        int64       `json:"size"`
	ContentType string      `json:"content_type"`
	SHA1        string      `json:"sha1"`
	SHA512      string      `json:"sha512,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
	CreatedBy   string      `json:"created_by"`
}

// HostedVersion is a hosted_version record: a version and its files, which
// are judged and written as one unit.
type HostedVersion struct {
	Repo       string          `json:"repo"`
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	Metadata   json.RawMessage `json:"metadata"`
	Deprecated string          `json:"deprecated"`
	CreatedAt  time.Time       `json:"created_at"`
	CreatedBy  string          `json:"created_by"`
	// Files are the version's files by path.
	Files []File `json:"files"`
	// Properties are the version's custom properties (ADR 0098). Left out
	// says nothing about them: a bundle leaves out that there are none, so
	// that an importer of an earlier release, which refuses a field it
	// does not know, reads every bundle without properties. A replication
	// page for a target that asked for them says {}.
	Properties meta.Properties `json:"properties,omitzero"`
}

// FromHostedVersion converts a version and its files.
func FromHostedVersion(v meta.HostedVersion, files []meta.HostedFile) *HostedVersion {
	out := &HostedVersion{Repo: v.Repo, Name: v.Name, Version: v.Version, Metadata: v.Metadata, Deprecated: v.Deprecated,
		CreatedAt: utc(v.CreatedAt), CreatedBy: v.CreatedBy, Files: make([]File, len(files)), Properties: v.Properties}
	for i, f := range files {
		out.Files[i] = File{Path: f.Path, Digest: f.Digest, Size: f.Size, ContentType: f.ContentType,
			SHA1: hex.EncodeToString(f.SHA1), SHA512: hex.EncodeToString(f.SHA512), CreatedAt: utc(f.CreatedAt), CreatedBy: f.CreatedBy}
	}
	return out
}

// Meta converts the record back.
func (v *HostedVersion) Meta() (meta.HostedVersion, []meta.HostedFile) {
	files := make([]meta.HostedFile, len(v.Files))
	for i, f := range v.Files {
		files[i] = f.meta(v.Repo, v.Name, v.Version)
	}
	return meta.HostedVersion{Repo: v.Repo, Name: v.Name, Version: v.Version, Metadata: v.Metadata, Deprecated: v.Deprecated,
		CreatedAt: v.CreatedAt, CreatedBy: v.CreatedBy, Properties: v.Properties}, files
}

func (f File) meta(repo, name, version string) meta.HostedFile {
	sha1, _ := hex.DecodeString(f.SHA1)
	var sha512 []byte
	if f.SHA512 != "" {
		sha512, _ = hex.DecodeString(f.SHA512)
	}
	return meta.HostedFile{Repo: repo, Path: f.Path, Name: name, Version: version, Digest: f.Digest, Size: f.Size,
		ContentType: f.ContentType, SHA1: sha1, SHA512: sha512, CreatedAt: f.CreatedAt, CreatedBy: f.CreatedBy}
}

// Kind implements Record.
func (*HostedVersion) Kind() string { return KindHostedVersion }

// Key implements Record.
func (v *HostedVersion) Key() []string { return []string{v.Repo, v.Name, v.Version} }

// Digests implements Record.
func (v *HostedVersion) Digests() []blob.Digest {
	out := make([]blob.Digest, 0, len(v.Files))
	for _, f := range v.Files {
		out = append(out, nonZero(f.Digest)...)
	}
	return out
}

// Validate implements Record.
func (v *HostedVersion) Validate() error {
	what := ident(KindHostedVersion, v.Key()...)
	if err := checkFields(what, "repo", v.Repo, "name", v.Name, "created_by", v.CreatedBy); err != nil {
		return err
	}
	if v.CreatedAt.IsZero() {
		return invalid("%s: created_at is required", what)
	}
	mv, files := v.Meta()
	if err := mv.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	for i, f := range v.Files {
		if i > 0 && v.Files[i-1].Path >= f.Path {
			return invalid("%s: files are not sorted by path and distinct", what)
		}
		if err := f.validate(what, files[i]); err != nil {
			return err
		}
	}
	return nil
}

// validate checks a nested or generic file: its hex hashes and the
// store's file invariants.
func (f File) validate(what string, mf meta.HostedFile) error {
	if err := checkHex(what+" "+strconv.Quote(f.Path), "sha1", f.SHA1, 20, false); err != nil {
		return err
	}
	if err := checkHex(what+" "+strconv.Quote(f.Path), "sha512", f.SHA512, 64, true); err != nil {
		return err
	}
	if err := checkFields(what+" "+strconv.Quote(f.Path), "created_by", f.CreatedBy); err != nil {
		return err
	}
	if f.CreatedAt.IsZero() {
		return invalid("%s %q: created_at is required", what, f.Path)
	}
	if err := mf.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// checkHex checks that s is the lowercase hex of n bytes, or empty when
// optional.
func checkHex(what, field, s string, n int, optional bool) error {
	if s == "" && optional {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != n || s != strings.ToLower(s) {
		return invalid("%s: %s is not %d bytes of lowercase hex", what, field, n)
	}
	return nil
}

// HostedFile is a hosted_file record: a file of a hosted repository that
// belongs to no version (a generic repository's file).
type HostedFile struct {
	Repo string `json:"repo"`
	Name string `json:"name"`
	File
	// Properties are the file's custom properties, as HostedVersion's.
	Properties meta.Properties `json:"properties,omitzero"`
}

// FromHostedFile converts a file without a version.
func FromHostedFile(f meta.HostedFile) *HostedFile {
	return &HostedFile{Repo: f.Repo, Name: f.Name, File: File{Path: f.Path, Digest: f.Digest, Size: f.Size, ContentType: f.ContentType,
		SHA1: hex.EncodeToString(f.SHA1), SHA512: hex.EncodeToString(f.SHA512), CreatedAt: utc(f.CreatedAt), CreatedBy: f.CreatedBy},
		Properties: f.Properties}
}

// Meta converts the record back.
func (f *HostedFile) Meta() meta.HostedFile {
	mf := f.meta(f.Repo, f.Name, "")
	mf.Properties = f.Properties
	return mf
}

// Kind implements Record.
func (*HostedFile) Kind() string { return KindHostedFile }

// Key implements Record.
func (f *HostedFile) Key() []string { return []string{f.Repo, f.Path} }

// Digests implements Record.
func (f *HostedFile) Digests() []blob.Digest { return nonZero(f.Digest) }

// Validate implements Record.
func (f *HostedFile) Validate() error {
	what := ident(KindHostedFile, f.Repo)
	if err := checkFields(what, "repo", f.Repo, "name", f.Name); err != nil {
		return err
	}
	// A hosted_file record is a generic repository's file, whose name is
	// its path: usage and namespace quotas are counted by the name and
	// the file is served by the path (ADR 0044, amendment).
	if f.Name != f.Path {
		return invalid("%s %q: named %q; a generic file's name is its path", what, f.Path, f.Name)
	}
	return f.validate(what, f.Meta())
}

// HostedDistTag is a hosted_dist_tag record.
type HostedDistTag struct {
	Repo    string `json:"repo"`
	Name    string `json:"name"`
	Tag     string `json:"tag"`
	Version string `json:"version"`
}

// FromHostedDistTag converts a dist-tag.
func FromHostedDistTag(t meta.HostedDistTag) *HostedDistTag {
	return &HostedDistTag{Repo: t.Repo, Name: t.Name, Tag: t.Tag, Version: t.Version}
}

// Meta converts the record back.
func (t *HostedDistTag) Meta() meta.HostedDistTag {
	return meta.HostedDistTag{Repo: t.Repo, Name: t.Name, Tag: t.Tag, Version: t.Version}
}

// Kind implements Record.
func (*HostedDistTag) Kind() string { return KindHostedDistTag }

// Key implements Record.
func (t *HostedDistTag) Key() []string { return []string{t.Repo, t.Name, t.Tag} }

// Digests implements Record.
func (*HostedDistTag) Digests() []blob.Digest { return nil }

// Validate implements Record.
func (t *HostedDistTag) Validate() error {
	return checkFields(KindHostedDistTag, "repo", t.Repo, "name", t.Name, "tag", t.Tag, "version", t.Version)
}

// OCIBlobLink is an oci_blob_link record: a config or layer readable under
// an image name.
type OCIBlobLink struct {
	Repo      string      `json:"repo"`
	Name      string      `json:"name"`
	Digest    blob.Digest `json:"digest"`
	CreatedAt time.Time   `json:"created_at"`
	CreatedBy string      `json:"created_by"`
}

// FromOCIBlobLink converts a blob link.
func FromOCIBlobLink(l meta.OCIBlobLink) *OCIBlobLink {
	return &OCIBlobLink{Repo: l.Repo, Name: l.Name, Digest: l.Digest, CreatedAt: utc(l.CreatedAt), CreatedBy: l.CreatedBy}
}

// Meta converts the record back.
func (l *OCIBlobLink) Meta() meta.OCIBlobLink {
	return meta.OCIBlobLink{Repo: l.Repo, Name: l.Name, Digest: l.Digest, CreatedAt: l.CreatedAt, CreatedBy: l.CreatedBy}
}

// Kind implements Record.
func (*OCIBlobLink) Kind() string { return KindOCIBlobLink }

// Key implements Record.
func (l *OCIBlobLink) Key() []string { return []string{l.Repo, l.Name, digestText(l.Digest)} }

// Digests implements Record.
func (l *OCIBlobLink) Digests() []blob.Digest { return nonZero(l.Digest) }

// Validate implements Record with meta.OCIBlobLink.Normalize.
func (l *OCIBlobLink) Validate() error {
	if err := checkFields(KindOCIBlobLink, "repo", l.Repo, "name", l.Name, "created_by", l.CreatedBy); err != nil {
		return err
	}
	if _, err := l.Meta().Normalize(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// Ref is one reference of an OCI manifest.
type Ref struct {
	Kind   string      `json:"kind"`
	Digest blob.Digest `json:"digest"`
}

// OCIManifest is an oci_manifest record with its references. Referrers
// are manifests with a subject and travel as such.
type OCIManifest struct {
	Repo         string       `json:"repo"`
	Name         string       `json:"name"`
	Digest       blob.Digest  `json:"digest"`
	MediaType    string       `json:"media_type"`
	ArtifactType string       `json:"artifact_type"`
	Subject      *blob.Digest `json:"subject,omitempty"`
	Annotations  string       `json:"annotations"`
	Size         int64        `json:"size"`
	CreatedAt    time.Time    `json:"created_at"`
	CreatedBy    string       `json:"created_by"`
	// Refs are the manifest's references by kind and digest.
	Refs []Ref `json:"refs"`
}

// FromOCIManifest converts a manifest and its references.
func FromOCIManifest(m meta.OCIManifest, refs []meta.OCIRef) *OCIManifest {
	out := &OCIManifest{Repo: m.Repo, Name: m.Name, Digest: m.Digest, MediaType: m.MediaType, ArtifactType: m.ArtifactType,
		Annotations: m.Annotations, Size: m.Size, CreatedAt: utc(m.CreatedAt), CreatedBy: m.CreatedBy, Refs: make([]Ref, len(refs))}
	if !m.Subject.IsZero() {
		s := m.Subject
		out.Subject = &s
	}
	for i, r := range refs {
		out.Refs[i] = Ref{Kind: r.Kind, Digest: r.Digest}
	}
	return out
}

// Meta converts the record back.
func (m *OCIManifest) Meta() (meta.OCIManifest, []meta.OCIRef) {
	out := meta.OCIManifest{Repo: m.Repo, Name: m.Name, Digest: m.Digest, MediaType: m.MediaType, ArtifactType: m.ArtifactType,
		Annotations: m.Annotations, Size: m.Size, CreatedAt: m.CreatedAt, CreatedBy: m.CreatedBy}
	if m.Subject != nil {
		out.Subject = *m.Subject
	}
	refs := make([]meta.OCIRef, len(m.Refs))
	for i, r := range m.Refs {
		refs[i] = meta.OCIRef{Kind: r.Kind, Digest: r.Digest}
	}
	return out, refs
}

// Kind implements Record.
func (*OCIManifest) Kind() string { return KindOCIManifest }

// Key implements Record. Records of this kind are ordered children first
// within an image, not by key (ADR 0039 section 1).
func (m *OCIManifest) Key() []string { return []string{m.Repo, m.Name, digestText(m.Digest)} }

// Digests implements Record.
func (m *OCIManifest) Digests() []blob.Digest { return nonZero(m.Digest) }

// Validate implements Record.
func (m *OCIManifest) Validate() error {
	what := ident(KindOCIManifest, m.Key()...)
	if err := checkFields(what, "created_by", m.CreatedBy); err != nil {
		return err
	}
	if m.CreatedAt.IsZero() {
		return invalid("%s: created_at is required", what)
	}
	if m.Annotations != "" && !isObject([]byte(m.Annotations)) {
		return invalid("%s: annotations are not a JSON object", what)
	}
	mm, _ := m.Meta()
	if err := mm.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	for i, r := range m.Refs {
		if r.Kind != meta.OCIRefBlob && r.Kind != meta.OCIRefManifest {
			return invalid("%s: ref kind %q is not %q or %q", what, r.Kind, meta.OCIRefBlob, meta.OCIRefManifest)
		}
		if r.Digest.IsZero() {
			return invalid("%s: ref digest is required", what)
		}
		if r.Kind == meta.OCIRefManifest && r.Digest == m.Digest {
			return invalid("%s: refers to itself", what)
		}
		if i > 0 {
			p := m.Refs[i-1]
			if CompareKeys([]string{p.Kind, p.Digest.String()}, []string{r.Kind, r.Digest.String()}) >= 0 {
				return invalid("%s: refs are not sorted by kind and digest and distinct", what)
			}
		}
	}
	return nil
}

// OCITag is an oci_tag record. Version 2 added UpdatedAt, so that an
// imported or replicated tag keeps its age for retention; a version 1
// line decodes with a zero UpdatedAt, which the importer stamps with the
// import time, as before.
type OCITag struct {
	Repo      string      `json:"repo"`
	Name      string      `json:"name"`
	Tag       string      `json:"tag"`
	Digest    blob.Digest `json:"digest"`
	UpdatedAt time.Time   `json:"updated_at"`
}

// ociTagV1 is the oci_tag record of version 1, which had no time.
type ociTagV1 struct {
	Repo   string      `json:"repo"`
	Name   string      `json:"name"`
	Tag    string      `json:"tag"`
	Digest blob.Digest `json:"digest"`
}

// ociTagDecoders decodes oci_tag versions 1 and 2. Decode is strict about
// versions, so a target must be upgraded before its sources send v2.
func ociTagDecoders() map[int]func([]byte) (Record, error) {
	return map[int]func([]byte) (Record, error){
		1: func(b []byte) (Record, error) {
			var v ociTagV1
			if err := strictUnmarshal(b, &v); err != nil {
				return nil, err
			}
			return &OCITag{Repo: v.Repo, Name: v.Name, Tag: v.Tag, Digest: v.Digest}, nil
		},
		2: func(b []byte) (Record, error) {
			var v OCITag
			if err := strictUnmarshal(b, &v); err != nil {
				return nil, err
			}
			return &v, nil
		},
	}
}

// FromOCITag converts a tag.
func FromOCITag(t meta.OCITag) *OCITag {
	return &OCITag{Repo: t.Repo, Name: t.Name, Tag: t.Tag, Digest: t.Digest, UpdatedAt: t.UpdatedAt.UTC()}
}

// Meta converts the record back.
func (t *OCITag) Meta() meta.OCITag {
	return meta.OCITag{Repo: t.Repo, Name: t.Name, Tag: t.Tag, Digest: t.Digest, UpdatedAt: t.UpdatedAt}
}

// Kind implements Record.
func (*OCITag) Kind() string { return KindOCITag }

// Key implements Record.
func (t *OCITag) Key() []string { return []string{t.Repo, t.Name, t.Tag} }

// Digests implements Record: a tag names a manifest of its image, kept by
// that manifest's record, not a blob of its own.
func (*OCITag) Digests() []blob.Digest { return nil }

// Validate implements Record.
func (t *OCITag) Validate() error {
	if err := checkFields(KindOCITag, "repo", t.Repo, "name", t.Name, "tag", t.Tag); err != nil {
		return err
	}
	if t.Digest.IsZero() {
		return invalid("%s %q %q %q: digest is required", KindOCITag, t.Repo, t.Name, t.Tag)
	}
	return nil
}

// PromotedFile is a file a promotion copied.
type PromotedFile struct {
	Path   string      `json:"path"`
	Digest blob.Digest `json:"digest"`
	Size   int64       `json:"size"`
}

// Promotion is a promotion record: one row of the promotions log. The log
// has no natural key, so Origin ("<install id>/<row id>" of the
// installation that wrote the row) identifies it everywhere.
type Promotion struct {
	Origin   string         `json:"origin"`
	From     string         `json:"from"`
	To       string         `json:"to"`
	Name     string         `json:"name"`
	Version  string         `json:"version"`
	Move     bool           `json:"move"`
	Replaced bool           `json:"replaced"`
	Files    []PromotedFile `json:"files"`
	Actor    string         `json:"actor"`
	Time     time.Time      `json:"time"`
}

// FromPromotion converts a promotion of the installation installID.
func FromPromotion(installID string, p meta.Promotion) *Promotion {
	out := &Promotion{Origin: fmt.Sprintf("%s/%d", installID, p.ID), From: p.From, To: p.To, Name: p.Name, Version: p.Version,
		Move: p.Move, Replaced: p.Replaced, Files: make([]PromotedFile, len(p.Files)), Actor: p.Actor, Time: utc(p.Time)}
	for i, f := range p.Files {
		out.Files[i] = PromotedFile{Path: f.Path, Digest: f.Digest, Size: f.Size}
	}
	return out
}

// Meta converts the record back; ID is zero.
func (p *Promotion) Meta() meta.Promotion {
	files := make([]meta.PromotedFile, len(p.Files))
	for i, f := range p.Files {
		files[i] = meta.PromotedFile{Path: f.Path, Digest: f.Digest, Size: f.Size}
	}
	return meta.Promotion{From: p.From, To: p.To, Name: p.Name, Version: p.Version, Move: p.Move, Replaced: p.Replaced,
		Files: files, Actor: p.Actor, Time: p.Time}
}

// Kind implements Record.
func (*Promotion) Kind() string { return KindPromotion }

// Key implements Record: the origin's installation id, then its row id
// zero-padded, so byte order is the log's order.
func (p *Promotion) Key() []string {
	install, id, _ := strings.Cut(p.Origin, "/")
	if len(id) < 20 {
		id = strings.Repeat("0", 20-len(id)) + id
	}
	return []string{install, id}
}

// Digests implements Record: the log names the digests it copied, but
// keeps none of them alive (the files' own rows do), so a bundle need not
// carry them.
func (*Promotion) Digests() []blob.Digest { return nil }

// Validate implements Record.
func (p *Promotion) Validate() error {
	what := ident(KindPromotion, p.Origin)
	if err := checkFields(what, "origin", p.Origin, "from", p.From, "to", p.To, "name", p.Name, "version", p.Version, "actor", p.Actor); err != nil {
		return err
	}
	install, id, ok := strings.Cut(p.Origin, "/")
	if !ok || install == "" || !positiveDecimal(id) {
		return invalid("%s: origin is not <install id>/<row id>", what)
	}
	switch {
	case p.From == p.To:
		return invalid("%s: from and to are the same repository", what)
	case p.Time.IsZero():
		return invalid("%s: time is required", what)
	}
	for _, f := range p.Files {
		if err := checkFields(what, "file path", f.Path); err != nil {
			return err
		}
		if f.Digest.IsZero() || f.Size < 0 {
			return invalid("%s: file %q needs a digest and a size that is not negative", what, f.Path)
		}
	}
	return nil
}

// positiveDecimal reports whether s is a decimal integer from 1 to 20
// digits without a leading zero.
func positiveDecimal(s string) bool {
	if s == "" || len(s) > 20 || s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Document is a document record: a positive cached upstream document.
// Negative entries are transient and never carried.
type Document struct {
	Repo         string      `json:"repo"`
	DocKey       string      `json:"key"`
	ETag         []byte      `json:"etag"`
	LastModified []byte      `json:"last_modified"`
	ContentType  []byte      `json:"content_type"`
	FetchedAt    time.Time   `json:"fetched_at"`
	Digest       blob.Digest `json:"digest"`
	Size         int64       `json:"size"`
}

// FromDocument converts a positive document.
func FromDocument(d meta.Document) *Document {
	return &Document{Repo: d.Repo, DocKey: d.Key, ETag: []byte(d.ETag), LastModified: []byte(d.LastModified),
		ContentType: []byte(d.ContentType), FetchedAt: utc(d.FetchedAt), Digest: d.Digest, Size: d.Size}
}

// Meta converts the record back.
func (d *Document) Meta() meta.Document {
	return meta.Document{Repo: d.Repo, Key: d.DocKey, ETag: string(d.ETag), LastModified: string(d.LastModified),
		ContentType: string(d.ContentType), FetchedAt: d.FetchedAt, Digest: d.Digest, Size: d.Size}
}

// Kind implements Record.
func (*Document) Kind() string { return KindDocument }

// Key implements Record.
func (d *Document) Key() []string { return []string{d.Repo, d.DocKey} }

// Digests implements Record.
func (d *Document) Digests() []blob.Digest { return nonZero(d.Digest) }

// Validate implements Record with meta.Document.Validate.
func (d *Document) Validate() error {
	if err := d.Meta().Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// Artifact is an artifact record: a cached artifact file.
type Artifact struct {
	Repo        string      `json:"repo"`
	Ecosystem   string      `json:"ecosystem"`
	Name        string      `json:"name"`
	Version     string      `json:"version"`
	Filename    string      `json:"filename"`
	Digest      blob.Digest `json:"digest"`
	Size        int64       `json:"size"`
	UpstreamURL string      `json:"upstream_url"`
	CreatedAt   time.Time   `json:"created_at"`
}

// FromArtifact converts a cached artifact.
func FromArtifact(a meta.Artifact) *Artifact {
	c := a.Coordinates
	return &Artifact{Repo: a.Repo, Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, Filename: a.Filename,
		Digest: a.Digest, Size: a.Size, UpstreamURL: StripURL(a.UpstreamURL), CreatedAt: utc(a.CreatedAt)}
}

// StripURL returns u without its user information, query and fragment,
// where a presigned or token-bearing upstream URL keeps its credential, or
// "" when u does not parse. A bundle leaves the source's network, so it
// carries only where the bytes came from.
func StripURL(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	p.User, p.RawQuery, p.ForceQuery, p.Fragment, p.RawFragment = nil, "", false, "", ""
	return p.String()
}

// Meta converts the record back.
func (a *Artifact) Meta() meta.Artifact {
	return meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: a.Repo, Filename: a.Filename,
		Coordinates: coord.Coordinates{Ecosystem: a.Ecosystem, Name: a.Name, Version: a.Version}},
		Digest: a.Digest, Size: a.Size, UpstreamURL: a.UpstreamURL, CreatedAt: a.CreatedAt}
}

// Kind implements Record.
func (*Artifact) Kind() string { return KindArtifact }

// Key implements Record.
func (a *Artifact) Key() []string {
	return []string{a.Repo, a.Ecosystem, a.Name, a.Version, a.Filename}
}

// Digests implements Record.
func (a *Artifact) Digests() []blob.Digest { return nonZero(a.Digest) }

// Validate implements Record with meta.Artifact.Validate.
func (a *Artifact) Validate() error {
	if a.CreatedAt.IsZero() {
		return invalid("%s %q %q: created_at is required", KindArtifact, a.Repo, a.Filename)
	}
	if StripURL(a.UpstreamURL) != a.UpstreamURL {
		return invalid("%s %q %q: upstream_url carries user information, a query or a fragment", KindArtifact, a.Repo, a.Filename)
	}
	if err := a.Meta().Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return nil
}

// MaxOSVPart is the most OSV records one osv_feed line carries.
const MaxOSVPart = 10000

// Malicious is one OSV malicious-package record nested in an OSVFeed.
type Malicious struct {
	Name     string       `json:"name"`
	ID       string       `json:"id"`
	Summary  string       `json:"summary"`
	Modified time.Time    `json:"modified,omitzero"`
	Versions []string     `json:"versions"`
	Ranges   []meta.Range `json:"ranges"`
}

// OSVFeed is an osv_feed record: one part of an ecosystem's OSV snapshot.
// An ecosystem's records travel in Parts lines of at most MaxOSVPart
// records each, every line repeating the feed state; an importer replaces
// the ecosystem only once it holds every part.
type OSVFeed struct {
	Ecosystem    string    `json:"ecosystem"`
	ETag         []byte    `json:"etag"`
	LastModified []byte    `json:"last_modified"`
	LastAttempt  time.Time `json:"last_attempt,omitzero"`
	LastSuccess  time.Time `json:"last_success,omitzero"`
	LastError    string    `json:"last_error"`
	// Total is the ecosystem's record count, across all parts.
	Total int `json:"total"`
	// Part numbers this line from 1 to Parts.
	Part    int         `json:"part"`
	Parts   int         `json:"parts"`
	Records []Malicious `json:"records"`
}

// FromFeedState converts a feed state to the part-th of parts lines,
// holding recs.
func FromFeedState(st meta.FeedState, part, parts int, recs []meta.MaliciousRecord) *OSVFeed {
	out := &OSVFeed{Ecosystem: st.Ecosystem, ETag: []byte(st.ETag), LastModified: []byte(st.LastModified),
		LastAttempt: utc(st.LastAttempt), LastSuccess: utc(st.LastSuccess), LastError: st.LastError, Total: st.Records,
		Part: part, Parts: parts, Records: make([]Malicious, len(recs))}
	for i, r := range recs {
		versions, ranges := r.Versions, r.Ranges
		if versions == nil {
			versions = []string{}
		}
		if ranges == nil {
			ranges = []meta.Range{}
		}
		out.Records[i] = Malicious{Name: r.Name, ID: r.ID, Summary: r.Summary, Modified: utc(r.Modified), Versions: versions, Ranges: ranges}
	}
	return out
}

// Meta converts the record back: the feed state and this part's records.
func (f *OSVFeed) Meta() (meta.FeedState, []meta.MaliciousRecord) {
	recs := make([]meta.MaliciousRecord, len(f.Records))
	for i, r := range f.Records {
		recs[i] = meta.MaliciousRecord{Ecosystem: f.Ecosystem, Name: r.Name, ID: r.ID, Summary: r.Summary, Modified: r.Modified,
			Versions: r.Versions, Ranges: r.Ranges}
	}
	return meta.FeedState{Ecosystem: f.Ecosystem, ETag: string(f.ETag), LastModified: string(f.LastModified),
		LastAttempt: f.LastAttempt, LastSuccess: f.LastSuccess, LastError: f.LastError, Records: f.Total}, recs
}

// Kind implements Record.
func (*OSVFeed) Kind() string { return KindOSVFeed }

// Key implements Record: the ecosystem, then the part zero-padded.
func (f *OSVFeed) Key() []string { return []string{f.Ecosystem, fmt.Sprintf("%010d", f.Part)} }

// Digests implements Record.
func (*OSVFeed) Digests() []blob.Digest { return nil }

// Validate implements Record.
func (f *OSVFeed) Validate() error {
	st, recs := f.Meta()
	what := ident(KindOSVFeed, f.Ecosystem)
	if err := st.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	switch {
	case f.Parts < 1 || f.Part < 1 || f.Part > f.Parts:
		return invalid("%s: part %d of %d", what, f.Part, f.Parts)
	case len(f.Records) > MaxOSVPart:
		return invalid("%s: part %d holds %d records, over %d", what, f.Part, len(f.Records), MaxOSVPart)
	case f.Parts > f.Total/MaxOSVPart+1:
		return invalid("%s: %d parts for %d records", what, f.Parts, f.Total)
	}
	for i, r := range recs {
		if err := r.Validate(f.Ecosystem); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if i > 0 {
			p := recs[i-1]
			if CompareKeys([]string{p.Name, p.ID}, []string{r.Name, r.ID}) >= 0 {
				return invalid("%s: records are not sorted by name and ID and distinct", what)
			}
		}
	}
	return nil
}

// digestText is d's text form, or "" for the zero digest.
func digestText(d blob.Digest) string {
	if d.IsZero() {
		return ""
	}
	return d.String()
}

// nonZero returns d in a slice, or nil for the zero digest.
func nonZero(d blob.Digest) []blob.Digest {
	if d.IsZero() {
		return nil
	}
	return []blob.Digest{d}
}

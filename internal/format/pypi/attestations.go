package pypi

// PyPI attestations (PEP 740; ADR 0034, PyPI section). A PEP 740
// attestation is a sigstore DSSE attestation in its own JSON shape: the
// signing certificate and transparency log entries, and the in-toto
// statement with its signature, which this file converts to and from a
// sigstore bundle (v0.3), the form stowhouse stores and the provenance and
// signature rules verify. A statement's subject is the distribution file,
// by its SHA-256, so attestations are bound to the bytes, as in every
// ecosystem.
//
//   - A file object of a project page names its provenance object's URL
//     (JSON "provenance", HTML data-provenance): null when the index has
//     none for the file. Stowhouse keeps that hint, rewritten to its own
//     Integrity API, /integrity/<project>/<version>/<file>/provenance.
//   - A proxy reads upstream's provenance object (from the file's
//     provenance URL when that is on the upstream's origin, else at the
//     same path under the upstream base), cached like a project page, when
//     a rule asks for a file's bundles (attestationSource) or a client asks
//     for it. Attestations that are genuine sigstore signatures over the
//     file are recorded with the publisher upstream names.
//   - A hosted repository takes the legacy upload's "attestations" form
//     field (a JSON array of attestations, which twine and uv publish send
//     beside a file), checks each is a genuine sigstore signature over the
//     uploaded file's SHA-256, judges the upload with them and stores them
//     before the file is published. Its pages list the provenance of every
//     file with a stored attestation, and its Integrity API groups the
//     stored attestations by the publisher their certificate names.
//   - A group answers from its first member that has the file.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/urlguard"
)

// mediaIntegrity is the media type of a provenance object (PEP 740).
const mediaIntegrity = "application/vnd.pypi.integrity.v1+json"

// fieldAttestations is the upload form field that carries a file's
// attestations, a JSON array.
const fieldAttestations = "attestations"

// Bounds on what an upstream or a client makes stowhouse read and keep.
const (
	// maxProvenanceBytes bounds an upstream provenance object: a file
	// carries a handful of attestations of a few kilobytes each.
	maxProvenanceBytes = 8 << 20
	// maxUploadAttestations bounds the attestations of one upload; PyPI
	// takes one per predicate type.
	maxUploadAttestations = 8
	// maxTransparencyEntries bounds an attestation's log entries; sigstore
	// clients write one.
	maxTransparencyEntries = 8
	// maxPublisherBytes bounds a provenance object's publisher object.
	maxPublisherBytes = 64 << 10
	// maxRecordedUpstream bounds the upstream attestations recorded for
	// one file, across every provenance object upstream ever served for
	// it, so that a hostile or broken upstream cannot use up the file's
	// meta.MaxAttestationsPerArtifact, which an upload of the same bytes
	// elsewhere needs. Attestations beyond it still reach the rules.
	maxRecordedUpstream = 8
	// attestationSaveTimeout bounds the store of an upload's attestations,
	// which outlives the request (saveAttestations).
	attestationSaveTimeout = 30 * time.Second
)

// errBadAttestation is wrapped by errors for an attestation or a
// provenance object that is not the PEP 740 shape.
var errBadAttestation = errors.New("pypi: malformed PEP 740 attestation")

func badAttestation(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errBadAttestation, fmt.Sprintf(format, args...))
}

// attestation is a PEP 740 attestation, decoded.
type attestation struct {
	// certificate is the signing certificate (DER).
	certificate []byte
	// entries are the transparency log entries, each a compact JSON
	// object (sigstore's TransparencyLogEntry).
	entries []jsontext.Value
	// statement is the in-toto statement the envelope signs, and
	// signature its DSSE signature.
	statement, signature []byte
}

// rawAttestation is an attestation object as PEP 740 writes it.
type rawAttestation struct {
	Version              *int `json:"version"`
	VerificationMaterial *struct {
		Certificate         string           `json:"certificate"`
		TransparencyEntries []jsontext.Value `json:"transparency_entries"`
	} `json:"verification_material"`
	Envelope *struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	} `json:"envelope"`
}

// decode64 decodes a PEP 740 base64 value (standard alphabet; line breaks
// are ignored), which must not be empty.
func decode64(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil && len(b) > 0
}

// parseAttestation decodes one attestation object: version 1, a base64
// certificate, one to maxTransparencyEntries log entries that are JSON
// objects, and a base64 statement and signature. Other members are
// ignored; duplicate member names and invalid UTF-8 are refused. Errors
// wrap errBadAttestation.
func parseAttestation(raw []byte) (attestation, error) {
	var ra rawAttestation
	if err := json.Unmarshal(raw, &ra); err != nil {
		return attestation{}, badAttestation("%v", err)
	}
	switch {
	case ra.Version == nil || *ra.Version != 1:
		return attestation{}, badAttestation("version is not 1")
	case ra.VerificationMaterial == nil:
		return attestation{}, badAttestation("no verification_material")
	case ra.Envelope == nil:
		return attestation{}, badAttestation("no envelope")
	}
	var a attestation
	var ok bool
	if a.certificate, ok = decode64(ra.VerificationMaterial.Certificate); !ok {
		return attestation{}, badAttestation("the certificate is not base64")
	}
	if a.statement, ok = decode64(ra.Envelope.Statement); !ok {
		return attestation{}, badAttestation("the statement is not base64")
	}
	if a.signature, ok = decode64(ra.Envelope.Signature); !ok {
		return attestation{}, badAttestation("the signature is not base64")
	}
	if a.entries, ok = compactObjects(ra.VerificationMaterial.TransparencyEntries); !ok {
		return attestation{}, badAttestation("transparency_entries is not 1 to %d objects", maxTransparencyEntries)
	}
	return a, nil
}

// compactObjects returns vs compacted, and false unless they are 1 to
// maxTransparencyEntries JSON objects.
func compactObjects(vs []jsontext.Value) ([]jsontext.Value, bool) {
	if len(vs) == 0 || len(vs) > maxTransparencyEntries {
		return nil, false
	}
	out := make([]jsontext.Value, len(vs))
	for i, v := range vs {
		if v.Kind() != '{' {
			return nil, false
		}
		c := v.Clone()
		if c.Compact() != nil {
			return nil, false
		}
		out[i] = c
	}
	return out, true
}

// attestationJSON is an attestation object as stowhouse writes it.
type attestationJSON struct {
	Version              int `json:"version"`
	VerificationMaterial struct {
		Certificate         string           `json:"certificate"`
		TransparencyEntries []jsontext.Value `json:"transparency_entries"`
	} `json:"verification_material"`
	Envelope struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	} `json:"envelope"`
}

func (a attestation) json() attestationJSON {
	var out attestationJSON
	out.Version = 1
	out.VerificationMaterial.Certificate = base64.StdEncoding.EncodeToString(a.certificate)
	out.VerificationMaterial.TransparencyEntries = a.entries
	out.Envelope.Statement = base64.StdEncoding.EncodeToString(a.statement)
	out.Envelope.Signature = base64.StdEncoding.EncodeToString(a.signature)
	return out
}

// bundleMediaType is the sigstore bundle version attestations convert to,
// as pypi-attestations converts them.
const bundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// bundleJSON is the part of a sigstore bundle's protobuf JSON an
// attestation maps to. Reading, a v0.1 or v0.2 bundle's certificate chain
// is accepted too.
type bundleJSON struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate,omitzero"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain,omitzero"`
		TlogEntries []jsontext.Value `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	DSSEEnvelope *struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	} `json:"dsseEnvelope"`
}

// bundle returns a as a sigstore bundle (v0.3): the certificate and log
// entries as its verification material, the statement and signature as
// its DSSE envelope, with the in-toto payload type. Equal attestations
// give equal bytes.
func (a attestation) bundle() ([]byte, error) {
	var b bundleJSON
	b.MediaType = bundleMediaType
	b.VerificationMaterial.Certificate = &struct {
		RawBytes string `json:"rawBytes"`
	}{base64.StdEncoding.EncodeToString(a.certificate)}
	b.VerificationMaterial.TlogEntries = a.entries
	b.DSSEEnvelope = &struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}{Payload: base64.StdEncoding.EncodeToString(a.statement), PayloadType: sigstore.InTotoPayloadType}
	b.DSSEEnvelope.Signatures = []struct {
		Sig string `json:"sig"`
	}{{base64.StdEncoding.EncodeToString(a.signature)}}
	return json.Marshal(b)
}

// attestationOf returns the attestation a stored bundle is, and false for
// a bundle PEP 740 cannot express: a message signature, a key-signed
// bundle, or one without a log entry or without exactly one signature.
func attestationOf(data []byte) (attestation, bool) {
	var b bundleJSON
	if json.Unmarshal(data, &b) != nil || b.DSSEEnvelope == nil {
		return attestation{}, false
	}
	vm, env := b.VerificationMaterial, b.DSSEEnvelope
	cert := ""
	switch {
	case vm.Certificate != nil:
		cert = vm.Certificate.RawBytes
	case vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) > 0:
		cert = vm.X509CertificateChain.Certificates[0].RawBytes
	}
	if env.PayloadType != sigstore.InTotoPayloadType || len(env.Signatures) != 1 {
		return attestation{}, false
	}
	var a attestation
	var ok [4]bool
	a.certificate, ok[0] = decode64(cert)
	a.statement, ok[1] = decode64(env.Payload)
	a.signature, ok[2] = decode64(env.Signatures[0].Sig)
	a.entries, ok[3] = compactObjects(vm.TlogEntries)
	return a, ok == [4]bool{true, true, true, true}
}

// parseUploadAttestations decodes an upload's attestations field: a JSON
// array of at most maxUploadAttestations attestation objects. Errors wrap
// errBadAttestation.
func parseUploadAttestations(field string) ([]attestation, error) {
	var raws []jsontext.Value
	if err := json.Unmarshal([]byte(field), &raws); err != nil {
		return nil, badAttestation("the %s field is not a JSON array: %v", fieldAttestations, err)
	}
	if len(raws) > maxUploadAttestations {
		return nil, badAttestation("more than %d attestations", maxUploadAttestations)
	}
	out := make([]attestation, 0, len(raws))
	for i, raw := range raws {
		a, err := parseAttestation(raw)
		if err != nil {
			return nil, fmt.Errorf("attestation %d: %w", i, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// attestationBundle is one entry of a provenance object: the
// attestations one publisher made.
type attestationBundle struct {
	// publisher is the publisher object, compact JSON.
	publisher jsontext.Value
	// attestations are the attestations, in order.
	attestations []attestation
}

// rawProvenance is a provenance object as PEP 740 writes it.
type rawProvenance struct {
	Version            *int `json:"version"`
	AttestationBundles *[]struct {
		Publisher    jsontext.Value   `json:"publisher"`
		Attestations []jsontext.Value `json:"attestations"`
	} `json:"attestation_bundles"`
}

// parseProvenance decodes a provenance object: version 1 and an
// attestation_bundles array whose entries each have a publisher object of
// at most maxPublisherBytes and attestations, at most
// meta.MaxAttestationsPerArtifact in all. Errors wrap errBadAttestation,
// except an error reading r.
func parseProvenance(r io.Reader) ([]attestationBundle, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var rp rawProvenance
	if err := json.Unmarshal(data, &rp); err != nil {
		return nil, badAttestation("provenance: %v", err)
	}
	if rp.Version == nil || *rp.Version != 1 || rp.AttestationBundles == nil {
		return nil, badAttestation("provenance: not version 1 with attestation_bundles")
	}
	out := make([]attestationBundle, 0, len(*rp.AttestationBundles))
	n := 0
	for i, rb := range *rp.AttestationBundles {
		if rb.Publisher.Kind() != '{' || len(rb.Publisher) > maxPublisherBytes {
			return nil, badAttestation("provenance: attestation_bundles[%d].publisher is not an object of at most %d bytes", i, maxPublisherBytes)
		}
		pub := rb.Publisher.Clone()
		if err := pub.Compact(); err != nil {
			return nil, badAttestation("provenance: attestation_bundles[%d].publisher: %v", i, err)
		}
		b := attestationBundle{publisher: pub}
		for j, raw := range rb.Attestations {
			if n++; n > meta.MaxAttestationsPerArtifact {
				return nil, badAttestation("provenance: more than %d attestations", meta.MaxAttestationsPerArtifact)
			}
			a, err := parseAttestation(raw)
			if err != nil {
				return nil, fmt.Errorf("provenance: attestation_bundles[%d].attestations[%d]: %w", i, j, err)
			}
			b.attestations = append(b.attestations, a)
		}
		out = append(out, b)
	}
	return out, nil
}

// writeProvenance writes the provenance object of bs.
func writeProvenance(w io.Writer, bs []attestationBundle) error {
	type bundleOut struct {
		Publisher    jsontext.Value    `json:"publisher"`
		Attestations []attestationJSON `json:"attestations"`
	}
	doc := struct {
		Version            int         `json:"version"`
		AttestationBundles []bundleOut `json:"attestation_bundles"`
	}{Version: 1, AttestationBundles: make([]bundleOut, 0, len(bs))}
	for _, b := range bs {
		out := bundleOut{Publisher: b.publisher, Attestations: make([]attestationJSON, 0, len(b.attestations))}
		for _, a := range b.attestations {
			out.Attestations = append(out.Attestations, a.json())
		}
		doc.AttestationBundles = append(doc.AttestationBundles, out)
	}
	return json.MarshalWrite(w, doc)
}

// serveProvenanceDoc answers an Integrity API request with bs.
func serveProvenanceDoc(w http.ResponseWriter, r *http.Request, bs []attestationBundle) {
	var body bytes.Buffer
	if err := writeProvenance(&body, bs); err != nil {
		format.WriteTextError(w, http.StatusInternalServerError, "internal error")
		return
	}
	body.WriteByte('\n')
	hdr := w.Header()
	hdr.Set("Content-Type", mediaIntegrity)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", fmt.Sprint(body.Len()))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body.Bytes())
	}
}

// OIDC issuer of Google service accounts, which PEP 740 names a
// publisher kind of its own.
const issuerGoogle = "https://accounts.google.com"

// publisherOf is the PEP 740 publisher object of a bundle signed by
// signer, as the certificate establishes it: a GitHub or GitLab Trusted
// Publisher (the repository and workflow of Fulcio's source repository
// and build config extensions, provenance.SignerBuild, never the
// subject, which names a called reusable workflow's repository; the
// deployment environment is not in the certificate), a Google service
// account, or, for any other signer, kind "Unknown" with the identity as
// its claims.
func publisherOf(signer sigstore.Signer) jsontext.Value {
	issuer, subject := signer.Issuer, signer.Subject
	repo, workflow := provenance.SignerBuild(signer)
	var pub any
	switch {
	case strings.HasPrefix(repo, "https://github.com/"):
		pub = struct {
			Kind       string `json:"kind"`
			Repository string `json:"repository"`
			Workflow   string `json:"workflow"`
		}{"GitHub", strings.TrimPrefix(repo, "https://github.com/"), path.Base(workflow)}
	case strings.HasPrefix(repo, "https://gitlab.com/"):
		pub = struct {
			Kind             string `json:"kind"`
			Repository       string `json:"repository"`
			WorkflowFilepath string `json:"workflow_filepath"`
		}{"GitLab", strings.TrimPrefix(repo, "https://gitlab.com/"), workflow}
	case issuer == issuerGoogle:
		pub = struct {
			Kind  string `json:"kind"`
			Email string `json:"email"`
		}{"Google", subject}
	default:
		type claims struct {
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
		}
		pub = struct {
			Kind   string `json:"kind"`
			Claims claims `json:"claims"`
		}{"Unknown", claims{issuer, subject}}
	}
	b, err := json.Marshal(pub)
	if err != nil {
		// A certificate field that is not UTF-8.
		return jsontext.Value(`{"kind":"Unknown"}`)
	}
	return b
}

// provenanceOf groups stored attestation bundles into provenance object
// entries, one per publisher in first-seen order: the publisher recorded
// with the bundle (an upstream's), else the one its certificate names
// (publisherOf). Bundles PEP 740 cannot express (attestationOf) are left
// out.
func provenanceOf(stored []provenance.StoredBundle) []attestationBundle {
	var out []attestationBundle
	index := map[string]int{}
	for _, s := range stored {
		a, ok := attestationOf(s.Data)
		if !ok {
			continue
		}
		pub := storedPublisher(s)
		i, seen := index[string(pub)]
		if !seen {
			i = len(out)
			index[string(pub)] = i
			out = append(out, attestationBundle{publisher: pub})
		}
		out[i].attestations = append(out[i].attestations, a)
	}
	return out
}

// storedPublisher is the publisher object of a stored bundle: the one
// recorded with it when that is a JSON object, else its certificate's.
func storedPublisher(s provenance.StoredBundle) jsontext.Value {
	if _, pub, ok := provenance.Recorded(s.Attestation); ok && pub.Kind() == '{' {
		v := pub.Clone()
		if v.Compact() == nil {
			return v
		}
	}
	var signer sigstore.Signer
	if b, err := sigstore.ParseBundle(s.Data); err == nil {
		signer, _ = b.Identity()
	}
	return publisherOf(signer)
}

// integrityKey is the upstream cache key of a file's provenance object.
func integrityKey(project, file string) string { return "integrity/" + project + "/" + file }

// errNoProvenance is returned by upstreamProvenance for a file whose
// page entry lists no provenance.
var errNoProvenance = errors.New("pypi: the file lists no provenance")

// upstreamProvenance returns the provenance object upstream publishes for
// file f of project at version (as the file name spells it): read from
// the cached document at f's provenance URL when that is on the
// upstream's origin, else at the same Integrity API path under the
// upstream base URL. A file that lists none fails with errNoProvenance
// without asking upstream, and a document upstream does not have with
// upstream.ErrNotFound. The upstream client follows redirects only within
// its origin.
func upstreamProvenance(ctx context.Context, up *upstream.Client, project, version string, f *fileEntry) (bs []attestationBundle, stale bool, err error) {
	if f.attested != policy.AttestationPresent {
		return nil, false, errNoProvenance
	}
	u := integrityPath(project, version, f.filename)
	if abs, ok := sameOriginURL(up, project, f.provenance); ok {
		u = abs
	}
	doc, err := up.Document(ctx, upstream.DocumentRequest{
		Key: integrityKey(project, f.filename), URL: u,
		Header:   http.Header{"Accept": {mediaIntegrity + ", application/json;q=0.9"}},
		MaxBytes: maxProvenanceBytes,
	})
	if err != nil {
		return nil, false, err
	}
	defer doc.Body.Close()
	bs, err = parseProvenance(doc.Body)
	return bs, doc.Stale, err
}

// sameOriginURL resolves ref, a URL from project's page (absolute, or
// relative to the page), to an absolute URL, and reports whether it is on
// the upstream's origin.
func sameOriginURL(up *upstream.Client, project, ref string) (string, bool) {
	page, err := up.ResolveURL(projectPath(project))
	if err != nil {
		return "", false
	}
	pu, err := url.Parse(page)
	if err != nil {
		return "", false
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return "", false
	}
	abs := pu.ResolveReference(ru)
	abs.Fragment, abs.RawFragment = "", ""
	root, err := up.ResolveURL("/")
	if err != nil || !urlguard.SameOrigin(abs.String(), root) {
		return "", false
	}
	return abs.String(), true
}

// findFile streams project's page for the file of version key (by
// versionKey) whose SHA-256 is digest ("sha256:<hex>") and returns its
// entry and its version as its file name spells it, or nil when the page
// has none. A page for another project wraps errMalformed.
func findFile(r io.Reader, project, key, digest string) (*fileEntry, string, error) {
	dec := newDecoder(r)
	var (
		found   *fileEntry
		fileVer string
		name    string
	)
	err := members(dec, func(member string) error {
		switch member {
		case "name":
			if dec.PeekKind() != '"' {
				return fmt.Errorf("%w: name is not a string", errMalformed)
			}
			tok, err := dec.ReadToken()
			name = tok.String()
			return err
		case "files":
			return elements(dec, func() error {
				raw, err := dec.ReadValue()
				if err != nil {
					return err
				}
				f, err := decodeFile(raw)
				if err != nil {
					return err
				}
				ver, ok := fileVersion(project, f.filename)
				if found == nil && ok && versionKey(ver) == key && sha256Digest(f.hashes) == digest {
					found, fileVer = &f, ver
				}
				return nil
			})
		}
		return dec.SkipValue()
	})
	if err != nil {
		return nil, "", err
	}
	if normalize(name) != project {
		return nil, "", fmt.Errorf("%w: page names %q, not %q", errMalformed, name, project)
	}
	return found, fileVer, nil
}

// serveIntegrity answers GET /integrity/<project>/<version>/<file>/provenance
// on a proxy: upstream's provenance object for a file the project page
// lists provenance for, parsed and written again (so a client never gets
// bytes stowhouse did not read), 404 for one it lists none for. The file
// is judged by the repository's policy first, as its download is: a
// refused file's provenance is not fetched or served.
func (h *Handler) serveIntegrity(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	notFound := func() {
		format.WriteTextError(w, http.StatusNotFound, "no provenance for "+rt.project+"/"+rt.file)
	}
	doc, err := h.index(ctx, rt.project)
	if err != nil {
		h.upstreamFailed(ctx, w, rt.project, err)
		return
	}
	sum, err := h.fileSummary(doc, rt.project, rt.file)
	_ = doc.Body.Close()
	if err != nil {
		h.documentFailed(ctx, w, rt.project, doc, err)
		return
	}
	if !h.nameMatches(ctx, w, rt.project, sum.name) {
		return
	}
	f := sum.target
	if f == nil || sum.targetKey == "" {
		notFound()
		return
	}
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: rt.project, Version: sum.targetKey}
	if _, _, ok := h.judgeFile(w, r, c, sum, rt.file+" provenance"); !ok {
		return
	}
	bs, _, err := upstreamProvenance(ctx, h.deps.Upstream, rt.project, rt.version, f)
	switch {
	case errors.Is(err, errNoProvenance), errors.Is(err, upstream.ErrNotFound):
		notFound()
		return
	case errors.Is(err, errBadAttestation):
		if ctx.Err() == nil {
			h.log.WarnContext(ctx, "pypi: malformed upstream provenance", "repo", h.repo, "coords", c.String(), "file", rt.file, "err", err)
			format.WriteTextError(w, http.StatusBadGateway, "upstream provenance of "+rt.file+" is malformed")
		}
		return
	case err != nil:
		h.upstreamFailed(ctx, w, rt.file+" provenance", err)
		return
	}
	serveProvenanceDoc(w, r, bs)
	if r.Method != http.MethodHead {
		// A client verifying what it installed uses the version, as a
		// download does (retention, ADR 0040).
		h.deps.Touch(h.repo, c)
	}
}

// attestationSource is the provenance.Source of a PyPI proxy: the
// attestations upstream publishes for a file (upstreamProvenance), found
// by its SHA-256 among the version's files. Those that are genuine
// sigstore signatures over the file are recorded as attestations of the
// version (provenance.SourceUpstream) with the publisher upstream names,
// so they are kept for audit and promotion; recording is best effort and
// never hides an attestation from the rules, which verify each one
// themselves.
type attestationSource struct {
	up  *upstream.Client
	rec *provenance.Recorder
	log *slog.Logger
}

// Fetch implements provenance.Source.
func (s *attestationSource) Fetch(ctx context.Context, c coord.Coordinates, digest string) ([]provenance.Bundle, error) {
	if c.Ecosystem != config.FormatPyPI || c.Version == "" {
		return nil, nil
	}
	doc, err := fetchIndex(ctx, s.up, c.Name)
	if err != nil {
		return nil, fmt.Errorf("pypi: attestations of %s from upstream: %w", c, err)
	}
	f, fileVer, err := findFile(doc.Body, c.Name, c.Version, digest)
	_ = doc.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("pypi: attestations of %s from upstream: %w", c, err)
	}
	// An answer read from a stale index or provenance document is still
	// the answer, marked so that a refusal built on it is not remembered
	// (provenance.ErrEvidenceStale).
	var staleErr error
	if doc.Stale {
		staleErr = fmt.Errorf("pypi: attestations of %s: %w", c, provenance.ErrEvidenceStale)
	}
	if f == nil {
		return nil, staleErr
	}
	bs, stale, err := upstreamProvenance(ctx, s.up, c.Name, fileVer, f)
	switch {
	case errors.Is(err, errNoProvenance), errors.Is(err, upstream.ErrNotFound):
		return nil, staleErr
	case err != nil:
		return nil, fmt.Errorf("pypi: attestations of %s from upstream: %w", c, err)
	}
	if stale && staleErr == nil {
		staleErr = fmt.Errorf("pypi: attestations of %s: %w", c, provenance.ErrEvidenceStale)
	}
	known, upstreamRows := s.recorded(ctx, c, digest)
	var out []provenance.Bundle
	for _, b := range bs {
		for _, a := range b.attestations {
			data, err := a.bundle()
			if err != nil {
				continue
			}
			out = append(out, provenance.Bundle{Data: data, Source: provenance.SourceUpstream})
			if known == nil || known[blob.Digest(sha256.Sum256(data))] || upstreamRows >= maxRecordedUpstream {
				continue
			}
			if s.record(ctx, c, digest, f.filename, data, b.publisher) {
				upstreamRows++
			}
		}
	}
	return out, staleErr
}

// record stores an upstream bundle that is a genuine sigstore signature
// over the file with digest and name filename (provenance.Recorder.
// CheckFile), with upstream's publisher, and reports
// whether it did. One that is not is the rules' to refuse on its merits;
// nothing is kept.
func (s *attestationSource) record(ctx context.Context, c coord.Coordinates, digest, filename string, data []byte, publisher jsontext.Value) bool {
	chk, err := s.rec.CheckFile(data, digest, filename)
	if err != nil {
		return false
	}
	chk.Publisher = []byte(publisher)
	if _, err := s.rec.Save(ctx, c, chk, provenance.SourceUpstream); err != nil {
		s.log.WarnContext(ctx, "pypi: recording an upstream attestation failed", "coords", c.String(), "err", err)
		return false
	}
	return true
}

// recorded is the set of bundle digests already stored for c's file with
// digest and how many of them came from an upstream, or a nil set when
// nothing should be recorded (no recorder, or the store cannot say).
func (s *attestationSource) recorded(ctx context.Context, c coord.Coordinates, digest string) (map[blob.Digest]bool, int) {
	if s.rec == nil || inquiry.Active(ctx) {
		return nil, 0
	}
	rows, err := s.rec.Store.ListAttestations(ctx, c)
	if err != nil {
		s.log.WarnContext(ctx, "pypi: listing attestations failed", "coords", c.String(), "err", err)
		return nil, 0
	}
	known, upstreamRows := map[blob.Digest]bool{}, 0
	for _, a := range rows {
		if a.ArtifactDigest == digest {
			known[a.BundleDigest] = true
			if a.Source == provenance.SourceUpstream {
				upstreamRows++
			}
		}
	}
	return known, upstreamRows
}

var _ format.AttestationFormat = Format{}

// AttestationSource implements format.AttestationFormat: the attestations
// a PyPI proxy's upstream publishes, recorded through deps.Provenance.
func (Format) AttestationSource(repo config.Repository, deps format.Deps) (provenance.Source, error) {
	if deps.Upstream == nil {
		return nil, errors.New("pypi: Deps.Upstream is required")
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &attestationSource{up: deps.Upstream, rec: deps.Provenance, log: log.With("repo", repo.Name)}, nil
}

// serveIntegrity answers GET /integrity/<project>/<version>/<file>/provenance
// on a hosted repository: the stored attestations of the file
// (provenanceOf), 404 when there are none (an empty provenance object for
// a group's read, so that a group never serves another member's
// attestations for this repository's file). The file is judged by the
// repository's policy first, as its download is.
func (h *HostedHandler) serveIntegrity(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	path := storedPath(rt.project, rt.version, rt.file)
	c := coords(rt.project, "")
	if err := h.hosted.Authorize(r, auth.ActionRead, rt.project); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	notFound := func() {
		format.WriteTextError(w, http.StatusNotFound, "no provenance for "+path)
	}
	f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, path)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		notFound()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	c = coords(rt.project, versionKey(rt.version))
	if _, ok := h.judged(w, r, c, f, rt.file+" provenance"); !ok {
		return
	}
	var stored []provenance.StoredBundle
	if h.deps.Provenance != nil {
		if stored, err = h.deps.Provenance.Bundles(ctx, c, f.Digest.String()); err != nil {
			h.hosted.Fail(w, r, c, err)
			return
		}
	}
	bs := provenanceOf(stored)
	if len(bs) == 0 && !format.GroupRead(r, h.repo) {
		notFound()
		return
	}
	serveProvenanceDoc(w, r, bs)
	if r.Method != http.MethodHead && len(bs) > 0 {
		h.deps.Touch(h.repo, coords(f.Name, f.Version))
	}
}

// attestedFiles returns the files of project with a stored attestation
// PEP 740 can list (one with a predicate type), by release key
// and artifact digest, which the project page marks with a provenance
// URL. The links are a hint (the Integrity API answers either way), so a
// store that cannot list them is logged and the page served without them
// rather than failed.
func (h *HostedHandler) attestedFiles(ctx context.Context, project string) map[[2]string]bool {
	if h.deps.Provenance == nil {
		return nil
	}
	rows, err := h.deps.Provenance.PackageAttestations(ctx, config.FormatPyPI, project)
	if err != nil {
		h.log.WarnContext(ctx, "pypi: listing attestations for the project page failed; serving it without provenance links",
			"project", project, "err", err)
		return nil
	}
	out := map[[2]string]bool{}
	for _, a := range rows {
		if a.PredicateType != "" {
			// By release key, as the page's files are: an attestation
			// may be stored under the file's PEP 440 version.
			out[[2]string{provenance.ReleaseCoordinates(a.Coordinates).Version, a.ArtifactDigest}] = true
		}
	}
	return out
}

// checkAttestations checks an upload's attestations field (vals, its
// values) against the stored file named filename: one field, a JSON array
// of attestations, each a genuine keyless sigstore signature over the
// file's SHA-256 and name under the trusted root
// (provenance.Recorder.CheckFile), by any signer: who signed is the rules'
// decision. Each checked attestation carries the publisher its
// certificate names. A malformed field or attestation is a 400, one that
// is not such a signature a 422, and so is any attestation when the
// server stores none; any other failure is the server's.
func (h *HostedHandler) checkAttestations(vals []string, stored hosted.Stored, filename string) ([]*provenance.Checked, error) {
	if len(vals) > 1 {
		return nil, hosted.Invalid("upload form field %q is given more than once", fieldAttestations)
	}
	atts, err := parseUploadAttestations(vals[0])
	if err != nil {
		return nil, hosted.Invalid("%s", err.Error())
	}
	if len(atts) > 0 && h.deps.Provenance == nil {
		return nil, &hosted.Error{Status: http.StatusUnprocessableEntity, Result: hosted.ResultInvalid,
			Msg: "this server does not store attestations; upload without them (uv publish --no-attestations)"}
	}
	out := make([]*provenance.Checked, 0, len(atts))
	for i, a := range atts {
		data, err := a.bundle()
		if err != nil {
			return nil, hosted.Invalid("attestation %d: %s", i, err.Error())
		}
		chk, err := h.deps.Provenance.CheckFile(data, stored.Digest.String(), filename)
		if err != nil {
			return nil, attestationError(i, err)
		}
		chk.Publisher = []byte(publisherOf(chk.Signer()))
		out = append(out, chk)
	}
	return out, nil
}

// attestationError is the upload error of attestation i failing its
// check with err: a malformed bundle is the client's 400, one that is not
// a signature over the file a 422, and anything else (the server's own
// failure) passed on, a 500.
func attestationError(i int, err error) error {
	switch {
	case errors.Is(err, sigstore.ErrInvalidBundle):
		return hosted.Invalid("attestation %d is malformed: %s", i, err.Error())
	case errors.Is(err, sigstore.ErrUnverified):
		return &hosted.Error{Status: http.StatusUnprocessableEntity, Result: hosted.ResultInvalid, Err: err,
			Msg: fmt.Sprintf("attestation %d is not a sigstore signature over the file under this server's trusted root: %s", i, err.Error())}
	}
	return fmt.Errorf("pypi: checking attestation %d: %w", i, err)
}

// saveAttestations stores an upload's checked attestations before the
// file is published, so a published file never lacks the attestations it
// was judged with. It does not stop when the client goes away: a client
// that disconnects between the stores leaves attestations, never a file
// without them. Attestations whose file is then not published are
// harmless: they are bound to the bytes they sign, which were not
// published, and count only against those bytes' cap (ADR 0034).
func (h *HostedHandler) saveAttestations(ctx context.Context, c coord.Coordinates, checked []*provenance.Checked) error {
	if len(checked) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), attestationSaveTimeout)
	defer cancel()
	for _, chk := range checked {
		if _, err := h.deps.Provenance.Save(ctx, c, chk, provenance.SourcePyPIUpload); err != nil {
			if errors.Is(err, meta.ErrInvalid) {
				// The file holds as many attestations as it may.
				return &hosted.Error{Status: http.StatusUnprocessableEntity, Result: hosted.ResultInvalid, Err: err, Msg: err.Error()}
			}
			return err
		}
	}
	return nil
}

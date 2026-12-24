package sigstore

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"unicode/utf8"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// Cosign's legacy formats (before sigstore bundles, and still what cosign
// v2 writes by default) store a signature or an attestation as one layer
// of an OCI manifest tagged sha256-<hex>.sig or .att: the signed bytes are
// the layer, and the signature, certificate and transparency log entry are
// its annotations. CosignLayer turns such a layer into a bundle this
// package verifies like any other:
//
//   - an attestation layer (a DSSE envelope) becomes a v0.1 sigstore
//     bundle with that envelope, verified by Verify as any DSSE bundle;
//   - a signature layer signs a simple signing payload, which names the
//     image's manifest digest, rather than the manifest itself. It becomes
//     a cosign signature document (CosignSignatureMediaType): the payload
//     and a v0.1 bundle with a message signature over it. ParseBundle reads
//     it as a bundle of KindCosignSignature, which covers the manifest
//     digest the payload names, and Verify checks the signature over the
//     payload and that digest against the artifact's.
//
// The log entry, when the annotations carry one, is the inclusion promise
// cosign kept (a v0.1 bundle needs nothing more); the certificate is the
// leaf alone, since the chain is the trusted root's.

// Cosign layer media types and annotations.
const (
	// CosignSimpleSigningMediaType is a signature layer.
	CosignSimpleSigningMediaType = "application/vnd.dev.cosign.simplesigning.v1+json"
	// DSSEEnvelopeMediaType is an attestation layer.
	DSSEEnvelopeMediaType = "application/vnd.dsse.envelope.v1+json"

	CosignAnnotationSignature   = "dev.cosignproject.cosign/signature"
	CosignAnnotationCertificate = "dev.sigstore.cosign/certificate"
	CosignAnnotationBundle      = "dev.sigstore.cosign/bundle"
)

// CosignSignatureMediaType is the media type of a cosign signature
// document, stowhouse's form of a legacy signature layer: a JSON object of
// the media type, the payload (base64) and the bundle.
const CosignSignatureMediaType = "application/vnd.stowhouse.cosign-signature.v1+json"

// KindCosignSignature is a cosign signature document's kind: a signature
// over a simple signing payload naming an image's manifest digest.
const KindCosignSignature = "cosign_signature"

// cosignSignatureType is the simple signing payload type cosign writes and
// verifies.
const cosignSignatureType = "cosign container image signature"

// v01MediaType is the media type of the bundles CosignLayer makes.
const v01MediaType = "application/vnd.dev.sigstore.bundle+json;version=0.1"

// CosignLayer is one layer of a legacy cosign signature or attestation
// manifest, unverified.
type CosignLayer struct {
	// MediaType is CosignSimpleSigningMediaType or DSSEEnvelopeMediaType.
	MediaType string
	// Data is the layer's bytes.
	Data []byte
	// Annotations are the layer descriptor's annotations.
	Annotations map[string]string
}

// cosignDocument is a cosign signature document.
type cosignDocument struct {
	MediaType string          `json:"mediaType"`
	Payload   []byte          `json:"payload"`
	Bundle    json.RawMessage `json:"bundle"`
}

// Bundle returns the layer as bundle JSON for Verify: a v0.1 bundle for an
// attestation, a cosign signature document for a signature. It checks the
// layer's form (sizes, encodings, a PEM certificate, a log entry that
// decodes) and verifies nothing; the error wraps ErrInvalidBundle.
func (l CosignLayer) Bundle() ([]byte, error) {
	if len(l.Data) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: cosign layer of %d bytes, more than %d", ErrInvalidBundle, len(l.Data), MaxBundleBytes)
	}
	vm, err := l.material()
	if err != nil {
		return nil, err
	}
	b := &protobundle.Bundle{MediaType: v01MediaType, VerificationMaterial: vm}
	switch l.MediaType {
	case CosignSimpleSigningMediaType:
		if _, err := ParseSimpleSigning(l.Data); err != nil {
			return nil, err
		}
		sig, err := base64.StdEncoding.DecodeString(l.Annotations[CosignAnnotationSignature])
		if err != nil || len(sig) == 0 {
			return nil, fmt.Errorf("%w: cosign signature annotation is not base64", ErrInvalidBundle)
		}
		sum := sha256.Sum256(l.Data)
		b.Content = &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: sum[:]},
			Signature:     sig,
		}}
		inner, err := protojson.Marshal(b)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
		}
		// Byte slices and raw JSON always marshal.
		out, _ := json.Marshal(cosignDocument{MediaType: CosignSignatureMediaType, Payload: l.Data, Bundle: inner})
		return out, nil
	case DSSEEnvelopeMediaType:
		env, err := parseEnvelope(l.Data)
		if err != nil {
			return nil, err
		}
		b.Content = &protobundle.Bundle_DsseEnvelope{DsseEnvelope: env}
		out, err := protojson.Marshal(b)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%w: cosign layer media type %q", ErrInvalidBundle, l.MediaType)
}

// material is the layer's verification material: its certificate, or a
// key to be named by a policy, and its log entry when it has one.
func (l CosignLayer) material() (*protobundle.VerificationMaterial, error) {
	vm := &protobundle.VerificationMaterial{}
	if c := l.Annotations[CosignAnnotationCertificate]; c != "" {
		block, _ := pem.Decode([]byte(c))
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: cosign certificate annotation is not a PEM certificate", ErrInvalidBundle)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("%w: cosign certificate: %w", ErrInvalidBundle, err)
		}
		vm.Content = &protobundle.VerificationMaterial_X509CertificateChain{X509CertificateChain: &protocommon.X509CertificateChain{
			Certificates: []*protocommon.X509Certificate{{RawBytes: block.Bytes}},
		}}
	} else {
		vm.Content = &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{}}
	}
	if rb := l.Annotations[CosignAnnotationBundle]; rb != "" {
		entry, err := parseRekorBundle([]byte(rb))
		if err != nil {
			return nil, err
		}
		vm.TlogEntries = []*protorekor.TransparencyLogEntry{entry}
	}
	return vm, nil
}

// rekorBundle is cosign's bundle annotation: a transparency log's signed
// entry timestamp and the entry it signed.
type rekorBundle struct {
	SignedEntryTimestamp []byte `json:"SignedEntryTimestamp"` //nolint:tagliatelle // cosign's names.
	Payload              struct {
		Body           string `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogIndex       int64  `json:"logIndex"`
		LogID          string `json:"logID"` //nolint:tagliatelle // cosign's name.
	} `json:"Payload"` //nolint:tagliatelle // cosign's names.
}

// parseRekorBundle reads cosign's bundle annotation into the log entry of
// a v0.1 bundle: its kind and version are the logged body's own.
func parseRekorBundle(data []byte) (*protorekor.TransparencyLogEntry, error) {
	var rb rekorBundle
	if err := json.Unmarshal(data, &rb); err != nil {
		return nil, fmt.Errorf("%w: cosign bundle annotation: %w", ErrInvalidBundle, err)
	}
	body, err := base64.StdEncoding.DecodeString(rb.Payload.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: cosign bundle annotation: body is not base64", ErrInvalidBundle)
	}
	logID, err := hex.DecodeString(rb.Payload.LogID)
	if err != nil || len(logID) == 0 {
		return nil, fmt.Errorf("%w: cosign bundle annotation: log ID is not hex", ErrInvalidBundle)
	}
	var kv struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := json.Unmarshal(body, &kv); err != nil || kv.APIVersion == "" || kv.Kind == "" {
		return nil, fmt.Errorf("%w: cosign bundle annotation: body is not a log entry", ErrInvalidBundle)
	}
	if len(rb.SignedEntryTimestamp) == 0 {
		return nil, fmt.Errorf("%w: cosign bundle annotation has no signed entry timestamp", ErrInvalidBundle)
	}
	return &protorekor.TransparencyLogEntry{
		LogIndex:          rb.Payload.LogIndex,
		LogId:             &protocommon.LogId{KeyId: logID},
		KindVersion:       &protorekor.KindVersion{Kind: kv.Kind, Version: kv.APIVersion},
		IntegratedTime:    rb.Payload.IntegratedTime,
		InclusionPromise:  &protorekor.InclusionPromise{SignedEntryTimestamp: rb.SignedEntryTimestamp},
		CanonicalizedBody: body,
	}, nil
}

// envelopeJSON is a DSSE envelope as JSON.
type envelopeJSON struct {
	PayloadType string `json:"payloadType"`
	Payload     []byte `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"` //nolint:tagliatelle // The DSSE field name.
		Sig   []byte `json:"sig"`
	} `json:"signatures"`
}

// parseEnvelope reads a DSSE envelope JSON: exactly one signature over an
// in-toto payload, as ParseBundle requires of a DSSE bundle.
func parseEnvelope(data []byte) (*protodsse.Envelope, error) {
	var e envelopeJSON
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("%w: DSSE envelope: %w", ErrInvalidBundle, err)
	}
	switch {
	case e.PayloadType != InTotoPayloadType:
		return nil, fmt.Errorf("%w: DSSE payload type %q, want %q", ErrInvalidBundle, e.PayloadType, InTotoPayloadType)
	case len(e.Signatures) != 1 || len(e.Signatures[0].Sig) == 0:
		return nil, fmt.Errorf("%w: DSSE envelope has %d signatures, want 1", ErrInvalidBundle, len(e.Signatures))
	}
	return &protodsse.Envelope{
		Payload: e.Payload, PayloadType: e.PayloadType,
		Signatures: []*protodsse.Signature{{Sig: e.Signatures[0].Sig, Keyid: e.Signatures[0].KeyID}},
	}, nil
}

// SimpleSigning is what a simple signing payload says.
type SimpleSigning struct {
	// Image is the manifest digest the payload names.
	Image Digest
	// Reference is the image reference it names ("registry/name"), which
	// cosign records but does not bind.
	Reference string
}

// ParseSimpleSigning reads a simple signing payload: valid UTF-8 JSON
// whose critical type is cosign's and whose critical image names a SHA-256
// manifest digest in lowercase hex. The error wraps ErrInvalidBundle.
func ParseSimpleSigning(payload []byte) (SimpleSigning, error) {
	if !utf8.Valid(payload) {
		return SimpleSigning{}, fmt.Errorf("%w: simple signing payload is not UTF-8", ErrInvalidBundle)
	}
	var p struct {
		Critical struct {
			Identity struct {
				DockerReference string `json:"docker-reference"` //nolint:tagliatelle // The payload's names.
			} `json:"identity"`
			Image struct {
				DockerManifestDigest string `json:"docker-manifest-digest"` //nolint:tagliatelle // The payload's names.
			} `json:"image"`
			Type string `json:"type"`
		} `json:"critical"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return SimpleSigning{}, fmt.Errorf("%w: simple signing payload: %w", ErrInvalidBundle, err)
	}
	if p.Critical.Type != cosignSignatureType {
		return SimpleSigning{}, fmt.Errorf("%w: simple signing type %q, want %q", ErrInvalidBundle, p.Critical.Type, cosignSignatureType)
	}
	d, err := ParseDigest(p.Critical.Image.DockerManifestDigest)
	if err != nil || d.Algorithm != "sha256" {
		return SimpleSigning{}, fmt.Errorf("%w: simple signing payload names no sha256 manifest digest", ErrInvalidBundle)
	}
	return SimpleSigning{Image: d, Reference: p.Critical.Identity.DockerReference}, nil
}

// isCosignDocument reports whether data is a JSON object whose mediaType
// is CosignSignatureMediaType, without decoding the rest.
func isCosignDocument(data []byte) bool {
	if !bytes.Contains(data, []byte(CosignSignatureMediaType)) {
		return false
	}
	var probe struct {
		MediaType string `json:"mediaType"`
	}
	return json.Unmarshal(data, &probe) == nil && probe.MediaType == CosignSignatureMediaType
}

// parseCosignDocument parses a cosign signature document: its payload is a
// simple signing payload and its bundle a message signature over the
// payload's SHA-256.
func parseCosignDocument(data []byte) (*Bundle, error) {
	var doc cosignDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: cosign signature: %w", ErrInvalidBundle, err)
	}
	ss, err := ParseSimpleSigning(doc.Payload)
	if err != nil {
		return nil, err
	}
	if isCosignDocument(doc.Bundle) {
		return nil, fmt.Errorf("%w: cosign signature inside a cosign signature", ErrInvalidBundle)
	}
	b, err := ParseBundle(doc.Bundle)
	if err != nil {
		return nil, err
	}
	md := b.b.GetMessageSignature().GetMessageDigest()
	sum := sha256.Sum256(doc.Payload)
	if b.Kind != KindMessageSignature || md.GetAlgorithm() != protocommon.HashAlgorithm_SHA2_256 || !bytes.Equal(md.GetDigest(), sum[:]) {
		return nil, fmt.Errorf("%w: cosign signature's bundle does not sign its payload", ErrInvalidBundle)
	}
	b.MediaType, b.Kind, b.payload, b.image = CosignSignatureMediaType, KindCosignSignature, doc.Payload, ss.Image
	return b, nil
}

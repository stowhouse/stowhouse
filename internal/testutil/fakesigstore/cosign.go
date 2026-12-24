package fakesigstore

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor/pkg/types"
	dsseentry "github.com/sigstore/rekor/pkg/types/dsse"
	"github.com/sigstore/rekor/pkg/types/hashedrekord"
)

// Cosign's legacy signature formats, which it stores as OCI manifests
// tagged sha256-<hex>.sig and .att: one layer per signature, the signed
// bytes as the layer and everything else in its annotations.
const (
	// SimpleSigningMediaType is a signature layer: a simple signing
	// payload naming the image's manifest digest.
	SimpleSigningMediaType = "application/vnd.dev.cosign.simplesigning.v1+json"
	// DSSEMediaType is an attestation layer: a DSSE envelope JSON.
	DSSEMediaType = "application/vnd.dsse.envelope.v1+json"

	AnnotationSignature   = "dev.cosignproject.cosign/signature"
	AnnotationCertificate = "dev.sigstore.cosign/certificate"
	AnnotationChain       = "dev.sigstore.cosign/chain"
	AnnotationBundle      = "dev.sigstore.cosign/bundle"
)

// CosignLayer is one layer of a cosign signature or attestation manifest:
// its media type, its bytes and its annotations.
type CosignLayer struct {
	MediaType   string
	Payload     []byte
	Annotations map[string]string
}

// SimpleSigning returns the simple signing payload cosign signs for the
// image ref ("registry/name") with manifest digest ("sha256:<hex>").
func SimpleSigning(ref, digest string) []byte {
	b, err := json.Marshal(map[string]any{
		"critical": map[string]any{
			"identity": map[string]string{"docker-reference": ref},
			"image":    map[string]string{"docker-manifest-digest": digest},
			"type":     "cosign container image signature",
		},
		"optional": nil,
	})
	if err != nil {
		panic(err) // Strings always marshal.
	}
	return b
}

// rekorBundle is cosign's dev.sigstore.cosign/bundle annotation: the
// transparency log's signed entry timestamp and what it signed.
type rekorBundle struct {
	SignedEntryTimestamp []byte       `json:"SignedEntryTimestamp"` //nolint:tagliatelle // cosign's names.
	Payload              rekorPayload `json:"Payload"`              //nolint:tagliatelle // cosign's names.
}

type rekorPayload struct {
	Body           string `json:"body"`
	IntegratedTime int64  `json:"integratedTime"`
	LogIndex       int64  `json:"logIndex"`
	LogID          string `json:"logID"` //nolint:tagliatelle // cosign's name.
}

// annotations are a keyless signature's annotations: the signature
// (base64; "" for DSSE, whose envelope carries it), the certificate PEM
// and, with a log entry, the bundle.
func annotations(sig string, cert *x509.Certificate, entry *protorekor.TransparencyLogEntry) (map[string]string, error) {
	a := map[string]string{
		AnnotationSignature:   sig,
		AnnotationCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		AnnotationChain:       "",
	}
	if entry != nil {
		b, err := json.Marshal(rekorBundle{
			SignedEntryTimestamp: entry.GetInclusionPromise().GetSignedEntryTimestamp(),
			Payload: rekorPayload{
				Body: base64.StdEncoding.EncodeToString(entry.GetCanonicalizedBody()), IntegratedTime: entry.GetIntegratedTime(),
				LogIndex: entry.GetLogIndex(), LogID: hex.EncodeToString(entry.GetLogId().GetKeyId()),
			},
		})
		if err != nil {
			return nil, err
		}
		a[AnnotationBundle] = string(b)
	}
	return a, nil
}

// CosignSign signs payload (see SimpleSigning) as id, the way cosign sign
// did before sigstore bundles, and returns the signature layer: logged
// unless o.NoTlog (o.Version and o.Timestamp are ignored).
func (s *Sigstore) CosignSign(id Identity, payload []byte, o Options) (CosignLayer, error) {
	at := o.signedAt()
	cert, key, err := s.leaf(id, at, o.NoSCT)
	if err != nil {
		return CosignLayer{}, err
	}
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return CosignLayer{}, err
	}
	var entry *protorekor.TransparencyLogEntry
	if !o.NoTlog {
		props := types.ArtifactProperties{ArtifactHash: hex.EncodeToString(digest[:]), SignatureBytes: sig}
		if entry, err = s.logEntry(hashedrekord.KIND, props, cert, at); err != nil {
			return CosignLayer{}, err
		}
	}
	a, err := annotations(base64.StdEncoding.EncodeToString(sig), cert, entry)
	if err != nil {
		return CosignLayer{}, err
	}
	return CosignLayer{MediaType: SimpleSigningMediaType, Payload: payload, Annotations: a}, nil
}

// CosignAttest signs statement as id, the way cosign attest did before
// sigstore bundles, and returns the attestation layer: a DSSE envelope,
// logged unless o.NoTlog.
func (s *Sigstore) CosignAttest(id Identity, statement []byte, o Options) (CosignLayer, error) {
	at := o.signedAt()
	cert, key, err := s.leaf(id, at, o.NoSCT)
	if err != nil {
		return CosignLayer{}, err
	}
	sig, err := signDigest(key, pae(o.payloadType(), statement))
	if err != nil {
		return CosignLayer{}, err
	}
	env, err := json.Marshal(envelope{
		PayloadType: o.payloadType(), Payload: base64.StdEncoding.EncodeToString(statement),
		Signatures: []signature{{Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		return CosignLayer{}, err
	}
	var entry *protorekor.TransparencyLogEntry
	if !o.NoTlog {
		if entry, err = s.logEntry(dsseentry.KIND, types.ArtifactProperties{ArtifactBytes: env, SignatureBytes: sig}, cert, at); err != nil {
			return CosignLayer{}, err
		}
	}
	a, err := annotations("", cert, entry)
	if err != nil {
		return CosignLayer{}, err
	}
	return CosignLayer{MediaType: DSSEMediaType, Payload: env, Annotations: a}, nil
}

// CosignSign signs payload with the (ECDSA) key, as cosign sign --key
// --tlog-upload=false did before sigstore bundles: a signature layer with
// no certificate and no log entry.
func (k *Key) CosignSign(payload []byte) (CosignLayer, error) {
	key, ok := k.signer.(*ecdsa.PrivateKey)
	if !ok {
		return CosignLayer{}, errors.New("fakesigstore: only an ECDSA key signs a digest")
	}
	digest := sha256.Sum256(payload)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return CosignLayer{}, err
	}
	return CosignLayer{MediaType: SimpleSigningMediaType, Payload: payload, Annotations: map[string]string{
		AnnotationSignature: base64.StdEncoding.EncodeToString(sig),
	}}, nil
}

// CosignAttest signs statement with the key, as cosign attest --key
// --tlog-upload=false did before sigstore bundles: a DSSE envelope layer
// with no certificate and no log entry.
func (k *Key) CosignAttest(statement []byte) (CosignLayer, error) {
	sig, err := k.sign(pae(InTotoPayloadType, statement))
	if err != nil {
		return CosignLayer{}, err
	}
	env, err := json.Marshal(envelope{
		PayloadType: InTotoPayloadType, Payload: base64.StdEncoding.EncodeToString(statement),
		Signatures: []signature{{Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		return CosignLayer{}, fmt.Errorf("fakesigstore: envelope: %w", err)
	}
	return CosignLayer{MediaType: DSSEMediaType, Payload: env, Annotations: map[string]string{AnnotationSignature: ""}}, nil
}

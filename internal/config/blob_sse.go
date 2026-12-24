package config

import "regexp"

// Server-side encryption of the S3 blob store (ADR 0086).

// Types of S3SSE.
const (
	// S3SSETypeS3 encrypts with keys S3 owns and manages (AES256).
	S3SSETypeS3 = "sse-s3"
	// S3SSETypeKMS encrypts with a key of AWS KMS, or of the KMS of an
	// S3-compatible service (aws:kms).
	S3SSETypeKMS = "sse-kms"
	// S3SSETypeDSSE is S3SSETypeKMS with two layers of encryption
	// (aws:kms:dsse).
	S3SSETypeDSSE = "dsse-kms"
)

// S3SSE asks the S3 service to encrypt what stowhouse uploads. The zero
// value asks for nothing: the bucket's default encryption applies.
type S3SSE struct {
	// Type is S3SSETypeS3, S3SSETypeKMS or S3SSETypeDSSE. Required when
	// another field is set.
	Type string `yaml:"type"`
	// KMSKeyID names the key of S3SSETypeKMS and S3SSETypeDSSE, for which it
	// is required: a key ID, a key ARN, an alias ("alias/<name>") or an
	// alias ARN, or the name an S3-compatible service gives its keys. It is
	// not a secret.
	KMSKeyID string `yaml:"kms_key_id"`
	// BucketKey asks for an S3 Bucket Key with S3SSETypeKMS, which saves
	// most requests to KMS. False sends nothing, so the bucket's own
	// setting applies.
	BucketKey bool `yaml:"bucket_key"`
}

// maxKMSKeyID is the length AWS KMS allows a key identifier.
const maxKMSKeyID = 2048

// kmsKeyRE allows what key IDs, aliases and ARNs are made of. The value is
// sent as a header, so whitespace, control and non-ASCII characters are out.
var kmsKeyRE = regexp.MustCompile(`^[A-Za-z0-9:/_.=@+-]+$`)

func (v *validator) s3SSE(p string, s S3SSE) {
	kms := s.Type == S3SSETypeKMS || s.Type == S3SSETypeDSSE
	switch s.Type {
	case S3SSETypeS3, S3SSETypeKMS, S3SSETypeDSSE:
	case "":
		if s != (S3SSE{}) {
			v.add(p+"type", "required with kms_key_id and bucket_key; one of %q, %q or %q", S3SSETypeS3, S3SSETypeKMS, S3SSETypeDSSE)
		}
		return
	default:
		v.add(p+"type", "%q must be one of %q, %q or %q", s.Type, S3SSETypeS3, S3SSETypeKMS, S3SSETypeDSSE)
		return
	}
	switch {
	case !kms && s.KMSKeyID != "":
		v.add(p+"kms_key_id", "is only used with type: %s or %s, but type is %q", S3SSETypeKMS, S3SSETypeDSSE, s.Type)
	case kms && s.KMSKeyID == "":
		v.add(p+"kms_key_id", "required with type: %s; the key AWS manages for S3 is alias/aws/s3", s.Type)
	case kms && (len(s.KMSKeyID) > maxKMSKeyID || !kmsKeyRE.MatchString(s.KMSKeyID)):
		// The value is not repeated: a rejected one may be key material.
		v.add(p+"kms_key_id", "must be a key ID, key ARN or alias: 1 to %d letters, digits and any of :/_.=@+-", maxKMSKeyID)
	}
	if s.BucketKey && s.Type != S3SSETypeKMS {
		v.add(p+"bucket_key", "is only used with type: %s, but type is %q", S3SSETypeKMS, s.Type)
	}
}

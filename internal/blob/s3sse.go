package blob

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
)

// Server-side encryption headers. A request that creates an object
// (PutObject, CreateMultipartUpload) carries them; S3 takes the settings of
// a multipart upload from its creation and refuses the headers on a read.
const (
	headerSSE          = "X-Amz-Server-Side-Encryption"
	headerSSEKMSKeyID  = "X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id"
	headerSSEBucketKey = "X-Amz-Server-Side-Encryption-Bucket-Key-Enabled"
)

// sseAlgorithms are the values of headerSSE.
var sseAlgorithms = map[string]string{
	config.S3SSETypeS3:   "AES256",
	config.S3SSETypeKMS:  "aws:kms",
	config.S3SSETypeDSSE: "aws:kms:dsse",
}

// errNotEncrypted is a success answer to an upload that does not confirm the
// encryption the request asked for.
var errNotEncrypted = errors.New("the service did not apply the encryption storage.blob.s3.sse asks for")

// s3Encryption is what an S3 store asks of the service for each object it
// creates. The zero value asks for nothing.
type s3Encryption struct {
	algorithm string // The value of headerSSE.
	keyID     string
	bucketKey bool
}

// newS3Encryption takes c as config.Validate passed it.
func newS3Encryption(c config.S3SSE) (s3Encryption, error) {
	if c == (config.S3SSE{}) {
		return s3Encryption{}, nil
	}
	alg, ok := sseAlgorithms[c.Type]
	if !ok {
		return s3Encryption{}, fmt.Errorf("blob: s3 server-side encryption: unknown type %q", c.Type)
	}
	return s3Encryption{algorithm: alg, keyID: c.KMSKeyID, bucketKey: c.BucketKey}, nil
}

// objectHeader returns the headers of a request that creates an object.
// They are signed with the rest (sigV4Signer.sign).
func (e s3Encryption) objectHeader() http.Header {
	h := http.Header{"Content-Type": {"application/octet-stream"}}
	if e.algorithm != "" {
		h.Set(headerSSE, e.algorithm)
	}
	if e.keyID != "" {
		h.Set(headerSSEKMSKeyID, e.keyID)
	}
	if e.bucketKey {
		h.Set(headerSSEBucketKey, "true")
	}
	return h
}

// check compares the encryption the service reports in h, its answer to op,
// with what was asked. A service that does not know the headers ignores
// them and answers 200, so its silence is an error. Bucket keys are not
// checked: they change the cost, not the protection. Key IDs stay out of the
// error.
func (e s3Encryption) check(op string, h http.Header) error {
	if e.algorithm == "" {
		return nil
	}
	got := h.Get(headerSSE)
	switch {
	case got == "":
		return fmt.Errorf("s3 %s: %w: asked for %s, and the answer names no encryption", op, errNotEncrypted, e.algorithm)
	case got != e.algorithm:
		return fmt.Errorf("s3 %s: %w: asked for %s, and the answer names %q", op, errNotEncrypted, e.algorithm, sanitizeText(got, 64))
	case e.keyID != "" && !sameKMSKey(e.keyID, h.Get(headerSSEKMSKeyID)):
		return fmt.Errorf("s3 %s: %w: the answer names another KMS key than kms_key_id, or none", op, errNotEncrypted)
	}
	return nil
}

// sameKMSKey reports whether got, the key the service says it used, can be
// the key asked for. S3 answers with the key's ARN whatever form was asked
// for, so only the last part is compared. Which key an alias stands for is
// not known here: any key will do for one.
func sameKMSKey(asked, got string) bool {
	if got == "" {
		return false
	}
	if strings.HasPrefix(asked, "alias/") || strings.Contains(asked, ":alias/") {
		return true
	}
	return lastKeyPart(asked) == lastKeyPart(got)
}

func lastKeyPart(id string) string {
	return id[strings.LastIndexAny(id, "/:")+1:]
}

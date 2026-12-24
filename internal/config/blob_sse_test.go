package config

import (
	"strings"
	"testing"
)

func TestS3SSEValidation(t *testing.T) {
	const (
		id   = "1234abcd-12ab-34cd-56ef-1234567890ab"
		keys = "storage.blob.s3.sse."
	)
	for _, tt := range []struct {
		name string
		sse  S3SSE
		want []string // Keys under storage.blob.s3.sse.
	}{
		{"unset", S3SSE{}, nil},
		{"sse-s3", S3SSE{Type: S3SSETypeS3}, nil},
		{"key ID", S3SSE{Type: S3SSETypeKMS, KMSKeyID: id}, nil},
		{"multi-Region key ID", S3SSE{Type: S3SSETypeKMS, KMSKeyID: "mrk-1234abcd12ab34cd56ef1234567890ab"}, nil},
		{"key ARN and bucket key", S3SSE{Type: S3SSETypeKMS, KMSKeyID: "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/" + id, BucketKey: true}, nil},
		{"alias", S3SSE{Type: S3SSETypeKMS, KMSKeyID: "alias/aws/s3"}, nil},
		{"key name of another service", S3SSE{Type: S3SSETypeKMS, KMSKeyID: "stow_key.1"}, nil},
		{"dsse-kms", S3SSE{Type: S3SSETypeDSSE, KMSKeyID: id}, nil},

		{"key without a type", S3SSE{KMSKeyID: id}, []string{"type"}},
		{"bucket key without a type", S3SSE{BucketKey: true}, []string{"type"}},
		{"header value as type", S3SSE{Type: "aws:kms", KMSKeyID: id}, []string{"type"}},
		{"sse-c", S3SSE{Type: "sse-c"}, []string{"type"}},
		{"sse-s3 with a key", S3SSE{Type: S3SSETypeS3, KMSKeyID: id}, []string{"kms_key_id"}},
		{"sse-s3 with a bucket key", S3SSE{Type: S3SSETypeS3, BucketKey: true}, []string{"bucket_key"}},
		{"sse-kms without a key", S3SSE{Type: S3SSETypeKMS}, []string{"kms_key_id"}},
		{"dsse-kms without a key, with a bucket key", S3SSE{Type: S3SSETypeDSSE, BucketKey: true}, []string{"kms_key_id", "bucket_key"}},
		{"header injection", S3SSE{Type: S3SSETypeKMS, KMSKeyID: id + "\r\nX-Amz-Acl: public-read"}, []string{"kms_key_id"}},
		{"trailing newline", S3SSE{Type: S3SSETypeKMS, KMSKeyID: id + "\n"}, []string{"kms_key_id"}},
		{"space", S3SSE{Type: S3SSETypeKMS, KMSKeyID: "my key"}, []string{"kms_key_id"}},
		{"not ASCII", S3SSE{Type: S3SSETypeKMS, KMSKeyID: "clé"}, []string{"kms_key_id"}},
		{"too long", S3SSE{Type: S3SSETypeKMS, KMSKeyID: strings.Repeat("k", 2049)}, []string{"kms_key_id"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s3 := validS3()
			s3.SSE = tt.sse
			v := &validator{}
			v.storage(&Storage{Blob: Blob{Type: BlobS3, S3: s3}, Metadata: Metadata{Type: MetadataPostgres, Postgres: &PostgresMetadata{
				DSNEnv: "DSN", MaxConns: 2, ConnMaxLifetime: Duration(1), Schema: "public",
			}}})
			if len(v.errs) != len(tt.want) {
				t.Fatalf("errors = %v, want keys %v", v.errs, tt.want)
			}
			for i, k := range tt.want {
				msg := v.errs[i].Error()
				if !strings.Contains(msg, keys+k) {
					t.Errorf("error %q is not about %s", msg, keys+k)
				}
				if tt.sse.KMSKeyID != "" && strings.Contains(msg, tt.sse.KMSKeyID) {
					t.Errorf("error %q repeats the key ID", msg)
				}
			}
		})
	}
}

// TestS3SSEParse reads the block from a file.
func TestS3SSEParse(t *testing.T) {
	c := mustParse(t, strings.Replace(minimal, "blob: {type: fs, fs: {path: /data/blobs}}",
		"blob: {type: s3, s3: {region: r, bucket: blobs, sse: {type: sse-kms, kms_key_id: alias/stowhouse, bucket_key: true}}}", 1))
	if got, want := c.Storage.Blob.S3.SSE, (S3SSE{Type: S3SSETypeKMS, KMSKeyID: "alias/stowhouse", BucketKey: true}); got != want {
		t.Errorf("sse = %+v, want %+v", got, want)
	}
}

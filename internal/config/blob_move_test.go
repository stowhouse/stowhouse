package config

import (
	"slices"
	"strings"
	"testing"
)

const moveToS3 = `
  blob: {type: fs, fs: {path: /data/blobs}}
  blob_move:
    to: {type: s3, s3: {region: us-east-1, bucket: blobs}}
`

func parseMove(t *testing.T, storage string) *Config {
	t.Helper()
	return mustParse(t, strings.Replace(minimal, "\n  blob: {type: fs, fs: {path: /data/blobs}}\n", storage, 1))
}

func TestBlobMoveDefaults(t *testing.T) {
	cfg := parseMove(t, moveToS3)
	s := cfg.Storage.BlobMove.To.S3
	if s.Credentials != S3CredentialsEnv || s.AccessKeyIDEnv != "AWS_ACCESS_KEY_ID" {
		t.Errorf("the second store has no defaults: %+v", s)
	}
	got := cfg.Storage.Blobs()
	if len(got) != 2 || got[0].Setting != BlobSetting || got[1].Setting != BlobMoveToSetting || got[1].S3 != s {
		t.Errorf("Blobs = %+v", got)
	}
	if want := (BlobStoreUse{Location: "fs /data/blobs", Both: true}); cfg.Storage.Metadata.BlobStore != want {
		t.Errorf("use = %+v, want %+v", cfg.Storage.Metadata.BlobStore, want)
	}
	one := mustParse(t, minimal)
	if want := (BlobStoreUse{Location: "fs /data/blobs"}); one.Storage.Metadata.BlobStore != want || len(one.Storage.Blobs()) != 1 {
		t.Errorf("without a move: %+v", one.Storage)
	}
	// After the switch the same two places have the same names.
	after := parseMove(t, `
  blob: {type: s3, s3: {region: us-east-1, bucket: blobs}}
  blob_move: {from: {type: fs, fs: {path: /data/blobs/}}}
`)
	b := after.Storage.Blobs()
	if b[0].Location() != got[1].Location() || b[1].Location() != got[0].Location() || b[1].Setting != BlobMoveFromSetting {
		t.Errorf("locations %q, %q before and %q, %q after", got[0].Location(), got[1].Location(), b[0].Location(), b[1].Location())
	}
}

func TestBlobMoveValidation(t *testing.T) {
	s3 := func() *Blob { return &Blob{Type: BlobS3, S3: validS3()} }
	for _, tt := range []struct {
		name string
		move *BlobMove
		want []string
	}{
		{"none", nil, nil},
		{"to", &BlobMove{To: s3()}, nil},
		{"from", &BlobMove{From: s3()}, nil},
		{"another directory", &BlobMove{To: &Blob{Type: BlobFS, FS: &FSBlob{Path: "/new"}}}, nil},
		{"empty", &BlobMove{}, []string{"storage.blob_move"}},
		{"both", &BlobMove{To: s3(), From: s3()}, []string{"storage.blob_move"}},
		{"same place", &BlobMove{To: &Blob{Type: BlobFS, FS: &FSBlob{Path: "/data/blobs/"}}}, []string{"storage.blob_move"}},
		{"bad block", &BlobMove{From: &Blob{Type: BlobS3, S3: &S3Blob{Credentials: S3CredentialsEnv}}}, []string{"storage.blob_move.from.s3."}},
		{"no type", &BlobMove{To: &Blob{}}, []string{"storage.blob_move.to.type"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParse(t, minimal)
			cfg.Storage.BlobMove = tt.move
			err := cfg.Validate()
			if (err != nil) != (tt.want != nil) {
				t.Fatalf("Validate = %v", err)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Validate = %v, want it to name %s", err, w)
				}
			}
			if err != nil && slices.Contains(strings.Fields(err.Error()), "storage.blob.s3") {
				t.Errorf("the error names storage.blob: %v", err)
			}
		})
	}
}

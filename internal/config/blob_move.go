package config

import (
	"cmp"
	"path/filepath"
	"strings"
)

// Moving the blobs from one store to another (ADR 0121).

// BlobMove names the second blob store of a move. Exactly one of the two is
// set. Reads that find nothing in storage.blob go to it; writes never do.
type BlobMove struct {
	// To is the store the blobs move to: before the switch, while
	// storage.blob is still the old one.
	To *Blob `yaml:"to"`
	// From is the store the blobs move from: after the switch, when
	// storage.blob is the new one.
	From *Blob `yaml:"from"`
}

// Other returns the store of the move that is not storage.blob, or nil.
func (m *BlobMove) Other() *Blob {
	if m == nil {
		return nil
	}
	return cmp.Or(m.To, m.From)
}

// Settings of the blob stores, as errors name them.
const (
	BlobSetting         = "storage.blob"
	BlobMoveToSetting   = "storage.blob_move.to"
	BlobMoveFromSetting = "storage.blob_move.from"
)

// BlobSettingOf is a blob store block and where the file has it.
type BlobSettingOf struct {
	Setting string
	*Blob
}

// Blobs returns the blob store blocks that are set, storage.blob first.
func (s *Storage) Blobs() []BlobSettingOf {
	out := []BlobSettingOf{{BlobSetting, &s.Blob}}
	if m := s.BlobMove; m != nil {
		if m.To != nil {
			out = append(out, BlobSettingOf{BlobMoveToSetting, m.To})
		}
		if m.From != nil {
			out = append(out, BlobSettingOf{BlobMoveFromSetting, m.From})
		}
	}
	return out
}

// Location says where the blobs of b are, in a form that is the same for
// two blocks that name the same place. It has no secret.
func (b Blob) Location() string {
	at := func(kind, endpoint, bucket, prefix string) string {
		return kind + " " + strings.TrimSuffix(endpoint, "/") + "/" + bucket + "/" + prefix
	}
	switch {
	case b.Type == BlobFS && b.FS != nil:
		return "fs " + filepath.Clean(b.FS.Path)
	case b.Type == BlobS3 && b.S3 != nil:
		return at(BlobS3, cmp.Or(b.S3.Endpoint, "https://s3."+b.S3.Region+".amazonaws.com"), b.S3.Bucket, b.S3.Prefix)
	case b.Type == BlobAzure && b.Azure != nil:
		return at(BlobAzure, b.Azure.EndpointURL(), b.Azure.Container, b.Azure.Prefix)
	case b.Type == BlobGCS && b.GCS != nil:
		return at(BlobGCS, cmp.Or(b.GCS.Endpoint, DefaultGCSEndpoint), b.GCS.Bucket, b.GCS.Prefix)
	}
	return b.Type
}

// BlobStoreUse says how a process uses the blob stores.
type BlobStoreUse struct {
	// Location is the Blob.Location of storage.blob, which it writes to.
	Location string
	// Both reports that it also reads the other store of a move.
	Both bool
}

func (s *Storage) blobStoreUse() BlobStoreUse {
	return BlobStoreUse{Location: s.Blob.Location(), Both: s.BlobMove.Other() != nil}
}

func (v *validator) blobMove(s *Storage) {
	m := s.BlobMove
	if m == nil {
		return
	}
	switch other := m.Other(); {
	case other == nil:
		v.add("storage.blob_move", "needs to (before the switch) or from (after it); leave the block out when no move is in progress")
	case m.To != nil && m.From != nil:
		v.add("storage.blob_move", "takes to or from, not both: a move is between storage.blob and one other store")
	case other.Location() == s.Blob.Location():
		v.add("storage.blob_move", "names the same place as storage.blob (%s)", other.Location())
	}
}

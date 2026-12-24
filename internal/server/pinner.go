package server

import (
	"context"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// StorePinner is the blob store's pinner backed by the metadata store's
// pin transaction (ADR 0038 TP), with pins living ttl. The CLI wires it
// too, for the blob store it opens.
func StorePinner(ms meta.BlobGC, ttl time.Duration) blob.Pinner {
	return blob.PinnerFunc(func(ctx context.Context, d blob.Digest) (blob.PinID, bool, error) {
		return ms.PinBlob(ctx, d, ttl)
	})
}

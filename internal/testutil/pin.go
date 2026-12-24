package testutil

import (
	"context"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Pinner is the part of meta.BlobGC the helpers below need.
type Pinner interface {
	PinBlob(ctx context.Context, d blob.Digest, ttl time.Duration) (blob.PinID, bool, error)
}

// TestPinTTL is how long the pins of the helpers below live.
const TestPinTTL = 24 * time.Hour

// PinnedFS returns an FS blob store in a fresh temporary directory whose
// Puts pin through store, as the server wires them (ADR 0038), so writes
// that reference what it stores pass the metadata store's blob guard.
func PinnedFS(tb testing.TB, store Pinner) *blob.FS {
	tb.Helper()
	fs, err := blob.NewFS(tb.Context(), tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	Pin(fs, store)
	return fs
}

// Pin wires store's pin transaction into bs, as the server does.
func Pin(bs blob.PinnerSetter, store Pinner) {
	bs.SetPinner(blob.PinnerFunc(func(ctx context.Context, d blob.Digest) (blob.PinID, bool, error) {
		return store.PinBlob(ctx, d, TestPinTTL)
	}))
}

// PinFiles pins each file's digest in store and sets its Pin, for a test
// seeding hosted content with digests it never stored.
func PinFiles(tb testing.TB, store Pinner, files []meta.HostedFile) {
	tb.Helper()
	for i := range files {
		files[i].Pin = PinBlob(tb, store, files[i].Digest)
	}
}

// PinBlob pins d in store and returns the pin, for a test that writes a
// reference to a digest it never stored through a pinned blob store.
func PinBlob(tb testing.TB, store Pinner, d blob.Digest) blob.PinID {
	tb.Helper()
	pin, _, err := store.PinBlob(tb.Context(), d, TestPinTTL)
	if err != nil {
		tb.Fatalf("pin %s: %v", d, err)
	}
	return pin
}

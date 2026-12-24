// Package blobmove moves the blobs of an installation from one blob store to
// another while it serves (ADR 0121).
//
// Open opens the blob store or, during a move, the pair of stores, and
// refuses a configuration with which blobs would not be found. Mover copies
// what the new store does not have and says when the old one is no longer
// needed.
package blobmove

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var (
	// ErrIncomplete says that storage.blob alone may lack blobs of the installation.
	ErrIncomplete = errors.New("the blob store does not have all blobs of this installation")
	// ErrReaders says that a running process would not find what this one writes.
	ErrReaders = errors.New("a stowhouse process that reads only the other blob store is running")
	// ErrWriters says that a running process writes where this one does not
	// read.
	ErrWriters = errors.New("a stowhouse process that writes to the other blob store of a move is running")
	// ErrStores says that the two stores cannot take part in a move together.
	ErrStores = errors.New("the blobs cannot move between these stores")
)

// runbook is where errors send the operator.
const runbook = `see "Moving the blobs to another store" in docs/operations.md`

// Store is what a move needs of the metadata store.
type Store interface {
	meta.BlobGC
	meta.BlobStoreSessions
	meta.Locker
	BlobReferrers(ctx context.Context, d blob.Digest, limit int) (refs []meta.BlobReferrer, more bool, err error)
}

// Options say what to open.
type Options struct {
	Storage *config.Storage
	Meta    Store
	// OpenBlobs opens one store; nil is blob.New.
	OpenBlobs func(context.Context, config.Blob) (blob.Store, error)
	// Probe, when set, is a blob every store that was ever used has. Open
	// warns when it is missing from a store the database has blobs in.
	Probe blob.Digest
	// Log receives warnings; nil discards.
	Log *slog.Logger
}

// Open opens storage.blob or, with storage.blob_move, a *blob.Dual. Every
// process that opens the blob store opens it here: the checks protect a
// command run with an old configuration as they do a replica.
func Open(ctx context.Context, o Options) (_ blob.Store, err error) {
	if o.OpenBlobs == nil {
		o.OpenBlobs = blob.New
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	first, err := o.OpenBlobs(ctx, o.Storage.Blob)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = first.Close()
		}
	}()
	if o.Storage.BlobMove.Other() == nil {
		if err := o.checkSingle(ctx, first); err != nil {
			return nil, err
		}
		return first, nil
	}
	other := o.Storage.Blobs()[1]
	second, err := o.OpenBlobs(ctx, *other.Blob)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", other.Setting, err)
	}
	defer func() {
		if err != nil {
			_ = second.Close()
		}
	}()
	a, okA := first.(blob.FullStore)
	b, okB := second.(blob.FullStore)
	if !okA || !okB {
		return nil, fmt.Errorf("%w: one of them cannot list its blobs or hold a marker", ErrStores)
	}
	if err := o.checkPair(ctx, a, b); err != nil {
		return nil, err
	}
	o.Log.LogAttrs(ctx, slog.LevelWarn, "blob move: two blob stores are in use; "+runbook,
		slog.String("writes_to", o.Storage.Blob.Location()), slog.String(other.Setting, other.Location()))
	return blob.NewDual(a, b), nil
}

// State of a store in a move marker.
const (
	// incomplete: blobs of the installation may be missing from the store.
	incomplete = "incomplete"
	// complete: a check found every blob in it, and nothing wrote elsewhere.
	complete = "complete"
)

// marker is what a store says about itself during and after a move.
type marker struct {
	InstallID string `json:"install_id"`
	State     string `json:"state"`
	// Other is the Location of the other store of the move.
	Other string `json:"other"`
	// ID is new for each write, so that two markers are equal only when
	// they are one.
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

// readMarker returns the zero marker when s has none.
func readMarker(ctx context.Context, s blob.MoveMarkerStore) (marker, error) {
	b, err := s.ReadMoveMarker(ctx)
	// Without the right to list, a missing object is a 403; one that is
	// there can be read, since blobs can.
	if errors.Is(err, blob.ErrNotFound) || blob.IsForbidden(err) {
		return marker{}, nil
	}
	if err != nil {
		return marker{}, fmt.Errorf("reading the move marker: %w", err)
	}
	var m marker
	if json.Unmarshal(b, &m) == nil && (m.State == incomplete || m.State == complete) {
		return m, nil
	}
	// Whatever it was, it does not say complete.
	return marker{State: incomplete, Other: "unknown: the marker is not readable"}, nil
}

func writeMarker(ctx context.Context, s blob.MoveMarkerStore, m marker) error {
	m.ID, m.At = rand.Text(), time.Now().UTC().Truncate(time.Second)
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := s.WriteMoveMarker(ctx, b); err != nil {
		return fmt.Errorf("writing the move marker: %w", err)
	}
	return nil
}

// checkSingle refuses a store that a move left incomplete: a new store
// before the copy is complete, or the old one after the switch.
func (o Options) checkSingle(ctx context.Context, s blob.Store) error {
	ms, ok := s.(blob.MoveMarkerStore)
	if !ok {
		return nil
	}
	m, err := readMarker(ctx, ms)
	if err != nil {
		return err
	}
	if m.State == incomplete {
		return fmt.Errorf("%w: %s took part in a move that is not finished; name the other store (%s) in storage.blob_move, and %s",
			ErrIncomplete, o.Storage.Blob.Location(), m.Other, runbook)
	}
	sessions, err := o.Meta.BlobStoreSessions(ctx)
	if err != nil {
		return err
	}
	for _, x := range sessions {
		// One with a single store too may only spell this one differently.
		if x.Both && x.Store != meta.BlobStoreID(o.Storage.Blob.Location()) {
			return fmt.Errorf("%w (%s): this one would not find its blobs; %s", ErrWriters, x.Application, runbook)
		}
	}
	if o.Probe.IsZero() {
		return nil
	}
	if _, err := s.Stat(ctx, o.Probe); !errors.Is(err, blob.ErrNotFound) {
		return nil // Used before, or the caller will meet the error itself.
	}
	refs, err := o.Meta.ListReferencedDigests(ctx, blob.Digest{}, 1)
	if err != nil {
		return err
	}
	if len(refs) > 0 {
		// Not refused: it is also how an installation that lost its store
		// starts again.
		o.Log.LogAttrs(ctx, slog.LevelError, "the database has blobs, and this blob store was never used: downloads of hosted content will fail; "+
			"to move blobs, "+runbook, slog.String("store", o.Storage.Blob.Location()))
	}
	return nil
}

// checkPair checks the two stores of a move and marks them. From here on
// this process writes to first alone, so second is incomplete.
func (o Options) checkPair(ctx context.Context, first, second blob.FullStore) error {
	blobs := o.Storage.Blobs()
	at, other := blobs[0].Location(), blobs[1].Location()
	sessions, err := o.Meta.BlobStoreSessions(ctx)
	if err != nil {
		return err
	}
	for _, s := range sessions {
		if s.Store != "" && !s.Both && s.Store != meta.BlobStoreID(at) {
			return fmt.Errorf("%w (%s): it would not find what this one writes to %s; first give every replica storage.blob_move.to, then switch; %s",
				ErrReaders, s.Application, at, runbook)
		}
	}
	st, err := o.Meta.GCState(ctx)
	if err != nil {
		return err
	}
	target, targetAt := first, at
	if o.Storage.BlobMove.To != nil {
		target, targetAt = second, other
	}
	if err := checkOwner(ctx, target, targetAt, st.InstallID); err != nil {
		return err
	}
	for _, s := range []struct {
		blob.FullStore
		at string
	}{{first, at}, {second, other}} {
		// A read goes on to the other store only after a clear "not there".
		absent := blob.Sum([]byte(rand.Text()))
		if _, err := s.Stat(ctx, absent); !errors.Is(err, blob.ErrNotFound) {
			return fmt.Errorf("%w: %s does not say that a missing blob is missing (on S3 and Google Cloud Storage that needs the right to list the bucket): %w", ErrStores, s.at, err)
		}
	}
	was, err := readMarker(ctx, second)
	if err != nil {
		return fmt.Errorf("%s: %w", other, err)
	}
	if err := writeMarker(ctx, second, marker{InstallID: st.InstallID, State: incomplete, Other: at}); err != nil {
		return fmt.Errorf("%s: %w", other, err)
	}
	wrote, err := readMarker(ctx, second)
	if err != nil {
		return fmt.Errorf("%s: %w", other, err)
	}
	m, err := readMarker(ctx, first)
	if err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if m.ID != "" && m.ID == wrote.ID {
		if was.State == "" {
			was = marker{InstallID: st.InstallID, State: complete, Other: at}
		}
		return errors.Join(fmt.Errorf("%w: %s and %s are the same store", ErrStores, at, other), writeMarker(ctx, second, was))
	}
	if m.State == "" && target == first {
		if err := writeMarker(ctx, first, marker{InstallID: st.InstallID, State: incomplete, Other: other}); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
	}
	return nil
}

// checkOwner refuses to move blobs into the store of another installation,
// whose garbage collection would delete them.
func checkOwner(ctx context.Context, s blob.FullStore, at, install string) error {
	m, err := readMarker(ctx, s)
	if err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	owner := m.InstallID
	b, err := s.ReadMarker(ctx)
	switch {
	case errors.Is(err, blob.ErrNotFound) || blob.IsForbidden(err):
	case err != nil:
		return fmt.Errorf("%s: %w", at, err)
	default:
		var gc marker // The collector's marker has the same install_id.
		if err := json.Unmarshal(b, &gc); err != nil {
			return fmt.Errorf("%w: the garbage collection marker of %s is not readable: %w", ErrStores, at, err)
		}
		owner = gc.InstallID
	}
	if owner != "" && owner != install {
		return fmt.Errorf("%w: %s belongs to another installation (%s)", ErrStores, at, owner)
	}
	return nil
}

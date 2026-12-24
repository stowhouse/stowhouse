package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// staleSpoolAge is how old a spool file must be for the startup sweep to
// remove it: far longer than any upload, so a file another live replica
// sharing the directory is still writing is never touched.
const staleSpoolAge = 24 * time.Hour

// sweepSpool removes regular files in dir (os.TempDir() when empty) whose
// name starts with prefix and that were last modified before
// olderThan: spool files a crashed Put left behind. Files of other programs
// are never touched.
func sweepSpool(store, dir, prefix string, olderThan time.Time) error {
	if dir == "" {
		dir = os.TempDir()
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("blob: %s: list spool directory: %w", store, err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.ModTime().After(olderThan) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("blob: %s: remove stale spool file: %w", store, err)
		}
	}
	return nil
}

// spoolPut is the Put of a remote store. The object's key is its digest,
// known only once all bytes have been read, so the content is written to a
// local file while it is hashed and uploaded from there.
type spoolPut struct {
	// tempDir holds the spool file, whose name starts with prefix, so that
	// sweepSpool removes only stowhouse's own files from a shared one.
	tempDir, prefix string
	pinner          Pinner
	stat            statFunc
	// unknown reports that stat's error does not say whether the blob is
	// stored; the content is then uploaded, which is idempotent.
	unknown func(error) bool
	// tee, when set, is also written the content as it is hashed.
	tee io.Writer
	// upload stores f, whose content is info, under info.Digest.
	upload func(ctx context.Context, f *os.File, info Info) error
}

func (p spoolPut) put(ctx context.Context, r io.Reader, expect Digest) (Info, error) {
	f, err := os.CreateTemp(p.tempDir, p.prefix+"*.tmp")
	if err != nil {
		return Info{}, fmt.Errorf("blob: put: create spool file: %w", err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	var w io.Writer = f
	if p.tee != nil {
		w = io.MultiWriter(f, p.tee)
	}
	info, err := copyHashed(ctx, w, r)
	if err != nil {
		return Info{}, fmt.Errorf("blob: put: %w", err)
	}
	if err := checkExpect(expect, info.Digest); err != nil {
		return Info{}, fmt.Errorf("blob: put: %w", err)
	}
	// A rewrite replaces an object that may be corrupt: its presence is
	// no reason to skip the upload.
	force := Rewrite(ctx)
	if p.pinner != nil {
		var pinForce bool
		info.Pin, pinForce, err = p.pinner.PinBlob(ctx, info.Digest)
		if err != nil {
			return Info{}, fmt.Errorf("blob: put %s: pin: %w", info.Digest, err)
		}
		force = force || pinForce
	}
	if !force {
		stored, err := p.stat(ctx, info.Digest)
		switch {
		case errors.Is(err, ErrNotFound), err != nil && p.unknown(err):
		case err != nil:
			return Info{}, err
		case stored.Size == info.Size:
			return info, nil
		default:
			// The object is not the size of the content that was just
			// hashed to its key, so it is damaged (truncated, say): the
			// upload replaces it. An object damaged without a change of
			// size is not told from a sound one here; WithRewrite
			// replaces that one.
		}
	}
	if err := p.upload(ctx, f, info); err != nil {
		return Info{}, fmt.Errorf("blob: put %s: %w", info.Digest, err)
	}
	return info, nil
}

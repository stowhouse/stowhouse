package blob

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Layout of an FS store directory:
//
//	<root>/sha256/<first two hex digits>/<64 hex digits>   blobs
//	<root>/tmp/<random>.tmp                                 Puts and marker writes in progress
//	<root>/gc-owner                                         GC ownership marker
//	<root>/blob-move                                        state of a move (ADR 0121)
//
// Sharding on the first byte keeps directories to about 1/256 of the blob
// count. Temporary files live under the same root so the final rename is on
// one filesystem and therefore atomic.
const (
	fsBlobDir = Algorithm
	fsTempDir = "tmp"
	// fsMarker is the MarkerStore object, outside the blob layout.
	fsMarker = "gc-owner"
	// fsMoveMarker is the MoveMarkerStore object, beside it.
	fsMoveMarker = "blob-move"
	// fsStaleTemp is the age after which NewFS removes leftover temporary
	// files, which only a crash or kill during Put leaves behind. It is long
	// enough that a Put still streaming on another node sharing the
	// directory is not disturbed.
	fsStaleTemp = 24 * time.Hour
)

// FS is a Store on a local (or shared) filesystem directory.
//
// All file access goes through an os.Root, so no path it builds can resolve
// outside the directory even through symlinks. Blobs are written to a
// temporary file, synced, and renamed into place, so a reader sees either no
// blob or the complete one.
type FS struct {
	root   *os.Root
	pinner Pinner
	// shardsSynced holds the shard directories (root-relative paths) whose
	// entry in sha256/ this process has synced.
	shardsSynced sync.Map
	// syncDir replaces the directory sync in tests; nil means a real one.
	syncDir func(dir string) error
}

var (
	_ Store       = (*FS)(nil)
	_ Lister      = (*FS)(nil)
	_ MarkerStore = (*FS)(nil)

	_ MoveMarkerStore = (*FS)(nil)
	_ PinnerSetter    = (*FS)(nil)
	_ RangeGetter     = (*FS)(nil)
)

// SetPinner makes every later Put pin its digest through p before the blob
// becomes visible, and return the pin in Info.Pin. Call it once, before the
// store is used: it is not safe concurrently with Put.
func (s *FS) SetPinner(p Pinner) { s.pinner = p }

// NewFS opens (creating if needed) an FS store rooted at dir and removes
// temporary files older than a day left behind by interrupted Puts.
func NewFS(ctx context.Context, dir string) (*FS, error) {
	if dir == "" {
		return nil, errors.New("blob: fs store needs a directory")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("blob: create fs store directory: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("blob: open fs store directory: %w", err)
	}
	s := &FS{root: root}
	for _, d := range []string{fsBlobDir, fsTempDir} {
		if err := root.MkdirAll(d, 0o750); err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("blob: create %s: %w", d, err)
		}
	}
	if err := s.sweepTemp(ctx, time.Now().Add(-fsStaleTemp)); err != nil {
		_ = root.Close()
		return nil, err
	}
	return s, nil
}

func (s *FS) sweepTemp(ctx context.Context, olderThan time.Time) error {
	entries, err := fs.ReadDir(s.root.FS(), fsTempDir)
	if err != nil {
		return fmt.Errorf("blob: list %s: %w", fsTempDir, err)
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.ModTime().After(olderThan) {
			continue
		}
		if err := s.root.Remove(path.Join(fsTempDir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("blob: remove stale temporary file: %w", err)
		}
	}
	return nil
}

// blobPath returns the root-relative path of d. d must be non-zero.
func blobPath(d Digest) string {
	h := d.Hex()
	return path.Join(fsBlobDir, h[:2], h)
}

// Put implements Store. With a Pinner, the digest is pinned after the
// content is hashed, checked and synced, and before the rename makes it
// visible; a failed pin stores nothing.
func (s *FS) Put(ctx context.Context, r io.Reader, expect Digest) (Info, error) {
	tmp, f, err := s.createTemp()
	if err != nil {
		return Info{}, fmt.Errorf("blob: put: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = s.root.Remove(tmp)
		}
	}()

	info, err := copyHashed(ctx, f, r)
	if err != nil {
		return Info{}, fmt.Errorf("blob: put: %w", err)
	}
	if err := checkExpect(expect, info.Digest); err != nil {
		return Info{}, fmt.Errorf("blob: put: %w", err)
	}
	if err := f.Sync(); err != nil {
		return Info{}, fmt.Errorf("blob: put: sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return Info{}, fmt.Errorf("blob: put: close: %w", err)
	}
	if s.pinner != nil {
		// force needs no handling: the rename below always happens.
		pin, _, err := s.pinner.PinBlob(ctx, info.Digest)
		if err != nil {
			return Info{}, fmt.Errorf("blob: put %s: pin: %w", info.Digest, err)
		}
		info.Pin = pin
	}

	// Rename even if the blob already exists: the replacement has identical,
	// just-verified content, and it repairs a copy corrupted on disk.
	final := blobPath(info.Digest)
	dir := path.Dir(final)
	if err := s.root.MkdirAll(dir, 0o750); err != nil {
		return Info{}, fmt.Errorf("blob: put: %w", err)
	}
	if err := s.root.Rename(tmp, final); err != nil {
		return Info{}, fmt.Errorf("blob: put: %w", err)
	}
	committed = true
	// Make the rename durable before Put reports success, so the caller does
	// not publish metadata for a blob a power loss could still take back. A
	// failure leaves the blob complete and visible but not known durable: Put
	// returns the error, and a retry renames identical content over it and
	// syncs again.
	if err := s.syncDirs(dir); err != nil {
		return Info{}, fmt.Errorf("blob: put %s: %w", info.Digest, err)
	}
	return info, nil
}

// syncDirs makes the rename into the shard directory dir durable. The first
// Put into a shard in this process also syncs the sha256 directory that holds
// the shard's entry: the shard may have been created just now, or by a run
// that died before syncing it. The shard is remembered only once that sync has
// succeeded, so a failed one is retried by the next Put.
func (s *FS) syncDirs(dir string) error {
	if err := s.sync(dir); err != nil {
		return err
	}
	if _, ok := s.shardsSynced.Load(dir); ok {
		return nil
	}
	if err := s.sync(fsBlobDir); err != nil {
		return err
	}
	s.shardsSynced.Store(dir, struct{}{})
	return nil
}

// sync flushes the directory dir to stable storage. A filesystem that cannot
// sync directories (EINVAL, ENOTSUP, ENOSYS) has no stronger guarantee to
// give, so that is not an error; every other failure is.
func (s *FS) sync(dir string) error {
	if s.syncDir != nil {
		return s.syncDir(dir)
	}
	d, err := s.root.Open(dir)
	if err != nil {
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil && !syncUnsupported(err) {
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}
	return nil
}

// syncUnsupported reports whether err says the filesystem cannot sync a
// directory at all.
func syncUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.ENOSYS)
}

// createTemp creates a new, empty temporary file under the temp directory.
// os.CreateTemp has no os.Root counterpart, so the name is random and the
// file is created with O_EXCL.
func (s *FS) createTemp() (string, *os.File, error) {
	for range 10 {
		name := path.Join(fsTempDir, rand.Text()+".tmp")
		f, err := s.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return name, f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", nil, fmt.Errorf("create temporary file: %w", err)
		}
	}
	return "", nil, errors.New("could not create a unique temporary file")
}

// Get implements Store.
func (s *FS) Get(ctx context.Context, d Digest) (io.ReadCloser, Info, error) {
	if err := checkDigest(d); err != nil {
		return nil, Info{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, Info{}, err
	}
	f, err := s.root.Open(blobPath(d))
	if err != nil {
		return nil, Info{}, s.notFound("get", d, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, Info{}, fmt.Errorf("blob: get %s: %w", d, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, Info{}, fmt.Errorf("blob: get %s: not a regular file", d)
	}
	return newVerifyingReader(f, d, fi.Size()), Info{Digest: d, Size: fi.Size()}, nil
}

// GetRange implements RangeGetter by reading the file from offset.
func (s *FS) GetRange(ctx context.Context, d Digest, offset, length int64) (io.ReadCloser, Info, error) {
	if err := checkDigest(d); err != nil {
		return nil, Info{}, err
	}
	if err := checkRange(d, offset, length, -1); err != nil {
		return nil, Info{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, Info{}, err
	}
	f, err := s.root.Open(blobPath(d))
	if err != nil {
		return nil, Info{}, s.notFound("get range of", d, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, Info{}, fmt.Errorf("blob: get range of %s: %w", d, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, Info{}, fmt.Errorf("blob: get range of %s: not a regular file", d)
	}
	if err := checkRange(d, offset, length, fi.Size()); err != nil {
		_ = f.Close()
		return nil, Info{}, err
	}
	return &exactReader{r: io.NewSectionReader(f, offset, length), c: f, n: length}, Info{Digest: d, Size: fi.Size()}, nil
}

// Stat implements Store.
func (s *FS) Stat(ctx context.Context, d Digest) (Info, error) {
	if err := checkDigest(d); err != nil {
		return Info{}, err
	}
	if err := ctx.Err(); err != nil {
		return Info{}, err
	}
	fi, err := s.root.Stat(blobPath(d))
	if err != nil {
		return Info{}, s.notFound("stat", d, err)
	}
	if !fi.Mode().IsRegular() {
		return Info{}, fmt.Errorf("blob: stat %s: not a regular file", d)
	}
	return Info{Digest: d, Size: fi.Size(), ModTime: fi.ModTime()}, nil
}

// Exists implements Store.
func (s *FS) Exists(ctx context.Context, d Digest) (bool, error) {
	_, err := s.Stat(ctx, d)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Delete implements Store. A removal is local and quick, so the only
// deadline it refuses (ErrDeleteDeadline) is one that has already passed.
func (s *FS) Delete(ctx context.Context, d Digest) error {
	if err := checkDigest(d); err != nil {
		return err
	}
	if err := checkDeleteDeadline(ctx, d, 0); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.root.Remove(blobPath(d)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blob: delete %s: %w", d, err)
	}
	return nil
}

// List implements Lister. It walks the shard directories under sha256/ in
// order, starting at after's shard, and skips anything that is not a blob:
// a name that is not 64 lowercase hex digits or is in the wrong shard, and
// anything that is not a regular file. tmp/ is never walked.
func (s *FS) List(ctx context.Context, after Digest, limit int) ([]Info, error) {
	if err := checkLimit(limit); err != nil {
		return nil, err
	}
	afterHex := ""
	if !after.IsZero() {
		afterHex = after.Hex()
	}
	shards, err := fs.ReadDir(s.root.FS(), fsBlobDir)
	if err != nil {
		return nil, fmt.Errorf("blob: list: %w", err)
	}
	out := []Info{}
	for _, sh := range shards {
		shard := sh.Name()
		if !sh.IsDir() || !isLowerHex(shard, 2) || (afterHex != "" && shard < afterHex[:2]) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := fs.ReadDir(s.root.FS(), path.Join(fsBlobDir, shard))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("blob: list: %w", err)
		}
		for _, e := range entries {
			name := e.Name()
			if !e.Type().IsRegular() || name <= afterHex || !strings.HasPrefix(name, shard) {
				continue
			}
			d, err := ParseHex(name)
			if err != nil {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				// Deleted since the directory was read.
				continue
			}
			out = append(out, Info{Digest: d, Size: fi.Size(), ModTime: fi.ModTime()})
			if len(out) == limit {
				return out, nil
			}
		}
	}
	return out, nil
}

// isLowerHex reports whether s is exactly n lowercase hex digits.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ReadMarker implements MarkerStore. The marker is the file gc-owner at the
// store's root.
func (s *FS) ReadMarker(ctx context.Context) ([]byte, error) { return s.readMarker(ctx, fsMarker) }

// ReadMoveMarker implements MoveMarkerStore: the file blob-move.
func (s *FS) ReadMoveMarker(ctx context.Context) ([]byte, error) {
	return s.readMarker(ctx, fsMoveMarker)
}

func (s *FS) readMarker(ctx context.Context, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := s.root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("blob: read marker: %w", ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("blob: read marker: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("blob: read marker: %s is not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxMarkerSize+1))
	if err != nil {
		return nil, fmt.Errorf("blob: read marker: %w", err)
	}
	if err := checkMarkerSize("read marker", len(b)); err != nil {
		return nil, err
	}
	return b, nil
}

// WriteMarker implements MarkerStore. Like Put, it writes a temporary file
// under tmp/, syncs it and renames it into place.
func (s *FS) WriteMarker(ctx context.Context, b []byte) error {
	return s.writeMarker(ctx, fsMarker, b)
}

// WriteMoveMarker implements MoveMarkerStore.
func (s *FS) WriteMoveMarker(ctx context.Context, b []byte) error {
	return s.writeMarker(ctx, fsMoveMarker, b)
}

func (s *FS) writeMarker(ctx context.Context, name string, b []byte) error {
	if err := checkMarkerSize("write marker", len(b)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tmp, f, err := s.createTemp()
	if err != nil {
		return fmt.Errorf("blob: write marker: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = s.root.Remove(tmp)
		}
	}()
	if _, err := f.Write(b); err != nil {
		return fmt.Errorf("blob: write marker: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("blob: write marker: sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("blob: write marker: close: %w", err)
	}
	if err := s.root.Rename(tmp, name); err != nil {
		return fmt.Errorf("blob: write marker: %w", err)
	}
	committed = true
	// The new marker is visible once the rename returns, so a failed sync
	// leaves a marker that a power loss could revert. Report it: GC records
	// the marker as written only after WriteMarker succeeds, and a retry
	// rewrites and syncs it again.
	if err := s.sync("."); err != nil {
		return fmt.Errorf("blob: write marker: %w", err)
	}
	return nil
}

// Close implements Store.
func (s *FS) Close() error { return s.root.Close() }

func (s *FS) notFound(op string, d Digest, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blob: %s %s: %w", op, d, ErrNotFound)
	}
	return fmt.Errorf("blob: %s %s: %w", op, d, err)
}

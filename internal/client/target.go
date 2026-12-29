package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
)

// target is the directory downloads are written to. Everything goes through
// an os.Root, so no name and no symbolic link leads out of it.
type target struct {
	root      *os.Root
	overwrite bool

	mu sync.Mutex
	// written are the files this run put in place or found right, by size
	// and time. Two names of one of them are names the file system takes
	// for the same: they differ in case, in how an accent is written, or by
	// a linked directory.
	written map[fileKey][]writtenFile
}

type fileKey struct {
	size int64
	time time.Time
}

type writtenFile struct {
	info fs.FileInfo
	name string
}

func openTarget(dir string, overwrite bool) (*target, error) {
	if err := os.MkdirAll(dir, 0o777); err != nil { //nolint:gosec // The umask decides, as for any download.
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &target{root: root, overwrite: overwrite, written: map[fileKey][]writtenFile{}}, nil
}

// checkLocalName refuses a name of the server's that is not a plain path
// below the target directory, on this system or, for what can be mistaken
// there, on another.
func checkLocalName(name string, windows bool) error {
	if err := checkSegments(name); err != nil {
		return err
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("the name has a control character")
		}
	}
	if !windows {
		return nil
	}
	for s := range strings.SplitSeq(name, "/") {
		stem, _, _ := strings.Cut(s, ".")
		stem = strings.ToUpper(strings.TrimRight(stem, " "))
		port := strings.TrimPrefix(strings.TrimPrefix(stem, "COM"), "LPT")
		switch {
		case strings.ContainsAny(s, `<>:"|?*`):
			// A colon makes a drive letter or an alternate data stream.
			return fmt.Errorf("Windows has no file named %q", s) //nolint:staticcheck,revive // A name.
		case strings.HasSuffix(s, ".") || strings.HasSuffix(s, " "):
			return fmt.Errorf("Windows drops the end of the name %q", s) //nolint:staticcheck,revive // A name.
		case stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$",
			port != stem && (len(port) == 1 && port >= "0" && port <= "9" || port == "¹" || port == "²" || port == "³"):
			return fmt.Errorf("%q is a device on Windows", s)
		}
	}
	return nil
}

// errExists is a file in the way.
var errExists = errors.New("a file with other content is there; -overwrite replaces it")

// existing returns the SHA-256 and the size of the file at name, or "" when
// there is none or it is one to replace.
func (t *target) existing(ctx context.Context, name string) (string, int64, error) {
	info, err := t.root.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", 0, nil
	case err != nil:
		return "", 0, err
	case info.IsDir():
		return "", 0, errors.New("a directory of that name is there")
	case !info.Mode().IsRegular():
		if t.overwrite {
			return "", 0, nil // Renaming replaces a link, not what it names.
		}
		return "", 0, errors.New("a link or special file of that name is there; -overwrite replaces it")
	}
	t.mu.Lock()
	err = t.collides(name)
	t.mu.Unlock()
	if err != nil {
		return "", 0, err
	}
	f, err := t.root.Open(name)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return hashOf(ctx, f)
}

// present records that the file at name is right as it is.
func (t *target) present(name string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.record(name)
}

func (t *target) record(name string) error {
	info, err := t.root.Lstat(name)
	if err != nil {
		return err
	}
	k := fileKey{info.Size(), info.ModTime()}
	t.written[k] = append(t.written[k], writtenFile{info, name})
	return nil
}

// collides returns an error when name is, to the file system, a file this
// run has written under another name.
func (t *target) collides(name string) error {
	info, err := t.root.Lstat(name)
	if err != nil {
		return nil //nolint:nilerr // No file, no collision; another failure shows when it is written.
	}
	for _, w := range t.written[fileKey{info.Size(), info.ModTime()}] {
		if w.name != name && os.SameFile(w.info, info) {
			return fmt.Errorf("this file system takes the name for that of %s, which was just downloaded", w.name)
		}
	}
	return nil
}

// write stores r at name once its SHA-256 is sum: under a temporary name in
// the same directory first, so that name never has a part of it. limit is
// its size.
func (t *target) write(name, sum string, r io.Reader, limit int64) (err error) {
	dir := path.Dir(name)
	if err := t.root.MkdirAll(dir, 0o777); err != nil {
		return &finalError{err}
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id) // Never fails.
	tmp := path.Join(dir, ".stowhouse-"+hex.EncodeToString(id)+".part")
	f, err := t.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return &finalError{err}
	}
	defer func() {
		_ = f.Close()
		if rerr := t.root.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) && err == nil {
			err = &finalError{rerr}
		}
	}()
	h := sha256.New()
	in := &sourceReader{r: io.LimitReader(r, limit+1)}
	n, err := io.Copy(io.MultiWriter(f, h), in)
	switch {
	case in.err != nil:
		return brokeOff(in.err)
	case err != nil:
		return &finalError{err}
	case n > limit:
		return fmt.Errorf("the file is longer than the %d bytes the server states", limit)
	case n < limit:
		return brokeOff(io.ErrUnexpectedEOF)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return &finalError{fmt.Errorf("the SHA-256 of what came is %s, not the %s the server states: nothing was written", got, sum)}
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return &finalError{err}
	}
	if err := t.place(tmp, name); err != nil {
		return &finalError{err}
	}
	return nil
}

// sourceReader keeps the error of its reader apart from a writer's.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// place moves tmp to name. Without overwrite it never replaces a file, not
// even one that appeared since existing looked.
func (t *target) place(tmp, name string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.collides(name); err != nil {
		return err
	}
	if !t.overwrite {
		err := t.root.Link(tmp, name)
		if err == nil {
			return t.record(name)
		}
		// Some file systems have no links: look, then rename.
		if _, lerr := t.root.Lstat(name); lerr == nil {
			return errExists
		} else if !errors.Is(lerr, fs.ErrNotExist) {
			return err
		}
	}
	if err := t.root.Rename(tmp, name); err != nil {
		return err
	}
	return t.record(name)
}

// hashOf returns the SHA-256 of r in hex, and its size.
func hashOf(ctx context.Context, r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, readerFunc(func(p []byte) (int, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return r.Read(p)
	}))
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// source is a local file to upload.
type source struct {
	// local is its path for people, name the one it gets below the target
	// folder.
	local, name string
	open        func() (*os.File, error)
}

// sources finds what an argument of put names: a file, a directory (its
// name is kept, unless the argument ends in "/" or is "."), or a pattern,
// whose matches keep their path below the folder before the first wildcard.
// one is whether it is a single file. A symbolic link below a directory is
// followed to a file in that directory and nowhere else. closeAll releases
// the directories.
func sources(arg string) (found []source, one bool, closeAll func(), err error) {
	closeAll = func() {}
	slashed := filepath.ToSlash(arg)
	info, err := os.Stat(arg)
	switch {
	case arg == "":
		return nil, false, closeAll, errors.New("an empty source names nothing")
	case err == nil && info.Mode().IsRegular():
		return []source{{arg, filepath.Base(arg), func() (*os.File, error) { return os.Open(arg) }}}, true, closeAll, nil //nolint:gosec // The caller names the file.
	case err == nil && !info.IsDir():
		return nil, false, closeAll, fmt.Errorf("%s is neither a file nor a directory", arg)
	case err != nil && !hasWildcard(slashed):
		return nil, false, closeAll, err
	}
	dir, keep := arg, ""
	var g *Glob
	if err == nil {
		g = everything("")
		if base := filepath.Base(arg); !strings.HasSuffix(slashed, "/") && base != "." && base != ".." {
			keep = base + "/"
		}
	} else {
		if g, err = newGlob(slashed); err != nil {
			return nil, false, closeAll, fmt.Errorf("%s: %w", arg, err)
		}
		dir = filepath.FromSlash(g.Base)
		if dir == "" {
			dir = "."
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, closeAll, err
	}
	closeAll = func() { _ = root.Close() }
	var problems []error
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if p == "." || err != nil {
			return err
		}
		bad := func(format string, a ...any) {
			if len(problems) < 20 {
				problems = append(problems, fmt.Errorf("%s: "+format, append([]any{filepath.Join(dir, filepath.FromSlash(p))}, a...)...))
			}
		}
		if d.IsDir() {
			if !g.enters(p) {
				return fs.SkipDir
			}
			return nil
		}
		mode := d.Type()
		if mode&fs.ModeSymlink != 0 {
			if !g.Match(p) && !g.enters(p) {
				return nil
			}
			info, err := root.Stat(filepath.FromSlash(p))
			switch {
			case err != nil:
				bad("a symbolic link to nothing, or out of the directory")
				return nil //nolint:nilerr // It is among the problems.
			case info.IsDir() && g.enters(p):
				bad("a symbolic link to a directory, which is not followed")
				return nil
			}
			mode = info.Mode().Type()
		}
		switch {
		case mode.IsDir() || !g.Match(p):
		case !mode.IsRegular():
			bad("not a regular file")
		default:
			found = append(found, source{filepath.Join(dir, filepath.FromSlash(p)), keep + p,
				func() (*os.File, error) { return root.Open(filepath.FromSlash(p)) }})
		}
		return nil
	})
	if err = errors.Join(append(problems, err)...); err == nil && len(found) == 0 {
		err = fmt.Errorf("%s: there is no such file", arg)
	}
	return found, false, closeAll, err
}

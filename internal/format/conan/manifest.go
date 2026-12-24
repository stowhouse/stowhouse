package conan

import (
	"archive/tar"
	"compress/gzip"
	"crypto/md5" //nolint:gosec // The digest Conan's manifests and revisions are made of.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/decompress"
)

// Bounds on what is read of a recipe or a binary.
const (
	maxManifestBytes = 32 << 20
	maxManifestFiles = 200_000
	maxRecipeBytes   = 4 << 20
	// An archive may unpack to minUnpacked, or to maxRatio times its size
	// if that is more. The client has no bound of its own.
	minUnpacked = 4 << 30
	maxRatio    = 100
	// maxEntries bounds an archive's entries: folders and links to them
	// are not in the manifest.
	maxEntries = 2 * maxManifestFiles

	exportSource = "export_source/"
)

// errContent is wrapped by the errors of a file that is not what its
// manifest or its revision says, or that no client could use.
var errContent = errors.New("the content does not match the revision")

func mismatch(msg string, args ...any) error {
	return fmt.Errorf("%w: %w", errContent, fmt.Errorf(msg, args...))
}

// manifest is a conanmanifest.txt: the MD5 of every file of a recipe or a
// binary, of a link the MD5 of where it points.
type manifest map[string]string

// parseManifest reads a conanmanifest.txt as the client does.
func parseManifest(b []byte) (manifest, error) {
	if len(b) > maxManifestBytes || !utf8.Valid(b) {
		return nil, mismatch("%s is too long or no text", manifestFile)
	}
	first, rest, _ := strings.Cut(string(b), "\n")
	if _, err := strconv.ParseInt(strings.TrimSpace(first), 10, 64); err != nil {
		return nil, mismatch("%s does not start with a time", manifestFile)
	}
	m := manifest{}
	for line := range strings.SplitSeq(rest, "\n") {
		if line == "" {
			continue
		}
		i := strings.LastIndex(line, ": ")
		if i < 1 || !isMD5(line[i+2:]) {
			return nil, mismatch("%s has a line %.200q", manifestFile, line)
		}
		name := line[:i]
		if _, twice := m[name]; twice || len(m) == maxManifestFiles {
			return nil, mismatch("%s lists %.200q twice, or more than %d files", manifestFile, name, maxManifestFiles)
		}
		m[name] = line[i+2:]
	}
	return m, nil
}

func isMD5(s string) bool { return len(s) == 32 && revisionRule.MatchString(s) }

// revision is the revision Conan gives a recipe or a binary with this
// manifest: the MD5 of its lines, sorted, without the time.
func (m manifest) revision() string {
	h := md5.New() //nolint:gosec // As above.
	for _, name := range slices.Sorted(maps.Keys(m)) {
		_, _ = io.WriteString(h, name+": "+m[name]+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// checkRevision returns an error if m cannot be the manifest of revision.
// One of another length than an MD5 is a commit (revision_mode "scm"),
// which says nothing of the files.
func (m manifest) checkRevision(revision string) error {
	if got := m.revision(); isMD5(revision) && got != revision {
		return mismatch("the files listed in %s make revision %s, not %s", manifestFile, got, revision)
	}
	return nil
}

// listed returns the files m says are in an archive, by their names there.
func (m manifest) listed(archive string) manifest {
	out := manifest{}
	for name, sum := range m {
		below, source := strings.CutPrefix(name, exportSource)
		switch archive {
		case sourceArchive:
			if source {
				out[below] = sum
			}
		case exportArchive:
			if !source && name != recipeFile {
				out[name] = sum
			}
		default:
			if name != infoFile {
				out[name] = sum
			}
		}
	}
	return out
}

// archives returns the archives that a recipe, or a binary, with this
// manifest has.
func (m manifest) archives(binary bool) []string {
	if binary {
		// The client looks for it also when it is empty.
		return []string{binaryArchive}
	}
	kinds := []string{exportArchive, sourceArchive}
	return slices.DeleteFunc(kinds, func(a string) bool { return len(m.listed(a)) == 0 })
}

// opener opens a file from its start, as often as it is called.
type opener func() (io.ReadCloser, error)

// section is an opener of the size bytes of r.
func section(r io.ReaderAt, size int64) opener {
	return func() (io.ReadCloser, error) { return io.NopCloser(io.NewSectionReader(r, 0, size)), nil }
}

// checkFile returns an error if the content of the file name of a recipe
// or a binary is not what m says. A file in metadata/ is not in manifests,
// and passes.
func (m manifest) checkFile(name string, open opener, size int64) error {
	archive := archiveOf(name)
	switch {
	case archive != "":
		return m.checkArchive(name, archive, open, size)
	case name != recipeFile && name != infoFile:
		return nil
	}
	want, ok := m[name]
	if !ok {
		return mismatch("%s does not list %s", manifestFile, name)
	}
	r, err := open()
	if err != nil {
		return err
	}
	defer r.Close()
	got, err := sum(r)
	if err != nil {
		return err
	}
	if got != want {
		return mismatch("%s has MD5 %s, and %s says %s", name, got, manifestFile, want)
	}
	return nil
}

func sum(r io.Reader) (string, error) {
	h := md5.New() //nolint:gosec // As above.
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unpack returns the tar in the archive name. One in xz has passed
// decompress.CheckXZ.
func unpack(name string, r io.Reader) (io.ReadCloser, error) {
	switch {
	case strings.HasSuffix(name, ".txz"):
		return decompress.NewXZReader(r)
	case strings.HasSuffix(name, ".tzst"):
		return decompress.NewZstdReader(r)
	}
	return gzip.NewReader(r)
}

// errTooBig is the error of a tar that unpacks to more than it may.
var errTooBig = errors.New("it unpacks to too much")

// limited fails with errTooBig once more than n bytes are read.
type limited struct {
	r io.Reader
	n int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errTooBig
	}
	n, err := l.r.Read(p[:min(int64(len(p)), l.n)])
	l.n -= int64(n)
	return n, err
}

// checkArchive returns an error unless the archive holds the files that m
// says, all of them and nothing else but folders.
func (m manifest) checkArchive(name, archive string, open opener, size int64) error {
	// The archive is not at fault when it cannot be read from the store.
	var failed error
	err := m.checkArchiveIn(name, archive, func() (io.ReadCloser, error) {
		rc, err := open()
		if err != nil {
			failed = err
			return nil, err
		}
		return &watched{rc, &failed}, nil
	}, size)
	if failed != nil {
		return failed
	}
	return err
}

// watched notes the error that reading it ended with.
type watched struct {
	io.ReadCloser
	failed *error
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.ReadCloser.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		*w.failed = err
	}
	return n, err
}

func (m manifest) checkArchiveIn(name, archive string, open opener, size int64) error {
	if strings.HasSuffix(name, ".txz") {
		if err := decompress.CheckXZ(open); err != nil {
			return mismatch("%s: %w", name, err)
		}
	}
	packed, err := open()
	if err != nil {
		return err
	}
	defer packed.Close()
	r, err := unpack(name, packed)
	if err != nil {
		return mismatch("%s: %w", name, err)
	}
	defer r.Close()
	c := contents{want: m.listed(archive), seen: map[string]string{}, links: map[string]bool{}}
	tr := tar.NewReader(&limited{r: r, n: max(minUnpacked, maxRatio*size)})
	for n := 0; ; n++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err == nil && n == maxEntries {
			err = fmt.Errorf("it has more than %d entries", maxEntries)
		}
		if err == nil {
			err = c.take(hdr, tr)
		}
		if err != nil {
			return mismatch("%s: %w", name, err)
		}
	}
	for _, f := range slices.Sorted(maps.Keys(c.want)) {
		if _, ok := c.seen[f]; !ok {
			return mismatch("%s lacks %.200q, which %s lists", name, f, manifestFile)
		}
	}
	return nil
}

// contents are the entries of an archive read so far.
type contents struct {
	want manifest
	// seen has the MD5 of each file and link, "" of a folder, and links
	// the names that are links.
	seen  map[string]string
	links map[string]bool
}

func (c *contents) take(hdr *tar.Header, r io.Reader) error {
	name := strings.TrimSuffix(hdr.Name, "/")
	if name == "" || strings.ContainsRune(name, 0) || !filepath.IsLocal(name) || path.Clean(name) != name {
		return fmt.Errorf("it has an entry %.200q", hdr.Name)
	}
	if _, twice := c.seen[name]; twice {
		return fmt.Errorf("%.200q is in it twice", name)
	}
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		if c.links[dir] {
			return fmt.Errorf("%.200q is below a link", name)
		}
	}
	// A few bytes can stand for a sparse file of any size. The client
	// writes none.
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return fmt.Errorf("%.200q is a sparse file", name)
		}
	}
	var got string
	switch hdr.Typeflag {
	case tar.TypeDir:
		c.seen[name] = ""
		return nil
	case tar.TypeReg:
		var err error
		if got, err = sum(r); err != nil {
			return err
		}
	case tar.TypeLink:
		// Python writes one for a file it has written under another name.
		var ok bool
		if got, ok = c.seen[hdr.Linkname]; !ok || got == "" || c.links[hdr.Linkname] {
			return fmt.Errorf("%.200q is a hard link to %.200q, which is no file before it", name, hdr.Linkname)
		}
	case tar.TypeSymlink:
		got, _ = sum(strings.NewReader(hdr.Linkname))
		c.links[name] = true
		if _, ok := c.want[name]; !ok {
			// A link to a folder, which manifests leave out.
			if hdr.Linkname == "" || path.IsAbs(hdr.Linkname) || !filepath.IsLocal(path.Join(path.Dir(name), hdr.Linkname)) { //nolint:gosec // Checked, and nothing is extracted.
				return fmt.Errorf("%.200q is a link to %.200q, which %s does not list", name, hdr.Linkname, manifestFile)
			}
			c.seen[name] = got
			return nil
		}
	default:
		return fmt.Errorf("%.200q is neither a file, a folder nor a link", name)
	}
	c.seen[name] = got
	switch want, ok := c.want[name]; {
	case !ok:
		return fmt.Errorf("it has %.200q, which %s does not list", name, manifestFile)
	case got != want:
		return fmt.Errorf("%.200q has MD5 %s, and %s says %s", name, got, manifestFile, want)
	}
	return nil
}

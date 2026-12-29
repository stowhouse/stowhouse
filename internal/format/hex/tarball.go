package hex

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Bounds on what is read of a package tarball. They are variables for the
// tests.
var (
	// maxMetadataBytes bounds metadata.config.
	maxMetadataBytes int64 = 4 << 20
	// maxTarEntries bounds the entries of the outer tar, which has four.
	maxTarEntries = 16
)

// errTarball is wrapped by the errors that are about a tarball, not about
// reading it from where it is stored.
var errTarball = errors.New("hex: not a usable package tarball")

func badTarball(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errTarball, fmt.Sprintf(format, args...))
}

// Metadata is what a hosted repository keeps of a release, and what a
// tarball's metadata.config says.
type Metadata struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	App         string            `json:"app,omitempty"`
	Description string            `json:"description,omitempty"`
	Licences    []string          `json:"licences,omitempty"`
	Links       map[string]string `json:"links,omitempty"`
	BuildTools  []string          `json:"build_tools,omitempty"`
	Elixir      string            `json:"elixir,omitempty"`
	// Requirements are the dependencies, sorted by package.
	Requirements []dependency `json:"requirements,omitempty"`
	// Inner is the inner checksum in lowercase hex: the SHA-256 of
	// VERSION, metadata.config and contents.tar.gz, in that order.
	Inner string `json:"inner_checksum"`
}

// parseMetadata reads a metadata.config.
func parseMetadata(b []byte) (Metadata, error) {
	terms, err := consult(string(b))
	if err != nil {
		return Metadata{}, err
	}
	top := map[string]any{}
	for _, t := range terms {
		kv, ok := t.(tuple)
		if !ok || len(kv) != 2 {
			return Metadata{}, malformed("metadata.config: a term that is no {key, value}")
		}
		if k, ok := kv[0].(string); ok {
			top[k] = kv[1]
		}
	}
	m := Metadata{
		Name: termString(top["name"]), Version: termString(top["version"]), App: termString(top["app"]),
		Description: termString(top["description"]), Licences: termStrings(top["licenses"]),
		BuildTools: termStrings(top["build_tools"]), Elixir: termString(top["elixir"]),
	}
	if links, ok := proplist(top["links"]); ok && len(links) > 0 {
		m.Links = map[string]string{}
		for k, v := range links {
			if s, ok := v.(string); ok {
				m.Links[k] = s
			}
		}
	}
	reqs, _ := top["requirements"].([]any)
	for _, r := range reqs {
		// Either {name, [properties]}, or the properties with a name
		// among them, as older tarballs have it.
		name := ""
		props := r
		if kv, ok := r.(tuple); ok && len(kv) == 2 {
			name, props = termString(kv[0]), kv[1]
		}
		pl, ok := proplist(props)
		if !ok {
			return Metadata{}, malformed("metadata.config: a requirement that is no list of properties")
		}
		if name == "" {
			name = termString(pl["name"])
		}
		d := dependency{Package: name, Requirement: termString(pl["requirement"]), App: termString(pl["app"]), Repository: termString(pl["repository"])}
		d.Optional = pl["optional"] == atom("true")
		if !validName(d.Package) {
			return Metadata{}, malformed("metadata.config: a requirement on %.80q, which is no package name", d.Package)
		}
		if len(d.Requirement) > 256 || len(d.App) > maxNameLen || len(d.Repository) > maxNameLen {
			return Metadata{}, malformed("metadata.config: the requirement on %s is too long", d.Package)
		}
		m.Requirements = append(m.Requirements, d)
	}
	sort.SliceStable(m.Requirements, func(i, j int) bool { return m.Requirements[i].Package < m.Requirements[j].Package })
	return m, nil
}

// tarball is what readTarball finds in one.
type tarball struct {
	metadata Metadata
	// inner is the inner checksum computed from the files.
	inner [sha256.Size]byte
	// outer is the SHA-256 of all of the tarball.
	outer [sha256.Size]byte
}

// readTarball reads a package tarball: VERSION, CHECKSUM, metadata.config
// and contents.tar.gz, in any order. open is called twice. The CHECKSUM
// file, when there is one, must be the inner checksum; strict also refuses
// what a tarball of version 3 does not have.
func readTarball(open func() (io.ReadCloser, error), strict bool) (*tarball, error) {
	var (
		version, checksum, metadata []byte
		contents                    bool
	)
	outer := sha256.New()
	var outerSize countingWriter
	err := eachEntry(open, io.MultiWriter(outer, &outerSize), func(name string, size int64, r io.Reader) error {
		var into *[]byte
		limit := int64(64)
		switch name {
		case "VERSION":
			into = &version
		case "CHECKSUM":
			into, limit = &checksum, 256
		case "metadata.config":
			into, limit = &metadata, maxMetadataBytes
		case "contents.tar.gz":
			if contents {
				return badTarball("it has contents.tar.gz twice")
			}
			contents = true
			return nil
		default:
			if strict {
				return badTarball("it has a file %.80q; a package tarball has VERSION, CHECKSUM, metadata.config and contents.tar.gz", name)
			}
			return nil
		}
		if *into != nil {
			return badTarball("it has %s twice", name)
		}
		if size > limit {
			return badTarball("its %s is larger than %d bytes", name, limit)
		}
		b, err := io.ReadAll(io.LimitReader(r, limit+1))
		if err != nil {
			return err
		}
		if b == nil {
			b = []byte{}
		}
		*into = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	switch {
	case version == nil || metadata == nil || !contents:
		return nil, badTarball("it lacks VERSION, metadata.config or contents.tar.gz")
	case strict && strings.TrimSpace(string(version)) != "3":
		return nil, badTarball("its VERSION is %.20q; this repository takes tarballs of version 3", version)
	case strict && checksum == nil:
		return nil, badTarball("it has no CHECKSUM")
	}
	t := &tarball{}
	copy(t.outer[:], outer.Sum(nil))
	// The inner checksum is of the three files in a fixed order, whatever
	// their order in the tar: the contents are read again for it.
	inner := sha256.New()
	inner.Write(version)
	inner.Write(metadata)
	err = eachEntry(open, io.Discard, func(name string, _ int64, r io.Reader) error {
		if name != "contents.tar.gz" {
			return nil
		}
		// No file in the tarball is larger than all of it.
		n, err := io.Copy(inner, io.LimitReader(r, int64(outerSize)+1))
		if err == nil && n > int64(outerSize) {
			return badTarball("its contents.tar.gz is larger than the tarball")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	copy(t.inner[:], inner.Sum(nil))
	if checksum != nil && !strings.EqualFold(strings.TrimSpace(string(checksum)), hex.EncodeToString(t.inner[:])) {
		return nil, badTarball("its CHECKSUM is not the checksum of its files")
	}
	if t.metadata, err = parseMetadata(metadata); err != nil {
		return nil, badTarball("%s", strings.TrimPrefix(err.Error(), errMalformed.Error()+": "))
	}
	t.metadata.Inner = hex.EncodeToString(t.inner[:])
	return t, nil
}

// eachEntry reads the tar open returns, all of it into sum, and calls each
// with the regular files at its top.
func eachEntry(open func() (io.ReadCloser, error), sum io.Writer, each func(name string, size int64, r io.Reader) error) error {
	rc, err := open()
	if err != nil {
		return err
	}
	defer rc.Close()
	er := &errReader{r: rc}
	tr := tar.NewReader(io.TeeReader(er, sum))
	bad := func(err error) error {
		if er.err != nil {
			return er.err // The store's, not the tarball's.
		}
		if errors.Is(err, errTarball) {
			return err
		}
		return badTarball("it is not a tar: %v", err)
	}
	for n := 0; ; n++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return bad(err)
		}
		if n == maxTarEntries {
			return badTarball("it has more than %d entries", maxTarEntries)
		}
		if hdr.Typeflag != tar.TypeReg {
			return badTarball("its entry %.80q is no regular file", hdr.Name)
		}
		// A few bytes can stand for a sparse file of any size. Hex writes
		// none.
		for k := range hdr.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse.") {
				return badTarball("its entry %.80q is a sparse file", hdr.Name)
			}
		}
		if err := each(hdr.Name, hdr.Size, tr); err != nil {
			return bad(err)
		}
	}
	// What follows the tar's end is of the file, and of its checksum.
	if _, err := io.Copy(io.Discard, io.TeeReader(er, sum)); err != nil {
		return bad(err)
	}
	return nil
}

// countingWriter counts the bytes written to it.
type countingWriter int64

func (c *countingWriter) Write(p []byte) (int, error) {
	*c += countingWriter(len(p))
	return len(p), nil
}

// errReader keeps the first error of r that is not io.EOF.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

// readStored reads the tarball stored as d.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest, strict bool) (*tarball, error) {
	t, err := readTarball(func() (io.ReadCloser, error) {
		rc, _, err := blobs.Get(ctx, d)
		if err != nil {
			return nil, fmt.Errorf("hex: reading %s: %w", d, err)
		}
		return rc, nil
	}, strict)
	if err != nil {
		return nil, err
	}
	if blob.Digest(t.outer) != d {
		return nil, fmt.Errorf("hex: reading %s: the stored bytes have another digest", d)
	}
	return t, nil
}

// checkRelease refuses a tarball that is not the release name and vers.
func (t *tarball) checkRelease(name, vers string) error {
	if t.metadata.Name != name || t.metadata.Version != vers {
		return badTarball("its metadata.config says it is %.100q %.100q, not %s %s", t.metadata.Name, t.metadata.Version, name, vers)
	}
	return nil
}

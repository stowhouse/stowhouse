package conda

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"time"

	"encoding/json/jsontext"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// catalog is what stowhouse needs to know of every package a repodata.json
// lists: enough to judge it and to verify its file. It is a file sorted by
// the packages' names, searched in place: conda-forge's linux-64 would
// otherwise hold 100 MB of memory for as long as it is served.
//
// The file has no name: it is removed when it is made, and its space is
// freed when the last reader lets go of the catalog and the garbage
// collector closes it (os.File does so itself).
type catalog struct {
	f *os.File
	n int
	// strings is where the packages' names start in f.
	strings int64
	// ordinals is the number of records of the document, usable or not.
	// Each entry has the position of its record among them.
	ordinals int
	// licences are the licences entries refer to; the first is "".
	licences []string
	// baseURL is the document's info.base_url.
	baseURL string
	// dropped counts the records that cannot be served, and examples
	// names a few.
	dropped  int
	examples []string
}

// entry is one file of a catalog.
type entry struct {
	build
	ext     string
	ordinal int
	// digest is the file's SHA-256, or zero when md5 is all there is.
	digest    blob.Digest
	md5       []byte
	size      int64
	timestamp time.Time
	licence   string
}

func (e *entry) digestString() string {
	if e.md5 != nil {
		return fmt.Sprintf("md5:%x", e.md5)
	}
	return e.digest.String()
}

// entrySize is the size of an entry in the file, without its name.
const entrySize = 4 + 4 + 4 + 2 + 2 + 8 + 8 + sha256.Size

const (
	flagConda = 1 << iota
	flagMD5
)

const (
	// maxStrings bounds the names of a catalog, and maxLicences and
	// maxLicenceBytes its different licences.
	maxStrings      = 1 << 30
	maxLicences     = 1 << 17
	maxLicenceBytes = 16 << 20
	// chunkBytes is what a catalog being built grows by. Growing one
	// slice instead would hold it twice.
	chunkBytes   = 1 << 20
	maxExamples  = 5
	entriesChunk = chunkBytes / entrySize
)

// catalogBuilder collects the entries of a catalog.
type catalogBuilder struct {
	entries  [][]byte // of entriesChunk entries each
	n        int
	strings  [][]byte // of chunkBytes each; a name is in one
	ordinals int
	licences []string
	byText   map[string]uint32
	textLen  int
	dropped  int
	examples []string
}

func newCatalogBuilder() *catalogBuilder {
	return &catalogBuilder{licences: []string{""}, byText: map[string]uint32{"": 0}}
}

func (b *catalogBuilder) drop(file string) {
	b.dropped++
	if len(b.examples) < maxExamples {
		b.examples = append(b.examples, fmt.Sprintf("%.100q", file))
	}
}

// add adds the record of file. One that cannot be served is counted and
// left out.
func (b *catalogBuilder) add(ext, file string, raw jsontext.Value) error {
	ordinal := b.ordinals
	b.ordinals++
	p, ok := parseRecord(ext, file, raw)
	if !ok {
		b.drop(file)
		return nil
	}
	lic, known := b.byText[p.licence]
	if !known {
		if b.textLen += len(p.licence); len(b.licences) == maxLicences || b.textLen > maxLicenceBytes {
			return fmt.Errorf("%w: more than %d different licences", errMalformed, maxLicences)
		}
		lic = uint32(len(b.licences)) //nolint:gosec // At most maxLicences.
		b.byText[p.licence] = lic
		b.licences = append(b.licences, p.licence)
	}
	stem := p.stem()
	last := len(b.strings) - 1
	if last < 0 || len(b.strings[last])+len(stem) > chunkBytes {
		b.strings = append(b.strings, make([]byte, 0, chunkBytes))
		if last++; last*chunkBytes >= maxStrings {
			return fmt.Errorf("%w: more than %d bytes of file names", errMalformed, maxStrings)
		}
	}
	at := last*chunkBytes + len(b.strings[last])
	b.strings[last] = append(b.strings[last], stem...)
	if b.n%entriesChunk == 0 {
		b.entries = append(b.entries, make([]byte, 0, entriesChunk*entrySize))
	}
	b.n++
	var flags uint16
	if ext == ExtConda {
		flags |= flagConda
	}
	if p.md5 {
		flags |= flagMD5
	}
	var ts int64
	if !p.timestamp.IsZero() {
		ts = p.timestamp.UnixMilli()
	}
	c := &b.entries[len(b.entries)-1]
	*c = binary.LittleEndian.AppendUint32(*c, uint32(at))      //nolint:gosec // Below maxStrings.
	*c = binary.LittleEndian.AppendUint32(*c, uint32(ordinal)) //nolint:gosec // Below maxRecords.
	*c = binary.LittleEndian.AppendUint32(*c, lic)
	*c = binary.LittleEndian.AppendUint16(*c, uint16(len(stem))) //nolint:gosec // Its parts are bounded.
	*c = binary.LittleEndian.AppendUint16(*c, flags)
	*c = binary.LittleEndian.AppendUint64(*c, uint64(p.size)) //nolint:gosec // Not negative.
	*c = binary.LittleEndian.AppendUint64(*c, uint64(ts))     //nolint:gosec // Not negative.
	*c = append(*c, p.sum[:]...)
	return nil
}

func (b *catalogBuilder) raw(i uint32) []byte {
	c := b.entries[i/entriesChunk]
	at := i % entriesChunk * entrySize
	return c[at : at+entrySize]
}

func (b *catalogBuilder) stem(raw []byte) []byte {
	at := binary.LittleEndian.Uint32(raw)
	return b.strings[at/chunkBytes][at%chunkBytes:][:binary.LittleEndian.Uint16(raw[12:])]
}

// finish writes the catalog. A file listed twice is left out: nothing says
// which of its records is the right one.
func (b *catalogBuilder) finish(baseURL string) (_ *catalog, err error) {
	order := make([]uint32, b.n)
	for i := range order {
		order[i] = uint32(i) //nolint:gosec // At most maxRecords.
	}
	ext := func(raw []byte) int { return int(binary.LittleEndian.Uint16(raw[14:]) & flagConda) }
	compare := func(i, k uint32) int {
		x, y := b.raw(i), b.raw(k)
		return cmp.Or(slices.Compare(b.stem(x), b.stem(y)), cmp.Compare(ext(x), ext(y)))
	}
	slices.SortFunc(order, compare)
	kept := order[:0:len(order)]
	for i := 0; i < len(order); {
		k := i + 1
		for k < len(order) && compare(order[i], order[k]) == 0 {
			k++
		}
		first := order[i]
		if k == i+1 {
			kept = append(kept, first)
		} else {
			for range k - i {
				b.drop(string(b.stem(b.raw(first))))
			}
		}
		i = k
	}
	f, err := unnamedFile("catalog")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	w := bufio.NewWriterSize(f, 256<<10)
	at := uint32(0)
	var buf [entrySize]byte
	for _, i := range kept {
		copy(buf[:], b.raw(i))
		// The names are written in the entries' order.
		n := uint32(binary.LittleEndian.Uint16(buf[12:]))
		binary.LittleEndian.PutUint32(buf[:], at)
		at += n
		if _, err := w.Write(buf[:]); err != nil {
			return nil, err
		}
	}
	for _, i := range kept {
		if _, err := w.Write(b.stem(b.raw(i))); err != nil {
			return nil, err
		}
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	return &catalog{
		f: f, n: len(kept), strings: int64(len(kept)) * entrySize, ordinals: b.ordinals, licences: b.licences,
		baseURL: baseURL, dropped: b.dropped, examples: b.examples,
	}, nil
}

// buildCatalog reads the repodata.json in r.
func buildCatalog(r io.Reader) (*catalog, error) {
	b := newCatalogBuilder()
	base := ""
	if err := walkRepodata(r, visitor{baseURL: func(s string) { base = s }, record: b.add}); err != nil {
		return nil, err
	}
	return b.finish(base)
}

func (c *catalog) decode(raw, stem []byte) (entry, error) {
	b, ok := parseStem(string(stem))
	lic := binary.LittleEndian.Uint32(raw[8:])
	if !ok || int(lic) >= len(c.licences) {
		return entry{}, fmt.Errorf("conda: catalog entry %.100q is damaged", stem)
	}
	flags := binary.LittleEndian.Uint16(raw[14:])
	e := entry{build: b, ext: ExtTarBz2, ordinal: int(binary.LittleEndian.Uint32(raw[4:])), licence: c.licences[lic],
		size: int64(binary.LittleEndian.Uint64(raw[16:]))} //nolint:gosec // Written from an int64.
	if flags&flagConda != 0 {
		e.ext = ExtConda
	}
	if ts := int64(binary.LittleEndian.Uint64(raw[24:])); ts > 0 { //nolint:gosec // Written from an int64.
		e.timestamp = time.UnixMilli(ts).UTC()
	}
	if flags&flagMD5 != 0 {
		e.md5 = slices.Clone(raw[32:48])
	} else {
		copy(e.digest[:], raw[32:])
	}
	return e, nil
}

// each calls fn with the files of every build, one or two, ordered by
// name.
func (c *catalog) each(fn func(files []entry) error) error {
	er := bufio.NewReaderSize(io.NewSectionReader(c.f, 0, c.strings), 256<<10)
	sr := bufio.NewReaderSize(io.NewSectionReader(c.f, c.strings, maxStrings), 256<<10)
	var raw [entrySize]byte
	var stem []byte
	var files []entry
	for range c.n {
		if _, err := io.ReadFull(er, raw[:]); err != nil {
			return fmt.Errorf("conda: reading the catalog: %w", err)
		}
		stem = slices.Grow(stem[:0], int(binary.LittleEndian.Uint16(raw[12:])))[:binary.LittleEndian.Uint16(raw[12:])]
		if _, err := io.ReadFull(sr, stem); err != nil {
			return fmt.Errorf("conda: reading the catalog: %w", err)
		}
		e, err := c.decode(raw[:], stem)
		if err != nil {
			return err
		}
		if len(files) > 0 && files[0].build != e.build {
			if err := fn(files); err != nil {
				return err
			}
			files = nil
		}
		files = append(files, e)
	}
	if len(files) > 0 {
		return fn(files)
	}
	return nil
}

// has reports whether the channel lists a package called name.
func (c *catalog) has(name string) (bool, error) {
	// Names that go on where this one ends ("a-b" of "a") sort among its
	// builds, so those that start alike are looked through.
	want := []byte(name + "-")
	i, err := c.search(want)
	for ; err == nil && i < c.n; i++ {
		var stem []byte
		if _, stem, err = c.read(i); err != nil || !bytes.HasPrefix(stem, want) {
			break
		}
		if b, ok := parseStem(string(stem)); ok && b.name == name {
			return true, nil
		}
	}
	return false, err
}

// read returns the entry i of the file, with its name.
func (c *catalog) read(i int) (raw [entrySize]byte, stem []byte, err error) {
	if _, err = c.f.ReadAt(raw[:], int64(i)*entrySize); err == nil {
		stem = make([]byte, binary.LittleEndian.Uint16(raw[12:]))
		_, err = c.f.ReadAt(stem, c.strings+int64(binary.LittleEndian.Uint32(raw[:])))
	}
	if err != nil {
		return raw, nil, fmt.Errorf("conda: reading the catalog: %w", err)
	}
	return raw, stem, nil
}

// search returns the first entry whose name is not before want.
func (c *catalog) search(want []byte) (int, error) {
	var ferr error
	i := sort.Search(c.n, func(i int) bool {
		if ferr != nil {
			return true
		}
		_, stem, err := c.read(i)
		ferr = err
		return slices.Compare(stem, want) >= 0
	})
	return i, ferr
}

// find returns the files of b, none when the channel does not list it.
func (c *catalog) find(b build) ([]entry, error) {
	want := []byte(b.stem())
	i, err := c.search(want)
	var out []entry
	for ; err == nil && i < c.n; i++ {
		raw, stem, rerr := c.read(i)
		if rerr != nil || !bytes.Equal(stem, want) {
			err = rerr
			break
		}
		e, derr := c.decode(raw[:], stem)
		if derr != nil {
			return nil, derr
		}
		out = append(out, e)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

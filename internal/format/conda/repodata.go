package conda

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// Bounds of a repodata.json. conda-forge's largest (linux-64, December
// 2026) has 487 MB, 63 MB of it compressed, 842,000 records, and no record
// over 5 kB.
const (
	maxCompressed   = 1 << 30
	maxDecompressed = 4 << 30
	maxRecords      = 3 << 20
	maxRecordBytes  = 1 << 20
	maxRemoved      = 1 << 20
	// maxLicenceLen bounds the licence of a record. A longer one is no
	// licence expression.
	maxLicenceLen = 1024
)

// The members of a repodata.json that stowhouse reads.
const (
	keyInfo     = "info"
	keyPackages = "packages"
	keyConda    = "packages.conda"
	keyRemoved  = "removed"
)

// sectionExt is the extension of the files a member lists, "" for a member
// that lists none.
func sectionExt(key string) string {
	switch key {
	case keyPackages:
		return ExtTarBz2
	case keyConda:
		return ExtConda
	}
	return ""
}

// visitor is told what walkRepodata reads. Each function may be nil.
type visitor struct {
	// baseURL gets info.base_url (CEP 15), where the packages are when
	// they are not beside the document.
	baseURL func(string)
	// record gets each record of the packages with extension ext, in the
	// document's order. raw is valid until it returns.
	record func(ext, file string, raw jsontext.Value) error
	// removed gets each file name of "removed": what the channel took out
	// of its index.
	removed func(file string) error
}

// walkRepodata reads the repodata.json in r, one record at a time, so that
// it holds no more than the largest record. Members it does not know are
// skipped. Errors about the document wrap errMalformed; an error of r or of
// v is returned as it is.
func walkRepodata(r io.Reader, v visitor) error {
	src := &boundedSource{r: r}
	// Duplicate names are left to the caller, which knows every file name
	// when it is done: the decoder would keep a second copy of them.
	// Invalid UTF-8 costs the record it is in, not the channel.
	dec := jsontext.NewDecoder(src, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	src.dec = dec
	fail := func(err error) error {
		var own *visitorError
		switch {
		case errors.As(err, &own):
			return own.err
		case src.err != nil:
			return src.err
		}
		return fmt.Errorf("%w: %w", errMalformed, err)
	}
	if err := expect(dec, '{'); err != nil {
		return fail(err)
	}
	seen := map[string]bool{}
	records, removed := 0, 0
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return fail(err)
		}
		key := tok.String()
		ext := sectionExt(key)
		if ext == "" && key != keyInfo && key != keyRemoved {
			if err := dec.SkipValue(); err != nil {
				return fail(err)
			}
			continue
		}
		if seen[key] {
			return fmt.Errorf("%w: two members %q", errMalformed, key)
		}
		seen[key] = true
		switch {
		case ext != "":
			err = walkMembers(dec, '{', func() error {
				if records++; records > maxRecords {
					return fmt.Errorf("more than %d records", maxRecords)
				}
				name, err := dec.ReadToken()
				if err != nil {
					return err
				}
				file := name.String()
				raw, err := dec.ReadValue()
				if err != nil {
					return err
				}
				if v.record == nil {
					return nil
				}
				return own(v.record(ext, file, raw))
			})
		case key == keyRemoved:
			err = walkMembers(dec, '[', func() error {
				if removed++; removed > maxRemoved {
					return fmt.Errorf("more than %d removed files", maxRemoved)
				}
				raw, err := dec.ReadValue()
				if err != nil {
					return err
				}
				if v.removed == nil || raw.Kind() != '"' {
					return nil
				}
				var file string
				if err := jsonv2.Unmarshal(raw, &file); err != nil {
					return err
				}
				return own(v.removed(file))
			})
		default:
			var raw jsontext.Value
			if raw, err = dec.ReadValue(); err == nil && v.baseURL != nil {
				var info struct {
					BaseURL string `json:"base_url"`
				}
				if err := jsonv2.Unmarshal(raw, &info); err != nil {
					return fmt.Errorf("%w: info: %w", errMalformed, err)
				}
				v.baseURL(info.BaseURL)
			}
		}
		if err != nil {
			return fail(err)
		}
	}
	if err := expect(dec, '}'); err != nil {
		return fail(err)
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("data after the document")
		}
		return fail(err)
	}
	return nil
}

// visitorError marks an error of a visitor.
type visitorError struct{ err error }

func (e *visitorError) Error() string { return e.err.Error() }

func own(err error) error {
	if err == nil {
		return nil
	}
	return &visitorError{err}
}

func expect(dec *jsontext.Decoder, kind jsontext.Kind) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	if tok.Kind() != kind {
		return fmt.Errorf("%s where %s belongs", tok.Kind(), kind)
	}
	return nil
}

// walkMembers calls each for every member of the object, or element of the
// array, that comes next, which each reads. A null has none.
func walkMembers(dec *jsontext.Decoder, open jsontext.Kind, each func() error) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	if err := expect(dec, open); err != nil {
		return err
	}
	end := jsontext.Kind('}')
	if open == '[' {
		end = ']'
	}
	for {
		switch dec.PeekKind() {
		case end:
			return expect(dec, end)
		case jsontext.KindInvalid:
			_, err := dec.ReadToken()
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		if err := each(); err != nil {
			return err
		}
	}
}

// boundedSource stops a document at maxDecompressed and a value at
// maxRecordBytes, for which the decoder would otherwise grow its buffer
// without end.
type boundedSource struct {
	r   io.Reader
	dec *jsontext.Decoder
	n   int64
	err error
}

func (s *boundedSource) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	// The decoder reads ahead of the value it is at, by no more than its
	// buffer, which is at most twice what the value needed.
	room := s.dec.InputOffset() + 4*maxRecordBytes - s.n
	if room <= 0 {
		s.err = fmt.Errorf("%w: a value larger than %d bytes", errMalformed, maxRecordBytes)
		return 0, s.err
	}
	if s.n >= maxDecompressed {
		s.err = fmt.Errorf("%w: larger than %d bytes", errMalformed, int64(maxDecompressed))
		return 0, s.err
	}
	n, err := s.r.Read(p[:min(int64(len(p)), room)])
	s.n += int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// record is what stowhouse reads of a package's repodata record. The
// record itself is served as the channel wrote it.
type record struct {
	Name      string         `json:"name"`
	Version   string         `json:"version"`
	Build     string         `json:"build"`
	SHA256    string         `json:"sha256"`
	MD5       string         `json:"md5"`
	Size      int64          `json:"size"`
	Timestamp jsontext.Value `json:"timestamp"`
	License   jsontext.Value `json:"license"`
}

// parsed is a usable record.
type parsed struct {
	build
	// sum is the SHA-256 of the file, or, with md5, its MD5 in the first
	// 16 bytes.
	sum       [sha256.Size]byte
	md5       bool
	size      int64
	timestamp time.Time
	licence   string
}

// parseRecord reads the record of file, whose extension is ext. ok is
// false for one that cannot be served: it does not describe the file it is
// listed for, or states no digest to verify the file by.
func parseRecord(ext, file string, raw jsontext.Value) (p parsed, ok bool) {
	b, fileExt, ok := parseFile(file)
	if !ok || fileExt != ext || len(raw) > maxRecordBytes {
		return parsed{}, false
	}
	var rec record
	// A record with one member twice is refused here: two clients could
	// read it two ways.
	if err := jsonv2.Unmarshal(raw, &rec); err != nil || rec.Size < 0 {
		return parsed{}, false
	}
	if (build{name: rec.Name, version: rec.Version, build: rec.Build}) != b {
		return parsed{}, false
	}
	p = parsed{build: b, size: rec.Size, timestamp: parseTimestamp(rec.Timestamp), licence: parseLicence(rec.License)}
	switch {
	case rec.SHA256 != "":
		ok = decodeSum(p.sum[:], rec.SHA256)
	default:
		p.md5 = true
		ok = decodeSum(p.sum[:16], rec.MD5)
	}
	return p, ok
}

func decodeSum(dst []byte, s string) bool {
	if len(s) != hex.EncodedLen(len(dst)) {
		return false
	}
	_, err := hex.Decode(dst, []byte(s))
	return err == nil
}

// maxSeconds is the last second of the year 9999. A larger timestamp is in
// milliseconds, as conda itself decides it.
const maxSeconds = 253402300799

// parseTimestamp reads a record's timestamp: when its builder says it was
// built, in milliseconds or, from old builders, seconds. It is zero for
// none or for one that is not a time after 1970.
func parseTimestamp(raw jsontext.Value) time.Time {
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || f < 1 || f > maxSeconds*1000 {
		return time.Time{}
	}
	if f <= maxSeconds {
		f *= 1000
	}
	return time.UnixMilli(int64(f)).UTC()
}

// parseLicence reads a record's licence, "" for none.
func parseLicence(raw jsontext.Value) string {
	var s string
	if len(raw) == 0 || raw.Kind() != '"' || jsonv2.Unmarshal(raw, &s) != nil {
		return ""
	}
	s = strings.TrimSpace(s)
	if len(s) > maxLicenceLen || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return ""
	}
	return s
}

// repodataWriter writes a repodata.json as stowhouse serves it, zstd
// compressed: one record a line, so that a group reads it back without
// parsing it (readLines).
type repodataWriter struct {
	zw  *zstd.Encoder
	bw  *bufio.Writer
	h   hash.Hash
	n   int64
	err error
	// open is the member being written, and first says nothing is in it.
	open  string
	first bool
	done  map[string]bool
}

func newRepodataWriter(w io.Writer, subdir string) (*repodataWriter, error) {
	// One frame: some readers stop at the end of the first.
	zw, err := zstd.NewWriter(w, zstd.WithEncoderConcurrency(2))
	if err != nil {
		return nil, err
	}
	rw := &repodataWriter{zw: zw, h: sha256.New(), done: map[string]bool{}}
	rw.bw = bufio.NewWriterSize(io.MultiWriter(zw, rw.h), 64<<10)
	rw.put("{\n\"" + keyInfo + "\":{\"subdir\":\"" + subdir + "\"}")
	return rw, nil
}

func (w *repodataWriter) put(s string) {
	if w.err == nil {
		_, w.err = w.bw.WriteString(s)
		w.n += int64(len(s))
	}
}

func (w *repodataWriter) close() {
	switch w.open {
	case "":
	case keyRemoved:
		w.put("\n]")
	default:
		w.put("\n}")
	}
	w.open = ""
}

// section starts member key unless it is open.
func (w *repodataWriter) section(key string) {
	if w.open == key {
		return
	}
	w.close()
	if w.done[key] && w.err == nil {
		w.err = fmt.Errorf("conda: member %q written twice", key)
	}
	w.open, w.first, w.done[key] = key, true, true
	if key == keyRemoved {
		w.put(",\n\"" + key + "\":[")
	} else {
		w.put(",\n\"" + key + "\":{")
	}
}

func (w *repodataWriter) item() {
	if w.first {
		w.put("\n\"")
	} else {
		w.put(",\n\"")
	}
	w.first = false
}

// record writes the record of file, a valid file name with extension ext.
// raw is one line.
func (w *repodataWriter) record(ext, file string, raw []byte) error {
	key := keyPackages
	if ext == ExtConda {
		key = keyConda
	}
	w.section(key)
	w.item()
	w.put(file)
	w.put("\":")
	if w.err == nil {
		_, w.err = w.bw.Write(raw)
		w.n += int64(len(raw))
	}
	return w.err
}

func (w *repodataWriter) remove(file string) error {
	w.section(keyRemoved)
	w.item()
	w.put(file + `"`)
	return w.err
}

// finish ends the document and returns its size and SHA-256.
func (w *repodataWriter) finish() (size int64, sum [sha256.Size]byte, err error) {
	for _, key := range []string{keyPackages, keyConda, keyRemoved} {
		if !w.done[key] {
			w.section(key)
		}
	}
	w.close()
	w.put(",\n\"repodata_version\":1\n}\n")
	err = w.err
	if err == nil {
		err = w.bw.Flush()
	}
	if cerr := w.zw.Close(); err == nil {
		err = cerr
	}
	w.h.Sum(sum[:0])
	return w.n, sum, err
}

// readLines reads back a document repodataWriter wrote. each gets every
// line with the member it is in, "" outside of one, without its line end;
// an item of a member without the ',' after it. line is valid until each
// returns.
func readLines(r io.Reader, each func(key string, line []byte) error) error {
	br := bufio.NewReaderSize(r, maxRecordBytes+maxNameLen+4*maxPartLen)
	key := ""
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: not a document as stowhouse writes it: %w", errMalformed, err)
		}
		line = bytes.TrimSuffix(line[:len(line)-1], []byte(","))
		if key != "" && len(line) == 1 {
			key = ""
		}
		if err := each(key, line); err != nil {
			return err
		}
		switch string(line) {
		case `"` + keyPackages + `":{`:
			key = keyPackages
		case `"` + keyConda + `":{`:
			key = keyConda
		case `"` + keyRemoved + `":[`:
			key = keyRemoved
		}
	}
}

// itemFile returns the file name an item's line starts with, and the
// record after it (nil in "removed").
func itemFile(line []byte) (file string, raw []byte, ok bool) {
	if len(line) < 2 || line[0] != '"' {
		return "", nil, false
	}
	name, rest, ok := bytes.Cut(line[1:], []byte(`"`))
	if !ok {
		return "", nil, false
	}
	raw, _ = bytes.CutPrefix(rest, []byte(":"))
	return string(name), raw, true
}

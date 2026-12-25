package cran

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// maxIndexBytes bounds an upstream's index as it is sent, and
	// maxPlainBytes what it unpacks to: CRAN's is 5 MiB and 20 MiB.
	maxIndexBytes = 128 << 20
	maxPlainBytes = 512 << 20
	// maxRecords bounds the packages of one index: CRAN has 23000.
	maxRecords = 500_000
)

// indexFields are the fields of an index entry that are written, in this
// order: those R reads to resolve and install, and no others. "Path" and
// "File", which move a package's file, are not among them: an entry that
// has one is left out.
var indexFields = []string{
	"Package", "Version", "Priority", "Depends", "Imports", "LinkingTo", "Suggests", "Enhances",
	"License", "License_is_FOSS", "License_restricts_use", "OS_type", "Archs", "MD5sum", "NeedsCompilation", "Built",
}

var md5Rule = regexp.MustCompile(`^[0-9a-f]{32}$`)

// record is one package of an index.
type record struct {
	name, version string
	// md5 is the MD5sum field in lowercase, "" when the entry has none.
	md5     string
	licence string
	// fields are the entry's indexFields, in their order.
	fields stanza
}

func (r *record) info(file string) policy.VersionInfo {
	return policy.VersionInfo{
		Coordinates: ref{name: r.name, version: r.version}.coords(), CountFromFirstSeen: true,
		Licences: Licences(r.licence), ArtifactName: file,
	}
}

// index is a parsed PACKAGES.
type index struct {
	records []record
	// byName has the position of each package's entry: its last, as R
	// reads an index that names a package twice.
	byName map[string]int
	// dropped counts the entries left out, and examples says why some
	// were.
	dropped  int
	examples []string
}

func (x *index) find(name string) *record {
	if x == nil {
		return nil
	}
	if i, ok := x.byName[name]; ok {
		return &x.records[i]
	}
	return nil
}

// newRecord reads one entry; why says what keeps it out.
func newRecord(s stanza) (r record, why string) {
	r.name, r.version = s.get("Package"), s.get("Version")
	switch {
	case !validName(r.name):
		return r, fmt.Sprintf("%.80q is no package name", r.name)
	case !validVersion(r.version):
		return r, fmt.Sprintf("%s has the version %.80q, which is none", r.name, r.version)
	case s.get("Path") != "" || s.get("File") != "":
		return r, r.name + " " + r.version + " is in another directory (Path) or file (File)"
	}
	if sum := strings.ToLower(s.get("MD5sum")); sum != "" {
		if !md5Rule.MatchString(sum) {
			return r, r.name + " " + r.version + " has an MD5sum that is none"
		}
		r.md5 = sum
	}
	r.licence = strings.ReplaceAll(s.get("License"), "\n", " ")
	for _, k := range indexFields {
		if v := s.get(k); v != "" {
			if k == "MD5sum" {
				v = r.md5
			}
			r.fields = append(r.fields, field{key: k, value: v})
		}
	}
	return r, ""
}

// readIndex parses a PACKAGES file.
func readIndex(b []byte) (*index, error) {
	x := &index{byName: map[string]int{}}
	err := parseDCF(b, maxRecords, func(s stanza) {
		r, why := newRecord(s)
		if why != "" {
			if x.dropped++; len(x.examples) < 3 {
				x.examples = append(x.examples, why)
			}
			return
		}
		if i, twice := x.byName[r.name]; twice {
			// The later entry is the one R takes.
			x.records[i] = r
			return
		}
		x.byName[r.name] = len(x.records)
		x.records = append(x.records, r)
	})
	return x, err
}

// gunzip unpacks an index, bounded.
func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, malformed("PACKAGES.gz is not gzip: %v", err)
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxPlainBytes+1))
	switch {
	case err != nil:
		return nil, malformed("PACKAGES.gz: %v", err)
	case len(out) > maxPlainBytes:
		return nil, malformed("PACKAGES.gz unpacks to more than %d bytes", maxPlainBytes)
	}
	return out, nil
}

// served is an index as it is sent.
type served struct {
	plain, gz []byte
	sum       [sha256.Size]byte
	names     []string // of its records, sorted
	// withheld are the packages policy kept out altogether, which a group
	// must not take from a later member, and would counts the versions a
	// dry-run rule would refuse.
	withheld []string
	would    int
}

// newServed writes the index of records, sorted by name as CRAN's is.
func newServed(records []*record) (*served, error) {
	records = slices.Clone(records)
	slices.SortStableFunc(records, func(a, b *record) int { return strings.Compare(a.name, b.name) })
	var plain bytes.Buffer
	s := &served{names: make([]string, len(records))}
	for i, r := range records {
		s.names[i] = r.name
		writeStanza(&plain, r.fields)
	}
	var gz bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
	if err == nil {
		_, err = zw.Write(plain.Bytes())
	}
	if err == nil {
		err = zw.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("cran: compressing the index: %w", err)
	}
	s.plain, s.gz, s.sum = plain.Bytes(), gz.Bytes(), sha256.Sum256(plain.Bytes())
	return s, nil
}

// serve answers with the index, compressed for PACKAGES.gz. extra is what
// else the answer's headers depend on.
func (s *served) serve(w http.ResponseWriter, r *http.Request, gz bool, extra string) {
	hdr := w.Header()
	format.Sandbox(hdr)
	hdr.Set("Cache-Control", "no-cache")
	body, kind := s.plain, "p"
	hdr.Set("Content-Type", IndexContentType)
	if gz {
		body, kind = s.gz, "z"
		hdr.Set("Content-Type", GzipContentType)
	}
	sum := sha256.Sum256(append(append(s.sum[:], kind...), extra...))
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	hdr.Set("ETag", etag)
	if hosted.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// restrict returns s without the packages canRead refuses, for a token
// that may read only some of a repository.
func (s *served) restrict(x []*record, canRead func(name string) bool) (*served, error) {
	if !slices.ContainsFunc(s.names, func(n string) bool { return !canRead(n) }) {
		return s, nil
	}
	kept := make([]*record, 0, len(x))
	for _, r := range x {
		if canRead(r.name) {
			kept = append(kept, r)
		}
	}
	out, err := newServed(kept)
	if err != nil {
		return nil, err
	}
	out.would = s.would
	return out, nil
}

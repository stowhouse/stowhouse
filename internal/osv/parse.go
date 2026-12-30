package osv

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// MaliciousPrefix starts the ID of every OSV malicious-package advisory.
const MaliciousPrefix = "MAL-"

// DefaultMaxEntryBytes bounds one decompressed advisory read from an
// archive. Real advisories are a few kilobytes; the bound is what stops a
// crafted archive from decompressing into memory without limit.
const DefaultMaxEntryBytes = 4 << 20

// entry is the part of an OSV record this package reads. Unknown fields are
// ignored: the OSV schema grows, and a new field must not break the sync.
type entry struct {
	ID        string `json:"id"`
	Summary   string `json:"summary"`
	Modified  string `json:"modified"`
	Withdrawn string `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Versions []string     `json:"versions"`
		Ranges   []meta.Range `json:"ranges"`
	} `json:"affected"`
}

// ParseEntry decodes one OSV JSON record and returns one MaliciousRecord per
// affected package of the given OSV ecosystem, with names normalised by
// NormalizeName. Records that are not malicious-package advisories (ID not
// starting with MaliciousPrefix) and withdrawn advisories yield no records
// and no error. Several "affected" entries for the same package are merged
// into one record, since the store keys records by ecosystem, name and ID.
//
// Every returned record satisfies the store's invariants: strings are valid
// UTF-8 without NUL. A summary that is not is cleaned; an affected package
// whose name, versions or range events are not is dropped, because a
// mangled name or version could not match anything correctly anyway.
func ParseEntry(data []byte, ecosystem string) ([]meta.MaliciousRecord, error) {
	recs, _, err := parseEntry(data, ecosystem)
	return recs, err
}

// parseEntry is ParseEntry that also returns how many affected entries of
// ecosystem were dropped because their name, versions or ranges were not
// storable (or the name was empty), so ReadArchive can report them: each is
// a malicious package stowhouse will not block.
func parseEntry(data []byte, ecosystem string) ([]meta.MaliciousRecord, int, error) {
	var e entry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, 0, fmt.Errorf("osv: decode record: %w", err)
	}
	if !strings.HasPrefix(e.ID, MaliciousPrefix) || e.Withdrawn != "" {
		return nil, 0, nil
	}
	if !storable(e.ID) {
		return nil, 0, fmt.Errorf("osv: record ID %q is not valid UTF-8 or contains NUL", e.ID)
	}
	var modified time.Time
	if t, err := time.Parse(time.RFC3339Nano, e.Modified); err == nil {
		modified = t.UTC()
	}

	var out []meta.MaliciousRecord
	dropped := 0
	index := map[string]int{}
	seen := map[string]map[string]bool{}
	for _, a := range e.Affected {
		if a.Package.Ecosystem != ecosystem {
			continue
		}
		if a.Package.Name == "" || !affectedStorable(a.Package.Name, a.Versions, a.Ranges) {
			dropped++
			continue
		}
		name := NormalizeName(ecosystem, a.Package.Name)
		i, ok := index[name]
		if !ok {
			i = len(out)
			index[name] = i
			seen[name] = map[string]bool{}
			out = append(out, meta.MaliciousRecord{
				Ecosystem: ecosystem,
				Name:      name,
				ID:        e.ID,
				Summary:   Sanitize(e.Summary, maxSummary),
				Modified:  modified,
			})
		}
		r := &out[i]
		for _, v := range a.Versions {
			if !seen[name][v] {
				seen[name][v] = true
				r.Versions = append(r.Versions, v)
			}
		}
		r.Ranges = append(r.Ranges, a.Ranges...)
	}
	return out, dropped, nil
}

const maxSummary = 1024

func affectedStorable(name string, versions []string, ranges []meta.Range) bool {
	if !storable(name) {
		return false
	}
	for _, v := range versions {
		if !storable(v) {
			return false
		}
	}
	for _, r := range ranges {
		if !storable(r.Type) {
			return false
		}
		for _, ev := range r.Events {
			if !storable(ev.Introduced) || !storable(ev.Fixed) || !storable(ev.LastAffected) || !storable(ev.Limit) {
				return false
			}
		}
	}
	return true
}

func storable(s string) bool {
	return utf8.ValidString(s) && strings.IndexByte(s, 0) < 0
}

// Sanitize returns s as valid UTF-8 without NUL or other control characters
// except tab and newline, cut to at most limit bytes on a character
// boundary, so that it can be stored and logged safely whatever upstream or
// an error message contained.
func Sanitize(s string, limit int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// ArchiveStats describes what ReadArchive found.
type ArchiveStats struct {
	// Entries is the number of files in the archive.
	Entries int
	// Malicious is the number of entries named like a malicious-package
	// advisory ("MAL-*.json") that were read.
	Malicious int
	// Skipped is the number of such entries that could not be used: too
	// large or not valid OSV JSON. They are left out rather than failing
	// the sync, so one bad record cannot freeze the feed.
	Skipped int
	// DroppedAffected is the number of "affected" entries for the
	// ecosystem, in entries that were read, that were left out because the
	// package name was empty or a name, version or range field was not
	// valid UTF-8 or contained NUL. Each is a malicious package the feed
	// lists that stowhouse cannot block, so it is logged and counted.
	DroppedAffected int
	// Vulnerabilities, Unrated and DroppedVulnerable are set only when the
	// vulnerability records were read too (ADR 0072): how many records
	// were kept, how many of those give no severity, and how many
	// "affected" entries were left out as DroppedAffected's are, or
	// because they name only commits. Skipped then counts unusable
	// vulnerability entries as well.
	Vulnerabilities   int
	Unrated           int
	DroppedVulnerable int
}

// ErrEmptyArchive is wrapped by the error from ReadArchive for an archive
// with no entries, which the OSV bucket never serves for a real ecosystem;
// treating it as data would wipe every advisory.
var ErrEmptyArchive = errors.New("osv: archive has no entries")

// ReadArchive reads an OSV bulk export (<ecosystem>/all.zip, one JSON record
// per file) and returns the malicious-package records for ecosystem.
//
// Only entries whose base name starts with MaliciousPrefix and ends in
// ".json" are decompressed, since the OSV bucket names each file after the
// record's ID; ParseEntry checks the ID inside as well. Each entry is read
// through a limit of maxEntry bytes (DefaultMaxEntryBytes when not
// positive). Records for the same package and ID found in more than one
// entry are kept once, the last one read.
func ReadArchive(r io.ReaderAt, size int64, ecosystem string, maxEntry int64) ([]meta.MaliciousRecord, ArchiveStats, error) {
	recs, _, st, err := readArchive(r, size, ecosystem, maxEntry, false)
	return recs, st, err
}

// readArchive is ReadArchive that, with vulnerabilities, also decompresses
// every other ".json" entry and returns the vulnerability records.
func readArchive(r io.ReaderAt, size int64, ecosystem string, maxEntry int64, vulnerabilities bool) ([]meta.MaliciousRecord, []meta.VulnerabilityRecord, ArchiveStats, error) {
	var st ArchiveStats
	if maxEntry <= 0 {
		maxEntry = DefaultMaxEntryBytes
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, nil, st, fmt.Errorf("osv: open archive: %w", err)
	}
	st.Entries = len(zr.File)
	if st.Entries == 0 {
		return nil, nil, st, ErrEmptyArchive
	}

	var out records[meta.MaliciousRecord]
	var vulns records[meta.VulnerabilityRecord]
	// One buffer serves every entry: decoding copies what it keeps.
	var buf bytes.Buffer
	for _, f := range zr.File {
		base := path.Base(f.Name)
		malicious := strings.HasPrefix(base, MaliciousPrefix)
		if !malicious && !vulnerabilities || !strings.HasSuffix(base, ".json") || f.FileInfo().IsDir() {
			continue
		}
		if malicious {
			st.Malicious++
		}
		data, err := readEntry(&buf, f, maxEntry)
		if err != nil {
			st.Skipped++
			continue
		}
		if !malicious {
			recs, dropped, err := ParseVulnerability(data, ecosystem)
			if err != nil {
				st.Skipped++
				continue
			}
			st.DroppedVulnerable += dropped
			for _, rec := range recs {
				vulns.put(rec.Name, rec.ID, rec)
			}
			continue
		}
		recs, dropped, err := parseEntry(data, ecosystem)
		if err != nil {
			st.Skipped++
			continue
		}
		st.DroppedAffected += dropped
		for _, rec := range recs {
			out.put(rec.Name, rec.ID, rec)
		}
	}
	st.Vulnerabilities = len(vulns.list)
	for _, v := range vulns.list {
		if v.Severity == meta.SeverityUnknown {
			st.Unrated++
		}
	}
	return out.list, vulns.list, st, nil
}

// records collects records, the last one put for a package and ID in the
// place of the first.
type records[T any] struct {
	list  []T
	index map[[2]string]int
}

func (r *records[T]) put(name, id string, rec T) {
	k := [2]string{name, id}
	if i, ok := r.index[k]; ok {
		r.list[i] = rec
		return
	}
	if r.index == nil {
		r.index = map[[2]string]int{}
	}
	r.index[k] = len(r.list)
	r.list = append(r.list, rec)
}

// readEntry reads f into buf and returns its content, valid until buf is
// used again.
func readEntry(buf *bytes.Buffer, f *zip.File, maxEntry int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(maxEntry) { //nolint:gosec // readArchive makes maxEntry positive.
		return nil, fmt.Errorf("osv: %s declares %d bytes, limit %d", f.Name, f.UncompressedSize64, maxEntry)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("osv: open %s: %w", f.Name, err)
	}
	defer rc.Close()
	buf.Reset()
	if _, err := buf.ReadFrom(io.LimitReader(rc, maxEntry+1)); err != nil {
		return nil, fmt.Errorf("osv: read %s: %w", f.Name, err)
	}
	if int64(buf.Len()) > maxEntry {
		return nil, fmt.Errorf("osv: %s is larger than %d bytes", f.Name, maxEntry)
	}
	return buf.Bytes(), nil
}

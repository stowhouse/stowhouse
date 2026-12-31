package pypi

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/policy"
)

// errMalformed is wrapped by errors for an upstream project page that is not
// the PEP 691 JSON shape.
var errMalformed = errors.New("pypi: malformed simple API document")

// newDecoder returns the decoder every pass uses. jsontext's defaults reject
// duplicate object member names and invalid UTF-8, so stowhouse and the
// client can never read different values from one document.
func newDecoder(r io.Reader) *jsontext.Decoder { return jsontext.NewDecoder(r) }

// projectStatus is a PEP 792 project status.
type projectStatus struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// release is what the first pass learns about one version (by versionKey).
type release struct {
	// published is the earliest upload-time among the version's files, or
	// zero when none of them has one.
	published time.Time
	// files are the version's files in document order, each with its own
	// upload-time, which per-file min-age judges.
	files []fileStamp
	// attested is set when a file lists a provenance URL, and unknown
	// when a file says nothing about one (attestationHint).
	attested, unknown bool
}

// attestationHint is what a version's files say about its attestations,
// the provenance rules' metadata hint: present when any file lists a
// provenance URL, none when every file says it has none, unknown
// otherwise.
func (r *release) attestationHint() policy.AttestationHint {
	switch {
	case r.attested:
		return policy.AttestationPresent
	case r.unknown:
		return policy.AttestationUnknown
	}
	return policy.AttestationNone
}

// fileStamp is one file's name and upload-time (zero when it has none).
type fileStamp struct {
	name     string
	uploaded time.Time
}

// summary is what the first pass over a project page learns. Its size is
// proportional to the number of files and versions (a file name and time
// each, and a version string and time per version), never to the document's
// size: each file object is decoded alone and dropped.
type summary struct {
	// name is the top-level "name".
	name string
	// lastSerial is meta._last-serial, when it is an integer.
	lastSerial *int64
	// status is "project-status", when present.
	status *projectStatus
	// versions is the PEP 700 "versions" list, nil when absent.
	versions []string
	// releases holds every version with at least one attributable file, by
	// versionKey; order lists their keys in first-seen order.
	releases map[string]*release
	order    []string
	// target is the file the caller asked scan to find, or nil; targetKey
	// is its versionKey ("" when its name has no readable version).
	target    *fileEntry
	targetKey string
}

// scan reads a whole project page of project (a normalised name) and returns
// its summary; when target is not "", it also returns that file's entry. It
// checks the document is well formed: one JSON object with nothing after it,
// with meta.api-version of major version 1, a "files" array of file objects
// with the types PEP 691 and 700 give their members, no file name twice, and
// "versions" (if present) an array of strings. Because the second pass reads
// the same bytes (verified against the same digest), a document scan accepts
// cannot fail to parse in the second pass.
//
// Files whose name has no version this proxy can read (see fileVersion) are
// skipped: they are never listed or served.
func scan(r io.Reader, project, target string) (*summary, error) {
	dec := newDecoder(r)
	s := &summary{releases: map[string]*release{}}
	seen := map[string]struct{}{}
	var haveMeta, haveFiles bool
	err := members(dec, func(name string) error {
		switch name {
		case "meta":
			haveMeta = true
			return s.scanMeta(dec)
		case "name":
			if dec.PeekKind() != '"' {
				return fmt.Errorf("%w: name is not a string", errMalformed)
			}
			tok, err := dec.ReadToken()
			s.name = tok.String()
			return err
		case "project-status":
			return s.scanStatus(dec)
		case "versions":
			return s.scanVersions(dec)
		case "files":
			haveFiles = true
			return elements(dec, func() error {
				raw, err := dec.ReadValue()
				if err != nil {
					return err
				}
				f, err := decodeFile(raw)
				if err != nil {
					return err
				}
				if _, dup := seen[f.filename]; dup {
					return fmt.Errorf("%w: file %q is listed twice", errMalformed, f.filename)
				}
				seen[f.filename] = struct{}{}
				ver, ok := fileVersion(project, f.filename)
				key := ""
				if ok {
					key = versionKey(ver)
					s.addFile(key, &f)
				}
				if target != "" && f.filename == target {
					s.target, s.targetKey = &f, key
				}
				return nil
			})
		default:
			return dec.SkipValue()
		}
	})
	if err != nil {
		return nil, err
	}
	if err := end(dec); err != nil {
		return nil, err
	}
	switch {
	case !haveMeta:
		return nil, fmt.Errorf("%w: no meta.api-version", errMalformed)
	case !haveFiles:
		return nil, fmt.Errorf("%w: no files", errMalformed)
	}
	return s, nil
}

func (s *summary) addFile(key string, f *fileEntry) {
	r, ok := s.releases[key]
	if !ok {
		r = &release{}
		s.releases[key] = r
		s.order = append(s.order, key)
	}
	r.files = append(r.files, fileStamp{name: f.filename, uploaded: f.uploaded})
	if !f.uploaded.IsZero() && (r.published.IsZero() || f.uploaded.Before(r.published)) {
		r.published = f.uploaded
	}
	r.attested = r.attested || f.attested == policy.AttestationPresent
	r.unknown = r.unknown || f.attested == policy.AttestationUnknown
}

func (s *summary) scanMeta(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '{' {
		return fmt.Errorf("%w: meta is not an object", errMalformed)
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	var m struct {
		APIVersion string          `json:"api-version"`
		LastSerial json.RawMessage `json:"_last-serial"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%w: meta: %w", errMalformed, err)
	}
	if major, _, _ := strings.Cut(m.APIVersion, "."); major != "1" {
		return fmt.Errorf("%w: unsupported api-version %q (stowhouse reads 1.x)", errMalformed, m.APIVersion)
	}
	var n int64
	if json.Unmarshal(m.LastSerial, &n) == nil {
		s.lastSerial = &n
	}
	return nil
}

func (s *summary) scanStatus(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	var st projectStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("%w: project-status: %w", errMalformed, err)
	}
	if st.Status != "" {
		s.status = &st
	}
	return nil
}

func (s *summary) scanVersions(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	s.versions = []string{}
	return elements(dec, func() error {
		if dec.PeekKind() != '"' {
			return fmt.Errorf("%w: versions holds a non-string", errMalformed)
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return err
		}
		s.versions = append(s.versions, tok.String())
		return nil
	})
}

// fileEntry is one file of a project page, with the members stowhouse keeps.
type fileEntry struct {
	filename string
	// url is the upstream URL, possibly relative to the page.
	url string
	// hashes holds the usable digests: lowercase algorithm names mapped to
	// lowercase hex.
	hashes map[string]string
	// requiresPython is the requires-python value, or nil.
	requiresPython *string
	// yanked and yankedReason are PEP 592's yanked.
	yanked       bool
	yankedReason string
	// metadata reports PEP 658 core metadata is available at url+".metadata",
	// with metadataHashes (possibly empty) its digests.
	metadata       bool
	metadataHashes map[string]string
	gpgSig         *bool
	size           *int64
	// uploadTime is the raw upload-time when it parses, uploaded its value.
	uploadTime string
	uploaded   time.Time
	// provenance is PEP 740's provenance URL (possibly relative to the
	// page), "" without one; attested says what the page says about the
	// file's attestations: present with a URL, none for an explicit null,
	// unknown when the member is absent (an index without PEP 740) or of
	// another type.
	provenance string
	attested   policy.AttestationHint
}

// rawFile is a file object as PEP 691, 700 and 714 define it. PyPI writes
// core metadata availability under three names over the specification's
// history; the newest present wins.
type rawFile struct {
	Filename             string            `json:"filename"`
	URL                  string            `json:"url"`
	Hashes               map[string]string `json:"hashes"`
	RequiresPython       *string           `json:"requires-python"`
	Yanked               json.RawMessage   `json:"yanked"`
	CoreMetadata         json.RawMessage   `json:"core-metadata"`
	DistInfoMetadata     json.RawMessage   `json:"dist-info-metadata"`
	DataDistInfoMetadata json.RawMessage   `json:"data-dist-info-metadata"`
	GPGSig               *bool             `json:"gpg-sig"`
	Size                 *int64            `json:"size"`
	UploadTime           *string           `json:"upload-time"`
	Provenance           json.RawMessage   `json:"provenance"`
}

// decodeFile decodes and checks one file object.
func decodeFile(raw jsontext.Value) (fileEntry, error) {
	var rf rawFile
	if err := json.Unmarshal(raw, &rf); err != nil {
		return fileEntry{}, fmt.Errorf("%w: file: %w", errMalformed, err)
	}
	if rf.Filename == "" || rf.URL == "" {
		return fileEntry{}, fmt.Errorf("%w: file without filename or url", errMalformed)
	}
	f := fileEntry{
		filename:       rf.Filename,
		url:            rf.URL,
		hashes:         cleanHashes(rf.Hashes),
		requiresPython: rf.RequiresPython,
		gpgSig:         rf.GPGSig,
		size:           rf.Size,
	}
	var err error
	if f.yanked, f.yankedReason, err = decodeYanked(rf.Yanked); err != nil {
		return fileEntry{}, fmt.Errorf("%w: file %q: %w", errMalformed, rf.Filename, err)
	}
	md := rf.CoreMetadata
	if isAbsent(md) {
		md = rf.DistInfoMetadata
	}
	if isAbsent(md) {
		md = rf.DataDistInfoMetadata
	}
	if f.metadata, f.metadataHashes, err = decodeMetadata(md); err != nil {
		return fileEntry{}, fmt.Errorf("%w: file %q: %w", errMalformed, rf.Filename, err)
	}
	if rf.UploadTime != nil {
		if t, err := time.Parse(time.RFC3339Nano, *rf.UploadTime); err == nil {
			f.uploadTime, f.uploaded = *rf.UploadTime, t
		}
	}
	f.provenance, f.attested = decodeProvenance(rf.Provenance)
	return f, nil
}

// decodeProvenance reads PEP 740's provenance member: a non-empty URL
// string is present, null none, and anything else (absent, another type)
// says nothing, so a page from an index that predates PEP 740, or writes
// the member oddly, is still served.
func decodeProvenance(raw json.RawMessage) (string, policy.AttestationHint) {
	if bytes.Equal(raw, []byte("null")) {
		return "", policy.AttestationNone
	}
	var u string
	if len(raw) == 0 || json.Unmarshal(raw, &u) != nil || u == "" {
		return "", policy.AttestationUnknown
	}
	return u, policy.AttestationPresent
}

func isAbsent(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(raw, []byte("null"))
}

// boolean reads a JSON boolean, and reports false for another value.
func boolean(raw json.RawMessage) (b, ok bool) {
	return string(raw) == "true", string(raw) == "true" || string(raw) == "false"
}

// decodeYanked reads PEP 592's yanked: false, true or a reason string.
func decodeYanked(raw json.RawMessage) (bool, string, error) {
	if isAbsent(raw) {
		return false, "", nil
	}
	if b, ok := boolean(raw); ok {
		return b, "", nil
	}
	var reason string
	if err := json.Unmarshal(raw, &reason); err != nil {
		return false, "", errors.New("yanked is neither a boolean nor a string")
	}
	return true, reason, nil
}

// decodeMetadata reads PEP 714's core-metadata: false, true or a hashes
// object.
func decodeMetadata(raw json.RawMessage) (bool, map[string]string, error) {
	if isAbsent(raw) {
		return false, nil, nil
	}
	if b, ok := boolean(raw); ok {
		return b, map[string]string{}, nil
	}
	var h map[string]string
	if err := json.Unmarshal(raw, &h); err != nil {
		return false, nil, errors.New("core-metadata is neither a boolean nor a hashes object")
	}
	return true, cleanHashes(h), nil
}

// cleanHashes keeps the entries of a hashes object that are safe to write
// into a URL fragment and an HTML attribute: an algorithm name of lowercase
// letters and digits, and a non-empty hex digest (lowercased). It changes h,
// and returns it, or an empty map for nil.
func cleanHashes(h map[string]string) map[string]string {
	if h == nil {
		return map[string]string{}
	}
	for k, v := range h {
		if !isAlgorithm(k) || !isHex(v) {
			delete(h, k)
			continue
		}
		h[k] = strings.ToLower(v)
	}
	return h
}

func isAlgorithm(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func isHex(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// members reads one JSON object, calling fn with each member name while the
// decoder is positioned at that member's value. fn must consume the value
// exactly. A value that is not an object fails with errMalformed.
func members(dec *jsontext.Decoder, fn func(name string) error) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return wrapSyntax(err)
	}
	if tok.Kind() != '{' {
		return fmt.Errorf("%w: %s is a JSON %s, want an object", errMalformed, pointer(dec), tok.Kind())
	}
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return wrapSyntax(err)
		}
		if err := fn(tok.String()); err != nil {
			return wrapSyntax(err)
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return wrapSyntax(err)
	}
	return nil
}

// elements reads one JSON array, calling fn while the decoder is positioned
// at each element. fn must consume the element exactly. A value that is not
// an array fails with errMalformed.
func elements(dec *jsontext.Decoder, fn func() error) error {
	tok, err := dec.ReadToken()
	if err != nil {
		return wrapSyntax(err)
	}
	if tok.Kind() != '[' {
		return fmt.Errorf("%w: %s is a JSON %s, want an array", errMalformed, pointer(dec), tok.Kind())
	}
	for dec.PeekKind() != ']' {
		if dec.PeekKind() == 0 {
			_, err := dec.ReadToken()
			return wrapSyntax(err)
		}
		if err := fn(); err != nil {
			return wrapSyntax(err)
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return wrapSyntax(err)
	}
	return nil
}

func pointer(dec *jsontext.Decoder) string {
	if p := dec.StackPointer(); p != "" {
		return string(p)
	}
	return "document"
}

// end checks nothing follows the top-level value.
func end(dec *jsontext.Decoder) error {
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("%w: data after the top-level object", errMalformed)
		}
		return wrapSyntax(err)
	}
	return nil
}

// wrapSyntax marks JSON syntax errors as errMalformed so callers can tell a
// bad document from an I/O failure. An I/O error (including a blob digest
// mismatch) passes through.
func wrapSyntax(err error) error {
	if err == nil || errors.Is(err, errMalformed) {
		return err
	}
	var se *jsontext.SyntacticError
	if errors.As(err, &se) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %w", errMalformed, err)
	}
	return err
}

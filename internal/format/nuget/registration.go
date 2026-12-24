package nuget

import (
	"cmp"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/version"
)

const (
	// pageSize is how many versions a registration page holds, as
	// nuget.org has it.
	pageSize = 64
	// maxListedVersions bounds the versions of one package. The package
	// with the most on nuget.org has a few thousand.
	maxListedVersions = 50000
	// maxPages bounds the pages of an upstream's registration index.
	maxPages = 2000
)

// text is a JSON string, or "" for any other JSON value: a field that only
// describes a package is not worth failing it for.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*t = text(s)
	}
	return nil
}

// texts are strings that feeds write as an array or as one string:
// authors and tags, and a resource's @type.
type texts []string

func (t *texts) UnmarshalJSON(b []byte) error {
	var list []text
	if json.Unmarshal(b, &list) == nil {
		for _, s := range list {
			if s != "" {
				*t = append(*t, string(s))
			}
		}
		return nil
	}
	var s text
	if _ = json.Unmarshal(b, &s); s != "" {
		*t = texts{string(s)}
	}
	return nil
}

// words are t's words: tags in one string are separated by spaces, commas
// or semicolons.
func (t texts) words() []string {
	var out []string
	for _, s := range t {
		out = append(out, strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == ';' })...)
	}
	return out
}

// lenient is a JSON value of type T, or nothing for one that is not.
type lenient[T any] struct{ v T }

func (l *lenient[T]) UnmarshalJSON(b []byte) error {
	var v T
	if json.Unmarshal(b, &v) == nil {
		l.v = v
	}
	return nil
}

func (l lenient[T]) MarshalJSON() ([]byte, error) { return json.Marshal(l.v) }

type dependencyGroup struct {
	TargetFramework text         `json:"targetFramework,omitempty"`
	Dependencies    []dependency `json:"dependencies,omitempty"`
}

type dependency struct {
	ID    text `json:"id"`
	Range text `json:"range,omitempty"`
}

type vulnerability struct {
	AdvisoryURL text `json:"advisoryUrl"`
	Severity    text `json:"severity"`
}

type deprecation struct {
	Reasons          texts             `json:"reasons,omitempty"`
	Message          text              `json:"message,omitempty"`
	AlternatePackage *alternatePackage `json:"alternatePackage,omitempty"`
}

type alternatePackage struct {
	ID    text `json:"id"`
	Range text `json:"range,omitempty"`
}

// entry is a version as a catalogEntry describes it: the fields NuGet
// clients read. Served metadata holds these and nothing else, whatever an
// upstream adds.
type entry struct {
	URL                      string                     `json:"@id,omitempty"`
	ID                       string                     `json:"id"`
	Version                  string                     `json:"version"`
	Authors                  texts                      `json:"authors,omitempty"`
	Title                    text                       `json:"title,omitempty"`
	Description              text                       `json:"description,omitempty"`
	Summary                  text                       `json:"summary,omitempty"`
	Tags                     texts                      `json:"tags,omitempty"`
	Language                 text                       `json:"language,omitempty"`
	IconURL                  text                       `json:"iconUrl,omitempty"`
	ProjectURL               text                       `json:"projectUrl,omitempty"`
	LicenseExpression        text                       `json:"licenseExpression,omitempty"`
	LicenseURL               text                       `json:"licenseUrl,omitempty"`
	RequireLicenseAcceptance lenient[bool]              `json:"requireLicenseAcceptance"`
	MinClientVersion         text                       `json:"minClientVersion,omitempty"`
	DependencyGroups         lenient[[]dependencyGroup] `json:"dependencyGroups,omitzero"`
	Deprecation              lenient[*deprecation]      `json:"deprecation,omitzero"`
	Vulnerabilities          lenient[[]vulnerability]   `json:"vulnerabilities,omitzero"`
	Listed                   *bool                      `json:"listed,omitempty"`
	Published                text                       `json:"published,omitempty"`
	PackageContent           string                     `json:"packageContent,omitempty"`
	PackageHash              text                       `json:"packageHash,omitempty"`
	PackageHashAlgorithm     text                       `json:"packageHashAlgorithm,omitempty"`
}

// release is one version of a package.
type release struct {
	entry
	parsed version.NuGet
	// key is the canonical version.
	key string
	// published is when the version was published, zero when its feed does
	// not say. A feed that hides the time of an unlisted version behind
	// the year 1900, as nuget.org does, does not say.
	published time.Time
	listed    bool
	// content is the URL of the .nupkg upstream, "" for the conventional
	// one.
	content string
	// catalogURL is the document with the version's full details.
	catalogURL string
	// sha512 is the package's digest, nil when it is not known.
	sha512 []byte
}

// unlistedYear is the year nuget.org gives as the publish time of an
// unlisted version.
const unlistedYear = 1900

// parseTime parses an upstream time: RFC 3339, with or without a zone (UTC
// then). It is zero for anything else and for a time no package was
// published at, in or before unlistedYear.
func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		if t, err = time.Parse("2006-01-02T15:04:05.999999999", s); err != nil {
			return time.Time{}
		}
	}
	if t.UTC().Year() <= unlistedYear {
		return time.Time{}
	}
	return t.UTC()
}

// parseHash returns the SHA-512 a packageHash states, or nil when it
// states none stowhouse can check.
func parseHash(hash, algorithm string) []byte {
	if !strings.EqualFold(algorithm, "SHA512") {
		return nil
	}
	sum, err := base64.StdEncoding.DecodeString(hash)
	if err != nil || len(sum) != sha512.Size {
		return nil
	}
	return sum
}

// upstreamPage is a page of a registration index, or a page document.
type upstreamPage struct {
	URL   string          `json:"@id"`
	Lower string          `json:"lower"`
	Upper string          `json:"upper"`
	Count int             `json:"count"`
	Items json.RawMessage `json:"items"`
}

// inlined reports whether the page has its versions.
func (p *upstreamPage) inlined() bool { return len(p.Items) > 0 && string(p.Items) != "null" }

type upstreamIndex struct {
	Items []upstreamPage `json:"items"`
}

type upstreamLeaf struct {
	CatalogEntry   json.RawMessage `json:"catalogEntry"`
	PackageContent string          `json:"packageContent"`
}

// decode reads one JSON document from r into v. A failure to read r is
// returned as it is, anything else wraps errMalformed.
func decode(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(v); err != nil {
		var syntax *json.SyntaxError
		var typ *json.UnmarshalTypeError
		if errors.As(err, &syntax) || errors.As(err, &typ) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: %w", errMalformed, err)
		}
		return fmt.Errorf("nuget: reading an upstream document: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF { //nolint:errorlint // Token returns io.EOF itself at the end.
		return fmt.Errorf("%w: data after the document", errMalformed)
	}
	return nil
}

// parseIndex reads a registration index, whose pages may lack their items.
func parseIndex(r io.Reader) ([]upstreamPage, error) {
	var idx upstreamIndex
	if err := decode(r, &idx); err != nil {
		return nil, err
	}
	if len(idx.Items) > maxPages {
		return nil, fmt.Errorf("%w: more than %d pages", errMalformed, maxPages)
	}
	return idx.Items, nil
}

// skipped counts the versions of an upstream's metadata that are left out.
type skipped struct {
	n     int
	first string
}

func (s *skipped) add(why string) {
	if s.n == 0 {
		s.first = why
	}
	s.n++
}

// parseItems returns the versions of a page of package id. A version that
// is another package's, that does not parse or whose entry is not an
// object is left out: it could not be named by a client.
func parseItems(id string, items json.RawMessage, skip *skipped) ([]*release, error) {
	var leaves []upstreamLeaf
	if err := json.Unmarshal(items, &leaves); err != nil {
		return nil, fmt.Errorf("%w: page items: %w", errMalformed, err)
	}
	out := make([]*release, 0, len(leaves))
	for _, l := range leaves {
		var e entry
		if err := json.Unmarshal(l.CatalogEntry, &e); err != nil {
			skip.add("a version whose catalogEntry is not an object")
			continue
		}
		rel, err := newRelease(id, e)
		if err != nil {
			skip.add(err.Error())
			continue
		}
		rel.content = cmp.Or(l.PackageContent, e.PackageContent)
		out = append(out, rel)
	}
	return out, nil
}

// newRelease is the version e describes, which must be one of package id.
func newRelease(id string, e entry) (*release, error) {
	v, ok := parseVersion(e.Version)
	switch {
	case !ok:
		return nil, fmt.Errorf("version %.100q", e.Version)
	case !validID(e.ID) || NormalizeID(e.ID) != id:
		return nil, fmt.Errorf("an entry of package %.100q", e.ID)
	}
	rel := &release{entry: e, parsed: v, key: v.String(), catalogURL: e.URL, sha512: parseHash(string(e.PackageHash), string(e.PackageHashAlgorithm))}
	rel.published = parseTime(string(e.Published))
	if e.Listed != nil {
		rel.listed = *e.Listed
	} else {
		// A feed without the field may still hide the time.
		rel.listed = e.Published == "" || !rel.published.IsZero()
	}
	return rel, nil
}

// merge sorts versions in NuGet's order and keeps the first of equal ones.
func merge(rels []*release) []*release {
	slices.SortStableFunc(rels, func(a, b *release) int { return a.parsed.Compare(b.parsed) })
	return slices.CompactFunc(rels, func(a, b *release) bool { return a.key == b.key })
}

// find returns the version of rels, in order, with the canonical form key.
func find(rels []*release, key string) *release {
	for _, r := range rels {
		if r.key == key {
			return r
		}
	}
	return nil
}

// licences are the licences e declares: its SPDX expression, which feeds
// that predate the field also give as a licenses.nuget.org URL. A licence
// given as a file or as any other URL is unknown.
func (e *entry) licences() []string {
	if e.LicenseExpression != "" {
		return []string{string(e.LicenseExpression)}
	}
	u, err := url.Parse(string(e.LicenseURL))
	if err != nil || !strings.EqualFold(u.Host, "licenses.nuget.org") {
		return nil
	}
	if expr := strings.TrimPrefix(u.Path, "/"); expr != "" {
		return []string{expr}
	}
	return nil
}

// flatVersion is a version as the flat container lists it: normalised, in
// lowercase.
func (r *release) flatVersion() string { return strings.ToLower(r.parsed.Normalized()) }

// The documents stowhouse serves.

type servedIndex struct {
	URL   string       `json:"@id"`
	Type  []string     `json:"@type"`
	Count int          `json:"count"`
	Items []servedPage `json:"items"`
}

type servedPage struct {
	URL    string       `json:"@id"`
	Type   string       `json:"@type"`
	Count  int          `json:"count"`
	Lower  string       `json:"lower"`
	Upper  string       `json:"upper"`
	Parent string       `json:"parent"`
	Items  []servedItem `json:"items"`
}

type servedItem struct {
	URL            string `json:"@id"`
	Type           string `json:"@type"`
	CatalogEntry   entry  `json:"catalogEntry"`
	PackageContent string `json:"packageContent"`
	Registration   string `json:"registration"`
}

// servedLeaf is one version's document. It is both what the protocol
// calls the registration leaf and, since its catalogEntry is itself, the
// catalog leaf, with the publish time and the hash: another stowhouse
// that proxies this one reads them there.
type servedLeaf struct {
	entry
	Type         []string `json:"@type"`
	CatalogEntry string   `json:"catalogEntry"`
	Created      string   `json:"created,omitempty"`
	Registration string   `json:"registration"`
}

// urls writes the URLs of a repository's documents; base ends in '/'.
type urls struct{ base string }

func (u urls) index(id string) string { return joinURL(u.base+registrationDir, id, "index.json") }

func (u urls) leaf(r *release) string {
	return joinURL(u.base+registrationDir, NormalizeID(r.ID), r.flatVersion()+".json")
}

func (u urls) content(r *release) string {
	id, v := NormalizeID(r.ID), r.flatVersion()
	return joinURL(u.base+flatDir, id, v, packageFile(id, v))
}

// served is r's entry as stowhouse serves it: with its own URLs, and the
// hash where it is known.
func (u urls) served(r *release) entry {
	e := r.entry
	e.URL, e.PackageContent = u.leaf(r), u.content(r)
	listed := r.listed
	e.Listed = &listed
	e.PackageHash, e.PackageHashAlgorithm = "", ""
	if r.sha512 != nil {
		e.PackageHash, e.PackageHashAlgorithm = text(base64.StdEncoding.EncodeToString(r.sha512)), "SHA512"
	}
	return e
}

// renderIndex writes the registration index of package id with rels, which
// are in order.
func (u urls) renderIndex(id string, rels []*release) ([]byte, error) {
	idx := servedIndex{URL: u.index(id), Type: []string{"catalog:CatalogRoot", "PackageRegistration", "catalog:Permalink"}, Items: []servedPage{}}
	for page := range slices.Chunk(rels, pageSize) {
		lower, upper := page[0].parsed.Normalized(), page[len(page)-1].parsed.Normalized()
		p := servedPage{URL: idx.URL + "#page/" + lower + "/" + upper, Type: "catalog:CatalogPage", Count: len(page),
			Lower: lower, Upper: upper, Parent: idx.URL}
		for _, r := range page {
			p.Items = append(p.Items, servedItem{URL: u.leaf(r), Type: "Package", CatalogEntry: u.served(r), PackageContent: u.content(r), Registration: idx.URL})
		}
		idx.Items = append(idx.Items, p)
	}
	idx.Count = len(idx.Items)
	return json.Marshal(idx)
}

// renderLeaf writes the document of one version. created is its publish
// time, zero when unknown.
func (u urls) renderLeaf(r *release, created time.Time) ([]byte, error) {
	l := servedLeaf{entry: u.served(r), Type: []string{"Package", "PackageDetails", "catalog:Permalink"},
		CatalogEntry: u.leaf(r), Registration: u.index(NormalizeID(r.ID))}
	if !created.IsZero() {
		l.Created = created.UTC().Format(time.RFC3339Nano)
	}
	return json.Marshal(l)
}

// renderVersions writes the flat container's version list.
func renderVersions(rels []*release) ([]byte, error) {
	out := struct {
		Versions []string `json:"versions"`
	}{Versions: make([]string, 0, len(rels))}
	for _, r := range rels {
		out.Versions = append(out.Versions, r.flatVersion())
	}
	return json.Marshal(out)
}

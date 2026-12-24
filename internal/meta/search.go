package meta

import (
	"context"
	"strings"
	"time"
	"unicode"
)

// SearchEntry is what package search knows about one package of one
// repository (ADR 0026): what the repository has published (hosted) or
// what stowhouse has seen of it upstream (a proxy's cached metadata). It is
// never more than that: search covers the packages stowhouse has seen, not
// every package upstream has.
//
// Invariants: Repo, Ecosystem and Name are non-empty; every string,
// including each keyword, is storable; UpdatedAt is non-zero.
type SearchEntry struct {
	Repo string
	// Ecosystem is the repository's format (config.FormatNPM, ...), the
	// Ecosystem of the package's coordinates.
	Ecosystem string
	// Name is the package name as the ecosystem spells it (an npm name
	// with its scope, a normalized PyPI project, a Go module path, a
	// generic file path).
	Name string
	// Version is the package's current version as last seen: the
	// published version, or upstream's "latest". PutSearchEntry with ""
	// keeps the stored one.
	Version string
	// Description is the package's one-line summary, or "".
	Description string
	// Keywords are the package's keywords, in the order given. Empty and
	// nil are equivalent; an entry read back has nil when there are none.
	Keywords []string
	// UpdatedAt is when the entry was last written or, for one made from
	// what a hosted repository holds rather than by a publish, when the
	// newest of those versions was published. No version published later
	// than UpdatedAt is described by the entry.
	UpdatedAt time.Time
	// Member is set only on a result found through a group of
	// SearchQuery.Groups, whose name Repo then is: the member repository
	// that holds the entry. PutSearchEntry ignores it.
	Member string
}

// SearchGroup is a group repository searched under its own name.
type SearchGroup struct {
	Name string
	// Members are the repositories searched for it, in the group's order.
	Members []string
}

// SearchQuery selects search entries for SearchPackages.
type SearchQuery struct {
	// Text is the query: words all of which must match a word of the
	// name, keywords or description, and -word for a word that must not
	// (see ParseSearchText). A package also matches when the whole Text,
	// at least MinSubstringBytes long, is a substring of its name with
	// ASCII case folded (SearchFold), so a partial name finds it. Empty,
	// or only spaces, matches every entry. Text is at most
	// MaxSearchTextBytes long and has at most MaxSearchTerms words
	// (ValidateSearchText). Postgres with the pg_trgm extension also
	// matches names similar to such a Text (postgres_search.go).
	Text string
	// Repos are the repositories searched, the only ones whose entries can
	// be returned. Callers pass the repositories the principal may read;
	// none returns nothing, so a caller that failed to compute them fails
	// closed.
	Repos []string
	// Groups are searched too, each under its own name (ADR 0063): a
	// match in a member is returned with the group as its Repo and the
	// member in Member. A package several members of one group hold is one
	// result, the first member's that matches, and is counted once by
	// Offset and Limit. A repository in both Repos and a group is found
	// under each name.
	Groups []SearchGroup
	// Ecosystem, when set, returns only entries of that ecosystem.
	Ecosystem string
	// Sort is one of SearchSorts, reversed with Desc; "" is the best match
	// first. Ties are broken by name, then repository.
	Sort ListSort
	Desc bool
	// Offset skips that many matches; Limit caps the number returned, 0
	// or negative meaning DefaultSearchLimit.
	Offset int
	Limit  int
}

// DefaultSearchLimit is SearchPackages' page size when SearchQuery.Limit is
// not positive.
const DefaultSearchLimit = 20

// Bounds on a search query, so that one request cannot make the database
// build an arbitrarily large text search query or scan every name for a
// one-letter substring.
const (
	// MaxSearchTextBytes bounds SearchQuery.Text.
	MaxSearchTextBytes = 256
	// MaxSearchTerms bounds the words of SearchQuery.Text, included and
	// excluded together.
	MaxSearchTerms = 32
	// MinSubstringBytes is the shortest Text matched as a substring of
	// names; a shorter one matches by words only.
	MinSubstringBytes = 3
)

// ValidateSearchText returns an error wrapping ErrInvalid when text is
// longer than MaxSearchTextBytes or has more than MaxSearchTerms words.
func ValidateSearchText(text string) error {
	if len(text) > MaxSearchTextBytes {
		return invalid("search text is longer than %d bytes", MaxSearchTextBytes)
	}
	if inc, exc := ParseSearchText(text); len(inc)+len(exc) > MaxSearchTerms {
		return invalid("search text has more than %d words", MaxSearchTerms)
	}
	return nil
}

// Search is the package search index (ADR 0026).
type Search interface {
	// PutSearchEntry inserts or replaces the entry with the same Repo and
	// Name. An empty Version keeps the version already stored.
	PutSearchEntry(ctx context.Context, e SearchEntry) error
	// DeleteSearchEntry removes the entry. Deleting a missing entry
	// succeeds.
	DeleteSearchEntry(ctx context.Context, repo, name string) error
	// SearchPackages returns the entries of q.Repos (and, under the
	// group's name, of the members of q.Groups) matching q, best match
	// first: an exact name match (ignoring case), then a name starting with
	// the text, then by relevance (and, in Postgres with pg_trgm, by the
	// name's trigram similarity to the text), then by name and repository
	// in byte order. A query string that is not storable matches nothing; one
	// over the bounds fails with ErrInvalid (ValidateSearchText).
	SearchPackages(ctx context.Context, q SearchQuery) ([]SearchEntry, error)
	// DeleteSearchEntries removes every entry of repository repo, when
	// the repository is deleted or created anew, so that a repository
	// never shows its predecessor's packages.
	DeleteSearchEntries(ctx context.Context, repo string) error
	// ListUnindexedPackages returns the distinct names, in byte order and
	// after the name after, under which repo has cached artifacts of
	// ecosystem but no search entry, at most limit of them
	// (DefaultPackageLimit when limit is not positive).
	ListUnindexedPackages(ctx context.Context, repo, ecosystem, after string, limit int) ([]string, error)
	// ListUnindexedHosted is ListUnindexedPackages of hosted repository
	// repo: the names of the packages it holds a version of, or a file
	// without one, that have no search entry or were published to later
	// than theirs says (SearchEntry.UpdatedAt).
	ListUnindexedHosted(ctx context.Context, repo, after string, limit int) ([]string, error)
}

// Validate reports a broken invariant of the entry with an error wrapping
// ErrInvalid.
func (e SearchEntry) Validate() error {
	switch {
	case e.Repo == "" || e.Ecosystem == "" || e.Name == "":
		return invalid("search entry needs a repository, an ecosystem and a name")
	case e.UpdatedAt.IsZero():
		return invalid("search entry %s %q has no update time", e.Repo, e.Name)
	}
	fields := []string{"repo", e.Repo, "ecosystem", e.Ecosystem, "name", e.Name, "version", e.Version, "description", e.Description}
	for _, k := range e.Keywords {
		fields = append(fields, "keyword", k)
	}
	return checkStorable("search entry", fields...)
}

// SearchTerms returns the words a package name is indexed under besides
// itself: the name lowercased with every run of characters that are not
// letters or digits replaced by a space, so that "@acme/widget-core" is
// found by "widget" and "github.com/acme/tool" by "acme". Both stores use
// it, so they agree on what a name matches.
func SearchTerms(name string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), " ")
}

// ParseSearchText splits a query into the words an entry must match and
// those it must not: each whitespace-separated token is reduced to its
// SearchTerms words, which go to exclude when the token starts with "-"
// and to include otherwise. Quotes only group words: a "quoted phrase"
// matches as its words in any order. Both stores use it, so they agree on
// what a query means.
func ParseSearchText(text string) (include, exclude []string) {
	for _, tok := range strings.Fields(text) {
		neg := strings.HasPrefix(tok, "-")
		for _, w := range strings.Fields(SearchTerms(tok)) {
			if neg {
				exclude = append(exclude, w)
			} else {
				include = append(include, w)
			}
		}
	}
	return include, exclude
}

// SearchFold lowercases the ASCII letters of s and leaves every other
// byte as it is: the case folding of a name match (exact, prefix and
// substring), the one Postgres's lower() applies to a COLLATE "C" column.
// Word matching folds every letter (SearchTerms), so "Ünïcode" is found by
// the word "ünïcode" but not by the substring "ünï" (ADR 0026).
func SearchFold(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// likePattern returns s with the LIKE wildcards % and _ and the escape
// character \ escaped, for a LIKE pattern that matches s literally.
func likePattern(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// PruneSearchEntry removes the search entry of package name in hosted
// repository repo when the package has no version and no file left, after
// a deletion: a package unpublished entirely is no longer found, while a
// claim on its name (HostedClaim) stays. A publish racing the check may
// lose its entry until it is next published; it is never served wrongly,
// as search only finds packages and every read is decided on its own.
func PruneSearchEntry(ctx context.Context, h Hosted, s Search, repo, name string) error {
	versions, err := h.ListHostedVersions(ctx, repo, name)
	if err != nil || len(versions) > 0 {
		return err
	}
	files, err := h.ListHostedFiles(ctx, HostedFileFilter{Repo: repo, Name: name, Limit: 1})
	if err != nil || len(files) > 0 {
		return err
	}
	return s.DeleteSearchEntry(ctx, repo, name)
}

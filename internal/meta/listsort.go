package meta

import "slices"

// ListSort is an order of a list the store reads whole before it cuts a
// page out of it: the package search, the SBOM index and the component
// search (ADR 0095). Each list takes some of them; "" is its own order.
// Text is compared by bytes, versions too: "10" sorts before "9". Ties are
// broken so that the order is total, and a page therefore neither repeats
// nor skips a row while the list does not change.
type ListSort string

// The orders of a list.
const (
	SortName       ListSort = "name"
	SortVersion    ListSort = "version"
	SortRepository ListSort = "repository"
	SortCreated    ListSort = "created"
	SortUpdated    ListSort = "updated"
)

// The orders each list takes.
var (
	SearchSorts    = []ListSort{SortName, SortRepository, SortUpdated}
	SBOMSorts      = []ListSort{SortName, SortVersion, SortRepository, SortCreated}
	ComponentSorts = []ListSort{SortName, SortVersion, SortRepository, SortCreated}
)

// checkSort checks that s is "" or one of allowed.
func checkSort(s ListSort, allowed []ListSort) error {
	if s != "" && !slices.Contains(allowed, s) {
		return invalid("sort %q is not one of %q", string(s), allowed)
	}
	return nil
}

// sortSQL returns the ORDER BY of s: the column of s in cols, descending
// with desc, then ties, which make the order total. Without s it is ties
// alone.
func sortSQL(s ListSort, desc bool, cols map[ListSort]string, ties string) string {
	col, ok := cols[s]
	if !ok {
		return ties
	}
	if desc {
		col += " DESC"
	}
	return col + ", " + ties
}

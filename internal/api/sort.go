package api

import (
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// parseSort reads a sort parameter: one of keys, or one with "-" before it
// for the reverse. "" is "", the list's own order. Every list that takes one
// spells it so (ADR 0095).
func parseSort[K ~string](v string, keys []K) (key K, desc bool, err error) {
	if v == "" {
		return "", false, nil
	}
	name, desc := strings.CutPrefix(v, "-")
	if !slices.Contains(keys, K(name)) {
		return "", false, &InvalidError{Field: "sort", Msg: fmt.Sprintf(`must be one of %q, or one with "-" before it`, keys)}
	}
	return K(name), desc, nil
}

// createdSorts are the orders of a list that is read by its ids, a page
// continuing where the last ended.
var createdSorts = []meta.ListSort{meta.SortCreated}

// parseCreatedSort reads the sort parameter of such a list and reports
// whether it is the oldest first. A page of the newest first continues with
// before, one of the oldest first with after: the cursor of the other order
// is refused, not read as a filter.
func parseCreatedSort(v string, before, after int64) (oldest bool, err error) {
	key, desc, err := parseSort(v, createdSorts)
	if err != nil {
		return false, err
	}
	oldest = key != "" && !desc
	switch {
	case oldest && before != 0:
		return false, &InvalidError{Field: "before", Msg: `continues the order "-created"; "created" continues with after`}
	case !oldest && after != 0:
		return false, &InvalidError{Field: "after", Msg: `continues the order "created"; "-created" continues with before`}
	}
	return oldest, nil
}

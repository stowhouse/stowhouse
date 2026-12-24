package provenance

import (
	"context"
	"slices"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// A PyPI attestation is stored under the version key of the unit that
// holds its file, which is what retention, bundle export and the facts
// sweep match it by: a hosted file's release key (PEP440Release, "1" for
// "1.0.0", as hosted_versions keys the release) and a proxied file's
// PEP 440 version ("1.0.0", as artifacts keys it). Policy judges a file at
// its PEP 440 version, so the attestations of a PyPI file are looked up
// under both (attestationKeys); they are bound to the file by digest and
// name, not by the version they are filed under.

// ReleaseCoordinates are the coordinates a hosted repository stores the
// attestations of a file of c under: for PyPI its release key, for any
// other ecosystem c.
func ReleaseCoordinates(c coord.Coordinates) coord.Coordinates {
	if c.Ecosystem == config.FormatPyPI {
		if r, ok := version.PEP440Release(c.Version); ok {
			c.Version = r
		}
	}
	return c
}

// attestationKeys are the coordinates the attestations of an artifact
// judged at c can be stored under: c and, for a PyPI version that is not
// its own release key, the release key.
func attestationKeys(c coord.Coordinates) []coord.Coordinates {
	if r := ReleaseCoordinates(c); r != c {
		return []coord.Coordinates{c, r}
	}
	return []coord.Coordinates{c}
}

// attestationLister is the store method every attestation reader has.
type attestationLister interface {
	ListAttestations(ctx context.Context, c coord.Coordinates) ([]meta.Attestation, error)
}

// listAttestations returns the attestations stored under every key of c
// (attestationKeys), ordered by ID.
func listAttestations(ctx context.Context, store attestationLister, c coord.Coordinates) ([]meta.Attestation, error) {
	keys := attestationKeys(c)
	rows, err := store.ListAttestations(ctx, keys[0])
	if err != nil || len(keys) == 1 {
		return rows, err
	}
	more, err := store.ListAttestations(ctx, keys[1])
	if err != nil {
		return nil, err
	}
	rows = append(rows, more...)
	slices.SortStableFunc(rows, func(a, b meta.Attestation) int { return int(a.ID - b.ID) })
	return rows, nil
}

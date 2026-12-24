package helm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Promotion out of a proxy's cache (ADR 0035) stores a cached chart in a
// hosted repository as an upload of it would be stored.

// HostedChartPath is where a hosted repository stores version vers of
// chart name, and where a proxy serves it, below the repository root.
func HostedChartPath(name, vers string) string { return chartPath(name, vers) }

// CachedProv reports whether filename, the artifact file name a proxy
// cached a file under, is a provenance file's.
func CachedProv(filename string) bool {
	filename, _, _ = strings.Cut(filename, "#")
	return strings.HasSuffix(filename, ProvSuffix)
}

// ReadCachedChart checks the stored archive d as an upload of version vers
// of chart name and returns the metadata its hosted version is stored
// with.
func ReadCachedChart(ctx context.Context, blobs blob.Store, d blob.Digest, name, vers string) ([]byte, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("helm: reading %s: %w", d, err)
	}
	defer rc.Close()
	m, err := readChart(rc)
	if err != nil {
		return nil, err
	}
	if m.Name != name || m.Version != vers {
		return nil, fmt.Errorf("its Chart.yaml is %s %s", m.Name, m.Version)
	}
	return json.Marshal(m)
}

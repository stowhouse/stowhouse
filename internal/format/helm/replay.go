package helm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// ErrReplay is wrapped by the errors of ReadReplayedChart that are about
// the archive, not about the blob store.
var ErrReplay = errors.New("helm: the chart cannot be stored")

// ReplayedChart is a chart of another repository as a hosted repository
// stores it (ADR 0074).
type ReplayedChart struct {
	Name, Version string
	// Path is the archive's path; its provenance file's is Path +
	// ProvSuffix.
	Path string
	// Metadata is the version's stored metadata.
	Metadata    []byte
	Description string
	Keywords    []string
}

// ReadReplayedChart reads the stored archive d, whose own Chart.yaml says
// which chart and version it is: a file name does not ("a-1-2.tgz").
func ReadReplayedChart(ctx context.Context, blobs blob.Store, d blob.Digest) (ReplayedChart, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return ReplayedChart{}, fmt.Errorf("helm: reading %s: %w", d, err)
	}
	defer rc.Close()
	m, err := readChart(rc)
	if err != nil {
		return ReplayedChart{}, fmt.Errorf("%w: %w", ErrReplay, err)
	}
	c := ReplayedChart{Name: m.Name, Version: m.Version, Path: chartPath(m.Name, m.Version), Description: m.Description, Keywords: m.Keywords}
	if !HostedFilePath(c.Name, c.Version, c.Path) {
		return ReplayedChart{}, fmt.Errorf("%w: chart %.80q version %.80q cannot be served", ErrReplay, m.Name, m.Version)
	}
	c.Metadata, err = json.Marshal(m)
	return c, err
}

// PathGuesses are the paths a hosted repository could keep the archive
// named file (or the archive's provenance file) under: one for each '-'
// that may part the chart's name from its version.
func PathGuesses(file string) []string {
	base, prov := strings.CutSuffix(file, ProvSuffix)
	stem, ok := strings.CutSuffix(base, ".tgz")
	if !ok || strings.Contains(stem, "/") {
		return nil
	}
	var out []string
	for i := range len(stem) {
		if stem[i] != '-' {
			continue
		}
		name, vers := stem[:i], stem[i+1:]
		p := chartPath(name, vers)
		if !HostedFilePath(name, vers, p) {
			continue
		}
		if prov {
			p += ProvSuffix
		}
		out = append(out, p)
	}
	return out
}

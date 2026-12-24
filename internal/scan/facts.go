package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// FactsStore is the part of the metadata store Facts reads.
type FactsStore interface {
	ListSBOMs(ctx context.Context, f meta.SBOMFilter) ([]meta.SBOM, error)
	ListScanResults(ctx context.Context, ids []int64) ([]meta.ScanResult, error)
	ScanGeneration(ctx context.Context) (int64, error)
	ListVEX(ctx context.Context, f meta.VEXFilter) ([]meta.VEXDocument, error)
}

// Evidence is what the vulnerability rule needs from the policy engine's
// facts source (policy.Options.Facts). Facts implements it; the rule
// refuses to build on a facts source that does not.
type Evidence interface {
	policy.Facts
	// Assess returns what the configured scanners last found in the
	// SBOMs of version c (see Facts.Assess).
	Assess(ctx context.Context, c coord.Coordinates, digest string) (Assessment, error)
	// VEX returns the VEX documents that the principals by attached to
	// version c, newest first (meta.VEXDocuments.ListVEX).
	VEX(ctx context.Context, c coord.Coordinates, by []string) ([]meta.VEXDocument, error)
	// ScanGeneration is meta.Scans.ScanGeneration. A VEX document moves it
	// too.
	ScanGeneration(ctx context.Context) (int64, error)
	// Scanners are the configured scanners' names, whose results Assess
	// counts.
	Scanners() []string
}

// Assessment is what the configured scanners last found in a version's
// SBOMs.
type Assessment struct {
	// SBOMs is how many SBOMs the version has that count as evidence of what
	// it contains (meta.SBOM.Trusted).
	SBOMs int
	// Results are the successful latest scans of those SBOMs by
	// configured scanners, ordered by SBOM ID then scanner.
	Results []meta.ScanResult
	// Artifacts are the digests of the artifacts the SBOMs describe, by SBOM
	// ID.
	Artifacts map[int64]blob.Digest
	// Missing is how many (SBOM, configured scanner) pairs have no
	// successful scan: SBOMs times scanners, less len(Results).
	Missing int
	// Upstream are the results for the version's other SBOMs, those an
	// upstream sent along (ADR 0131). They do not make a version scanned.
	Upstream []meta.ScanResult
}

// Facts gives the vulnerability rule the scan results of configured
// scanners, and policy rules the stored scan facts (policy.FactScan). It
// is safe for concurrent use.
type Facts struct {
	store    FactsStore
	scanners []string
}

// NewFacts returns Facts over store for the scanners named; results of any
// other scanner (one removed from the configuration) are ignored.
func NewFacts(store FactsStore, scanners []string) *Facts {
	return &Facts{store: store, scanners: slices.Clone(scanners)}
}

// ScanGeneration implements Evidence.
func (f *Facts) ScanGeneration(ctx context.Context) (int64, error) {
	return f.store.ScanGeneration(ctx)
}

// VEX implements Evidence.
func (f *Facts) VEX(ctx context.Context, c coord.Coordinates, by []string) ([]meta.VEXDocument, error) {
	return f.store.ListVEX(ctx, meta.VEXFilter{Coordinates: c, CreatedBy: by})
}

// Scanners implements Evidence.
func (f *Facts) Scanners() []string { return slices.Clone(f.scanners) }

// Assess implements Evidence. When digest is a sha256 digest
// ("sha256:<hex>"), the SBOMs are those of exactly those bytes (ADR 0036);
// otherwise (none given, or npm's sha512) every SBOM stored for c counts.
func (f *Facts) Assess(ctx context.Context, c coord.Coordinates, digest string) (Assessment, error) {
	sboms, err := f.sboms(ctx, c, digest)
	if err != nil {
		return Assessment{}, err
	}
	return f.assess(ctx, c, sboms)
}

// assess is Assess of the SBOMs sboms of c.
func (f *Facts) assess(ctx context.Context, c coord.Coordinates, sboms []meta.SBOM) (Assessment, error) {
	var a Assessment
	if len(sboms) == 0 {
		return a, nil
	}
	ids := make([]int64, len(sboms))
	trusted := make(map[int64]bool, len(sboms))
	a.Artifacts = make(map[int64]blob.Digest, len(sboms))
	for i, s := range sboms {
		ids[i], a.Artifacts[s.ID], trusted[s.ID] = s.ID, s.ArtifactDigest, s.Trusted()
		if s.Trusted() {
			a.SBOMs++
		}
	}
	rs, err := f.store.ListScanResults(ctx, ids)
	if err != nil {
		return Assessment{}, fmt.Errorf("scan: results of %s: %w", c, err)
	}
	for _, r := range rs {
		switch {
		case !r.Scanned() || !slices.Contains(f.scanners, r.Scanner):
		case trusted[r.SBOMID]:
			a.Results = append(a.Results, r)
		default:
			a.Upstream = append(a.Upstream, r)
		}
	}
	a.Missing = a.SBOMs*len(f.scanners) - len(a.Results)
	return a, nil
}

func (f *Facts) sboms(ctx context.Context, c coord.Coordinates, digest string) ([]meta.SBOM, error) {
	filter := meta.SBOMFilter{Coordinates: c, Limit: meta.MaxStoredSBOMsPerVersion}
	if d, err := blob.ParseDigest(digest); err == nil {
		filter.ArtifactDigest = d
	}
	sboms, err := f.store.ListSBOMs(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("scan: sboms of %s: %w", c, err)
	}
	return sboms, nil
}

// scanFact is the Data of a policy.FactScan fact.
type scanFact struct {
	SBOMID         int64              `json:"sbom_id"`
	Scanner        string             `json:"scanner"`
	Driver         string             `json:"driver"`
	ScannerVersion string             `json:"scanner_version,omitempty"`
	DBVersion      string             `json:"db_version,omitempty"`
	Findings       []meta.ScanFinding `json:"findings"`
}

// StoredFacts implements policy.Facts for policy.FactScan: one fact per
// successful latest scan of the SBOMs Assess counts as evidence (a plugin
// could not tell the others, Assessment.Upstream), its Data the result
// as JSON ({"sbom_id", "scanner", "driver", "scanner_version",
// "db_version", "findings"}). Every other kind has none here.
func (f *Facts) StoredFacts(ctx context.Context, kind policy.FactKind, c coord.Coordinates, digest string) ([]policy.Fact, error) {
	if kind != policy.FactScan {
		return nil, nil
	}
	sboms, err := f.sboms(ctx, c, digest)
	if err != nil {
		return nil, err
	}
	a, err := f.assess(ctx, c, sboms)
	if err != nil {
		return nil, err
	}
	artifact := make(map[int64]string, len(sboms))
	for _, s := range sboms {
		artifact[s.ID] = s.ArtifactDigest.String()
	}
	out := make([]policy.Fact, 0, len(a.Results))
	for _, r := range a.Results {
		data, err := json.Marshal(scanFact{SBOMID: r.SBOMID, Scanner: r.Scanner, Driver: r.Driver, ScannerVersion: r.ScannerVersion,
			DBVersion: r.DBVersion, Findings: r.Findings})
		if err != nil {
			return nil, fmt.Errorf("scan: facts of %s: %w", c, err)
		}
		out = append(out, policy.Fact{Kind: policy.FactScan, Digest: artifact[r.SBOMID], Source: r.Scanner, RecordedAt: r.ScannedAt, Data: data})
	}
	return out, nil
}

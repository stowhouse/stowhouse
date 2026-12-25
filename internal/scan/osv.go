package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
)

// OSVStore is the part of meta.Vulnerabilities the osv driver reads.
type OSVStore interface {
	GetVulnerabilityFeed(ctx context.Context, ecosystem string) (meta.FeedState, error)
	VulnerabilitiesFor(ctx context.Context, ecosystem, name string) ([]meta.VulnerabilityRecord, error)
	VulnerableNames(ctx context.Context, ecosystem string) ([]string, error)
}

// ComponentScanner is a Driver that judges an SBOM by the components
// indexed from it, not by its document: the osv driver. The rescan loop
// calls ScanComponents instead of Scan for one.
type ComponentScanner interface {
	ScanComponents(ctx context.Context, components []meta.SBOMComponent) (Report, error)
}

// errNoOSVData is why the osv driver cannot scan: none of its ecosystems
// has synced. Finding nothing then would read as a clean result.
var errNoOSVData = errors.New("scan: no OSV ecosystem has synced its vulnerability records yet")

// osvScannerVersion is the ScannerVersion of the osv driver's results: the
// version of the matching, to be raised when it changes what it reports.
const osvScannerVersion = "1"

// osvDriver matches the components of an SBOM against the OSV vulnerability
// records stowhouse syncs (ADR 0072), in process (ADR 0140): each component
// with a package URL that names a package of a synced ecosystem
// (osv.FromPURL) is looked up as the osv-vulnerability rule looks up a
// version. A component without such a URL is not judged.
type osvDriver struct {
	name       string
	store      OSVStore
	ecosystems []string

	mu sync.Mutex
	// names are the packages with a record, by ecosystem, as of the
	// database version namesDB: most components have none and need no read.
	names   map[string]map[string]bool
	namesDB string
}

// NewOSVDriver returns the driver of a scanner of config.ScanDriverOSV
// named name, matching against the records in store of ecosystems (the
// synced OSV ecosystems).
func NewOSVDriver(name string, store OSVStore, ecosystems []string) Driver {
	return &osvDriver{name: name, store: store, ecosystems: ecosystems}
}

func (d *osvDriver) Name() string { return d.name }
func (d *osvDriver) Kind() string { return config.ScanDriverOSV }

// DBVersion implements Driver: a digest of the validators of every synced
// ecosystem's export, which changes when a sync stores other records. An
// ecosystem that has never synced has none; when none has, that is an error.
func (d *osvDriver) DBVersion(ctx context.Context) (string, error) {
	h := sha256.New()
	synced := 0
	for _, eco := range d.ecosystems {
		st, err := d.store.GetVulnerabilityFeed(ctx, eco)
		switch {
		case errors.Is(err, meta.ErrNotFound) || err == nil && st.LastSuccess.IsZero():
			continue
		case err != nil:
			return "", fmt.Errorf("scan: OSV feed of %s: %w", eco, err)
		}
		synced++
		stamp := st.ETag + "\x00" + st.LastModified
		if st.ETag == "" && st.LastModified == "" {
			// A mirror without validators: every download is another one.
			stamp = st.LastSuccess.UTC().Format("2006-01-02T15:04:05.000000Z")
		}
		fmt.Fprintf(h, "%s\x00%s\x00%d\x00", eco, stamp, st.Records)
	}
	if synced == 0 {
		return "", errNoOSVData
	}
	return "osv-" + hex.EncodeToString(h.Sum(nil))[:16], nil
}

// Scan implements Driver. The rescan loop never calls it for a
// ComponentScanner.
func (d *osvDriver) Scan(context.Context, []byte) (Report, error) {
	return Report{}, errors.New("scan: the osv driver scans indexed components, not documents")
}

// vulnerable returns the names with a record in each ecosystem, read once
// per database version.
func (d *osvDriver) vulnerable(ctx context.Context) (map[string]map[string]bool, error) {
	db, err := d.DBVersion(ctx)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.names != nil && d.namesDB == db {
		return d.names, nil
	}
	names := make(map[string]map[string]bool, len(d.ecosystems))
	for _, eco := range d.ecosystems {
		list, err := d.store.VulnerableNames(ctx, eco)
		if err != nil {
			return nil, fmt.Errorf("scan: OSV names of %s: %w", eco, err)
		}
		set := make(map[string]bool, len(list))
		for _, n := range list {
			set[n] = true
		}
		names[eco] = set
	}
	d.names, d.namesDB = names, db
	return names, nil
}

// ScanComponents implements ComponentScanner. A finding names the component
// as the SBOM does (for a distribution's package the binary package, though
// the records are about its source) and carries its package URL. A record
// that may cover a version but cannot be evaluated, because the version does
// not parse in its ecosystem's order, reports nothing.
func (d *osvDriver) ScanComponents(ctx context.Context, components []meta.SBOMComponent) (Report, error) {
	names, err := d.vulnerable(ctx)
	if err != nil {
		return Report{}, err
	}
	type key struct{ eco, name string }
	advisories := map[key]*osv.Advisories{}
	findings := []meta.ScanFinding{}
	for _, c := range components {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		p, ok := osv.FromPURL(c.PURL, d.ecosystems)
		if !ok {
			continue
		}
		k := key{p.Ecosystem, osv.NormalizeName(p.Ecosystem, p.Name)}
		if !names[k.eco][k.name] {
			continue
		}
		adv, ok := advisories[k]
		if !ok {
			recs, err := d.store.VulnerabilitiesFor(ctx, k.eco, k.name)
			if err != nil {
				return Report{}, fmt.Errorf("scan: OSV records of %s in %s: %w", k.name, k.eco, err)
			}
			adv = osv.NewAdvisories(k.eco, k.name, recs)
			advisories[k] = adv
		}
		for _, f := range adv.Match(p.Version).Findings {
			f.Package, f.Version, f.PURL = c.Name, c.Version, c.PURL
			if len(f.Aliases) > meta.MaxScanFindingList {
				f.Aliases = f.Aliases[:meta.MaxScanFindingList]
			}
			if len(f.FixedVersions) > meta.MaxScanFindingList {
				f.FixedVersions = f.FixedVersions[:meta.MaxScanFindingList]
			}
			findings = append(findings, f)
		}
	}
	findings, err = finish(findings)
	if err != nil {
		return Report{}, err
	}
	return Report{ScannerVersion: osvScannerVersion, Findings: findings}, nil
}

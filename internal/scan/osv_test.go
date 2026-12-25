package scan

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/sbom"
)

var osvEcosystems = []string{"npm", "Debian:12", "Alpine:v3.19"}

const osvDocument = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
 {"type":"library","name":"libssl3","version":"3.0.11-1~deb12u1","purl":"pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl"},
 {"type":"library","name":"openssl","version":"3.0.11-1~deb12u1","purl":"pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12"},
 {"type":"library","name":"bash","version":"5.2.15-2+b2","purl":"pkg:deb/debian/bash@5.2.15-2%2Bb2?distro=debian-12"},
 {"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"},
 {"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"},
 {"type":"library","name":"musl","version":"1.2.4-r2","purl":"pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.19.1"},
 {"type":"library","name":"django","version":"1.0","purl":"pkg:pypi/django@1.0"},
 {"type":"library","name":"nameless","version":"1.0"}]}`

func (e *env) putDocument(t *testing.T, c, artifact, doc string) meta.SBOM {
	t.Helper()
	co, err := coord.Parse(c)
	if err != nil {
		t.Fatal(err)
	}
	row, _, err := e.ing.Ingest(context.Background(), sbom.Subject{Coordinates: co, ArtifactDigest: blob.Sum([]byte(artifact)),
		Source: meta.SBOMSourceGenerated, Actor: "stowhouse"}, meta.SBOMFormatCycloneDX, strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func (e *env) syncOSV(t *testing.T, eco, etag string, recs ...meta.VulnerabilityRecord) {
	t.Helper()
	for i := range recs {
		recs[i].Ecosystem = eco
	}
	if err := e.store.ReplaceVulnerabilities(context.Background(), eco, recs,
		meta.FeedState{Ecosystem: eco, ETag: etag, LastAttempt: scanT0, LastSuccess: scanT0, Records: len(recs)}); err != nil {
		t.Fatal(err)
	}
}

var scanT0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func ecosystem(fixed string) []meta.Range {
	return []meta.Range{{Type: "ECOSYSTEM", Events: []meta.Event{{Introduced: "0"}, {Fixed: fixed}}}}
}

// TestOSVDriver: the osv driver judges the components indexed from an SBOM
// against the synced records, in each ecosystem's own version order, and
// the rescan loop treats it like any scanner: a result per SBOM, rescanned
// when the records change.
func TestOSVDriver(t *testing.T) {
	e := newEnv(t)
	clk := &clock{t: scanT0}
	cfg := loopConfig()
	cfg.Scanners = []config.Scanner{{Name: "osv", Driver: config.ScanDriverOSV}}
	r, err := New(Options{Config: cfg, Store: e.store, Blobs: e.blobs, OSV: e.store, OSVEcosystems: osvEcosystems, Now: clk.now,
		Metrics: NewMetrics(metrics.NewRegistry())})
	if err != nil {
		t.Fatal(err)
	}
	sb := e.putDocument(t, "oci:library/app@sha256:"+strings.Repeat("a", 64), "manifest", osvDocument)

	// Nothing has synced: the scan fails rather than report a clean image.
	if st := round(t, r); st.Scanned != 0 || st.Failed != 1 {
		t.Fatalf("before any sync: %+v", st)
	}
	if rs := results(t, e, sb.ID); len(rs) != 1 || rs[0].Scanned() || !strings.Contains(rs[0].Error, "no OSV ecosystem has synced") {
		t.Fatalf("before any sync: %+v", rs)
	}

	e.syncOSV(t, "Debian:12", "deb-1",
		// Fixed in a later Debian revision: the tilde sorts before the end.
		meta.VulnerabilityRecord{Name: "openssl", ID: "DSA-5532-1", Aliases: []string{"CVE-2023-5363"}, Ranges: ecosystem("3.0.11-1~deb12u2")},
		// Fixed before the installed version.
		meta.VulnerabilityRecord{Name: "openssl", ID: "DSA-1000-1", Ranges: ecosystem("3.0.9-1")},
		meta.VulnerabilityRecord{Name: "bash", ID: "DSA-2000-1", Severity: meta.SeverityLow, Ranges: ecosystem("5.2.15-2")},
	)
	e.syncOSV(t, "npm", "npm-1",
		meta.VulnerabilityRecord{Name: "lodash", ID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"}, Severity: meta.SeverityHigh,
			Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}, {Fixed: "4.17.21"}}}}},
	)
	e.syncOSV(t, "Alpine:v3.19", "apk-1",
		meta.VulnerabilityRecord{Name: "musl", ID: "ALPINE-CVE-2025-0001", Ranges: ecosystem("1.2.4-r3")},
	)
	clk.add(2 * time.Minute)
	if st := round(t, r); st.Scanned != 1 || st.Failed != 0 {
		t.Fatalf("after the sync: %+v", st)
	}
	rs := results(t, e, sb.ID)
	if len(rs) != 1 || rs[0].Driver != config.ScanDriverOSV || rs[0].ScannerVersion != osvScannerVersion || !strings.HasPrefix(rs[0].DBVersion, "osv-") {
		t.Fatalf("result = %+v", rs)
	}
	type hit struct{ id, pkg, version, purl string }
	got := map[hit]string{}
	for _, f := range rs[0].Findings {
		got[hit{f.ID, f.Package, f.Version, f.PURL}] = f.Severity
	}
	want := map[hit]string{
		// The record is about the source package: both of its binaries
		// have it, each under its own name.
		{"DSA-5532-1", "libssl3", "3.0.11-1~deb12u1", "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl"}: meta.SeverityUnknown,
		{"DSA-5532-1", "openssl", "3.0.11-1~deb12u1", "pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12"}:                  meta.SeverityUnknown,
		{"GHSA-35jh-r3h4-6jhm", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20"}:                                                                meta.SeverityHigh,
		{"ALPINE-CVE-2025-0001", "musl", "1.2.4-r2", "pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.19.1"}:                                     meta.SeverityUnknown,
	}
	if len(got) != len(want) {
		t.Errorf("findings = %+v, want %d", rs[0].Findings, len(want))
	}
	for k, sev := range want {
		if got[k] != sev {
			t.Errorf("finding %+v: severity %q, want %q", k, got[k], sev)
		}
	}
	db := rs[0].DBVersion

	// Nothing changed: nothing is due.
	clk.add(2 * time.Minute)
	if st := round(t, r); st.Scanned+st.Failed != 0 {
		t.Errorf("unchanged records: %+v", st)
	}
	// A sync that stores other records is another database: the SBOM is
	// scanned again, and the fixed advisory is gone.
	e.syncOSV(t, "npm", "npm-2")
	clk.add(2 * time.Minute)
	if st := round(t, r); st.Scanned != 1 {
		t.Errorf("after another sync: %+v", st)
	}
	rs = results(t, e, sb.ID)
	if rs[0].DBVersion == db || len(rs[0].Findings) != 3 {
		t.Errorf("after another sync: db %q (was %q), findings %+v", rs[0].DBVersion, db, rs[0].Findings)
	}
}

// TestOSVDriverConfig: an osv scanner needs the records' store, and runs
// beside program scanners.
func TestOSVDriverConfig(t *testing.T) {
	e := newEnv(t)
	cfg := loopConfig()
	cfg.Scanners = []config.Scanner{{Name: "osv", Driver: config.ScanDriverOSV}}
	if _, err := New(Options{Config: cfg, Store: e.store, Blobs: e.blobs}); err == nil {
		t.Error("New accepted an osv scanner without Options.OSV")
	}
	d := NewOSVDriver("native", e.store, osvEcosystems)
	if d.Name() != "native" || d.Kind() != config.ScanDriverOSV {
		t.Errorf("driver = %s, %s", d.Name(), d.Kind())
	}
	if _, err := d.Scan(context.Background(), []byte(`{}`)); err == nil {
		t.Error("Scan of a document succeeded")
	}
	if _, err := d.DBVersion(context.Background()); err == nil {
		t.Error("DBVersion before any sync succeeded")
	}
}

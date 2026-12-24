package ui_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// sbomFaultStore is the in-memory store whose SBOM listing fails on
// demand.
type sbomFaultStore struct {
	*testutil.Store
	fail, failScans bool
}

func (s *sbomFaultStore) ListScanResults(ctx context.Context, ids []int64) ([]meta.ScanResult, error) {
	if s.failScans {
		return nil, errors.New(faultText + ": ListScanResults")
	}
	return s.Store.ListScanResults(ctx, ids)
}

func (s *sbomFaultStore) ListSBOMs(ctx context.Context, f meta.SBOMFilter) ([]meta.SBOM, error) {
	if s.fail {
		return nil, errors.New(faultText + ": ListSBOMs")
	}
	return s.Store.ListSBOMs(ctx, f)
}

// TestVersionsSBOMs shows the SBOMs of a package's cached files on its
// versions page, with a link to the components as JSON, and nothing of
// an SBOM of other bytes under the same coordinates.
func TestVersionsSBOMs(t *testing.T) {
	var fs *sbomFaultStore
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		fs = &sbomFaultStore{Store: s}
		return fs
	})
	viewer, _ := e.signIn(t, "victor", "viewers")
	const page = "/ui/repositories/npm/versions?package=left-pad"
	c := coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}
	if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "left-pad-1.3.0.tgz"},
		Digest: blob.Sum([]byte("npmleft-pad1.3.0")), Size: 2048, Pin: testutil.PinBlob(t, e.store, blob.Sum([]byte("npmleft-pad1.3.0")))}); err != nil {
		t.Fatal(err)
	}
	expect(t, "no SBOM", e.get(t, page, viewer), http.StatusOK, "Software bills of materials", "No SBOM is stored")

	for _, tt := range []struct{ artifact, tool string }{{"npmleft-pad1.3.0", "syft 1.18.0"}, {"other bytes", "<b>evil</b>"}} {
		row := meta.SBOM{Coordinates: c, ArtifactDigest: blob.Sum([]byte(tt.artifact)), Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6",
			Tool: tt.tool, DocumentDigest: blob.Sum([]byte("doc " + tt.artifact)), DocumentSize: 10, Components: 2, Source: meta.SBOMSourceReferrer,
			CreatedAt: time.Now(), CreatedBy: "ci"}
		row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
		if _, _, err := e.store.PutSBOM(t.Context(), row, []meta.SBOMComponent{{Name: "a"}, {Name: "b"}}); err != nil {
			t.Fatal(err)
		}
	}
	r := e.get(t, page, viewer)
	expect(t, "SBOM", r, http.StatusOK, "CycloneDX 1.6", "syft 1.18.0", "left-pad-1.3.0.tgz", "oci-referrer",
		`href="/api/v1/packages/npm/left-pad/1.3.0/sbom"`)
	if strings.Contains(r.body, "evil") {
		t.Error("the page shows an SBOM of bytes the repository does not hold")
	}
	expect(t, "unscanned", r, http.StatusOK, "Vulnerabilities", "not scanned")

	// The latest scans, by scanner (ADR 0042).
	held, err := e.store.ListSBOMs(t.Context(), meta.SBOMFilter{Coordinates: c, ArtifactDigest: blob.Sum([]byte("npmleft-pad1.3.0"))})
	if err != nil || len(held) != 1 {
		t.Fatalf("sboms = %+v, %v", held, err)
	}
	sid := held[0].ID
	if _, err := e.store.PutScanResult(t.Context(), meta.ScanResult{SBOMID: sid, Scanner: "trivy", Driver: "trivy", DBVersion: "2@x", ScannedAt: time.Now(),
		Findings: []meta.ScanFinding{
			{ID: "CVE-1", Package: "a", Severity: meta.SeverityHigh}, {ID: "CVE-2", Package: "a", Severity: meta.SeverityCritical},
			{ID: "CVE-3", Package: "b", Severity: meta.SeverityHigh},
		}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutScanResult(t.Context(), meta.ScanResult{SBOMID: sid, Scanner: "clean", Driver: "grype", ScannedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.RecordScanFailure(t.Context(), meta.ScanFailure{SBOMID: sid, Scanner: "grype", Driver: "grype", At: time.Now(), Error: "no <database>"}); err != nil {
		t.Fatal(err)
	}
	r = e.get(t, page, viewer)
	expect(t, "scanned", r, http.StatusOK, "trivy: 1 critical, 2 high", `title="database 2@x"`, "clean: none found",
		"grype: not scanned yet", `title="the last scan failed; an admin can see why"`)
	if strings.Contains(r.body, "database&gt;") {
		t.Error("a viewer sees the scanner's error")
	}
	admin, _ := e.signIn(t, "alice", "admins")
	expect(t, "scanned, admin", e.get(t, page, admin), http.StatusOK, `title="no &lt;database&gt;"`)

	fs.failScans = true
	expectInternal(t, "ListScanResults", e.get(t, page, viewer))
	fs.failScans = false

	fs.fail = true
	expectInternal(t, "ListSBOMs", e.get(t, page, viewer))
}

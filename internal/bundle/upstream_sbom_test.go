package bundle

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestUpstreamSBOMs: a bundle leaves out the SBOMs that upstreams sent, and
// one it brings takes the place of the same document from the target's
// upstream (ADR 0131).
func TestUpstreamSBOMs(t *testing.T) {
	s := importableSource(t)
	c := coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"}
	upstreamSBOM(t, s.store, s.blobs, c, `{"bomFormat":"CycloneDX","sent":true}`)
	b := fullExport(s)
	n := 0
	for _, r := range decodeAll(t, b)[record.KindSBOM] {
		sb, _ := r.(*record.SBOM).Meta()
		if !sb.Trusted() {
			t.Errorf("exported %+v", sb)
		}
		if sb.Coordinates == c {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d SBOMs of %s in the bundle, want 1", n, c)
	}

	tg := newTarget(t, importConfig(t, nil, nil))
	upstreamSBOM(t, tg.store, tg.blobs, c, `{"bomFormat":"CycloneDX"}`)
	if _, err := tg.importBytes(b, tg.opts(s.pub)); err != nil {
		t.Fatal(err)
	}
	rows, err := tg.store.ListSBOMs(t.Context(), meta.SBOMFilter{Coordinates: c})
	if err != nil || len(rows) != 1 || rows[0].Source != meta.SBOMSourceUpload || rows[0].CreatedBy != "ci" {
		t.Errorf("SBOMs of the target = %+v, %v", rows, err)
	}
}

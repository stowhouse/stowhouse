package meta

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

var sbomComponents = []SBOMComponent{
	{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0", Licences: []string{"WTFPL"}},
	{Name: "@acme/util", Version: "2.0.0", PURL: "pkg:npm/%40acme/util@2.0.0", Licences: []string{"Apache-2.0 OR MIT", "MIT"}},
	{Name: "requests"},
}

func testSBOM(t *testing.T, c, artifact, document string) SBOM {
	t.Helper()
	return SBOM{
		Coordinates:    mustCoord(t, c),
		ArtifactDigest: blob.Sum([]byte(artifact)),
		Format:         SBOMFormatCycloneDX,
		SpecVersion:    "1.6",
		Name:           "acme-app",
		Tool:           "syft 1.18.0",
		DocumentDigest: blob.Sum([]byte(document)),
		DocumentSize:   int64(len(document)),
		Components:     len(sbomComponents),
		Source:         SBOMSourceUpload,
		CreatedAt:      t0,
		CreatedBy:      "ci",
	}
}

func sbomIDs(ss []SBOM) []int64 {
	out := []int64{}
	for _, s := range ss {
		out = append(out, s.ID)
	}
	return out
}

func testSBOMs(t *testing.T, s Store) {
	ctx := context.Background()
	a := testSBOM(t, "npm:@acme/app@1.0.0", "tarball", "doc-1")
	got, created, err := s.PutSBOM(ctx, a, sbomComponents)
	if err != nil {
		t.Fatal(err)
	}
	want := a
	want.ID, want.CreatedAt = got.ID, us(t0)
	if !created || got.ID == 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("stored = %+v, %v; want %+v", got, created, want)
	}
	comps, err := s.ListSBOMComponents(ctx, got.ID)
	if err != nil || !reflect.DeepEqual(comps, sbomComponents) {
		t.Errorf("components = %+v, %v", comps, err)
	}

	// The same document for the same artifact again returns the stored
	// row unchanged, whatever else the put says.
	again := a
	again.Source, again.CreatedBy, again.CreatedAt, again.Components = "other", "someone", t0.Add(time.Hour), 0
	same, created, err := s.PutSBOM(ctx, again, []SBOMComponent{})
	if err != nil || created || !reflect.DeepEqual(same, got) {
		t.Errorf("repeat put = %+v, %v, %v; want %+v, false", same, created, err, got)
	}
	if comps, _ := s.ListSBOMComponents(ctx, got.ID); len(comps) != len(sbomComponents) {
		t.Errorf("repeat put changed the components: %+v", comps)
	}

	// Another document for the artifact, one with no components, the same
	// document for another version and another artifact.
	second, _, err := s.PutSBOM(ctx, testSBOM(t, "npm:@acme/app@1.0.0", "tarball", "doc-2"), sbomComponents)
	if err != nil {
		t.Fatal(err)
	}
	emptyDoc := testSBOM(t, "npm:@acme/app@1.0.0", "other-file", "doc-3")
	emptyDoc.Components, emptyDoc.Format, emptyDoc.SpecVersion, emptyDoc.Encoding = 0, SBOMFormatSPDX, "2.3", SBOMEncodingTagValue
	empty, _, err := s.PutSBOM(ctx, emptyDoc, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The encoding is stored and listed; JSON is the zero value.
	if got.Encoding != SBOMEncodingJSON || empty.Encoding != SBOMEncodingTagValue {
		t.Errorf("encodings = %q, %q", got.Encoding, empty.Encoding)
	}
	if l, _ := s.ListSBOMs(ctx, SBOMFilter{Coordinates: emptyDoc.Coordinates, ArtifactDigest: emptyDoc.ArtifactDigest}); len(l) != 1 || l[0].Encoding != SBOMEncodingTagValue {
		t.Errorf("listed = %+v", l)
	}
	for _, e := range []struct{ format, encoding string }{
		{SBOMFormatSPDX, SBOMEncodingRDFXML}, {SBOMFormatCycloneDX, SBOMEncodingXML},
	} {
		doc := testSBOM(t, "npm:@acme/enc@1.0.0", "tarball-enc", "doc-"+e.encoding)
		doc.Format, doc.Encoding = e.format, e.encoding
		if put, _, err := s.PutSBOM(ctx, doc, sbomComponents); err != nil || put.Encoding != e.encoding || put.Format != e.format {
			t.Errorf("put %s %s = %+v, %v", e.format, e.encoding, put, err)
		}
	}
	if comps, err := s.ListSBOMComponents(ctx, empty.ID); err != nil || comps == nil || len(comps) != 0 {
		t.Errorf("components of an empty SBOM = %v, %v; want empty", comps, err)
	}
	v2, _, err := s.PutSBOM(ctx, testSBOM(t, "npm:@acme/app@2.0.0", "tarball-2", "doc-1"), sbomComponents)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := s.PutSBOM(ctx, testSBOM(t, "pypi:acme@1.0", "tarball", "doc-4"), sbomComponents)
	if err != nil {
		t.Fatal(err)
	}

	pkg := coord.Coordinates{Ecosystem: "npm", Name: "@acme/app"}
	ver := mustCoord(t, "npm:@acme/app@1.0.0")
	for name, tt := range map[string]struct {
		f    SBOMFilter
		want []int64
	}{
		"version":          {SBOMFilter{Coordinates: ver}, []int64{got.ID, second.ID, empty.ID}},
		"package":          {SBOMFilter{Coordinates: pkg}, []int64{got.ID, second.ID, empty.ID, v2.ID}},
		"artifact":         {SBOMFilter{Coordinates: ver, ArtifactDigest: blob.Sum([]byte("tarball"))}, []int64{got.ID, second.ID}},
		"limit":            {SBOMFilter{Coordinates: pkg, Limit: 2}, []int64{got.ID, second.ID}},
		"unknown artifact": {SBOMFilter{Coordinates: ver, ArtifactDigest: blob.Sum([]byte("x"))}, []int64{}},
		"unknown version":  {SBOMFilter{Coordinates: mustCoord(t, "npm:@acme/app@3.0.0")}, []int64{}},
		"invalid":          {SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: "NPM", Name: "x"}}, []int64{}},
		"unstorable":       {SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "\xff"}}, []int64{}},
	} {
		l, err := s.ListSBOMs(ctx, tt.f)
		if err != nil || l == nil || !reflect.DeepEqual(sbomIDs(l), tt.want) {
			t.Errorf("ListSBOMs(%s) = %v, %v; want %v", name, sbomIDs(l), err, tt.want)
		}
	}
	if l, _ := s.ListSBOMs(ctx, SBOMFilter{Coordinates: ver}); len(l) > 0 && !reflect.DeepEqual(l[0], got) {
		t.Errorf("listed = %+v, want %+v", l[0], got)
	}
	byDigest, err := s.ListSBOMsByDigest(ctx, blob.Sum([]byte("tarball")))
	if want := []int64{got.ID, second.ID, other.ID}; err != nil || !reflect.DeepEqual(sbomIDs(byDigest), want) {
		t.Errorf("ListSBOMsByDigest = %v, %v; want %v", sbomIDs(byDigest), err, want)
	}
	if l, err := s.ListSBOMsByDigest(ctx, blob.Digest{}); err != nil || l == nil || len(l) != 0 {
		t.Errorf("ListSBOMsByDigest(zero) = %v, %v; want empty", l, err)
	}
	if _, err := s.ListSBOMComponents(ctx, 1<<40); !errors.Is(err, ErrNotFound) {
		t.Errorf("components of a missing SBOM: err = %v, want ErrNotFound", err)
	}

	// Garbage collection sees the document blob as referenced.
	if ref, err := s.DigestReferenced(ctx, a.DocumentDigest); err != nil || !ref {
		t.Errorf("DigestReferenced(document) = %v, %v", ref, err)
	}
}

func testSBOMValidation(t *testing.T, s Store) {
	ctx := context.Background()
	long := make([]string, MaxSBOMComponentLicences+1)
	for i := range long {
		long[i] = "MIT"
	}
	for name, tt := range map[string]struct {
		mod   func(a *SBOM)
		comps []SBOMComponent
	}{
		"no version":           {mod: func(a *SBOM) { a.Coordinates.Version = "" }},
		"bad coordinates":      {mod: func(a *SBOM) { a.Coordinates.Ecosystem = "NPM" }},
		"no artifact":          {mod: func(a *SBOM) { a.ArtifactDigest = blob.Digest{} }},
		"no document":          {mod: func(a *SBOM) { a.DocumentDigest = blob.Digest{} }},
		"unknown format":       {mod: func(a *SBOM) { a.Format = "swid" }},
		"no spec version":      {mod: func(a *SBOM) { a.SpecVersion = "" }},
		"unknown encoding":     {mod: func(a *SBOM) { a.Encoding = "yaml" }},
		"json by name":         {mod: func(a *SBOM) { a.Encoding = "json" }},
		"cyclonedx tag-value":  {mod: func(a *SBOM) { a.Encoding = SBOMEncodingTagValue }},
		"cyclonedx rdf":        {mod: func(a *SBOM) { a.Encoding = SBOMEncodingRDFXML }},
		"spdx plain xml":       {mod: func(a *SBOM) { a.Format, a.Encoding = SBOMFormatSPDX, SBOMEncodingXML }},
		"empty document":       {mod: func(a *SBOM) { a.DocumentSize = 0 }},
		"document too large":   {mod: func(a *SBOM) { a.DocumentSize = MaxSBOMDocumentBytes + 1 }},
		"negative components":  {mod: func(a *SBOM) { a.Components = -1 }},
		"too many components":  {mod: func(a *SBOM) { a.Components = MaxSBOMComponents + 1 }},
		"count mismatch":       {mod: func(a *SBOM) { a.Components = 2 }},
		"no source":            {mod: func(a *SBOM) { a.Source = "" }},
		"no creation time":     {mod: func(a *SBOM) { a.CreatedAt = time.Time{} }},
		"no creator":           {mod: func(a *SBOM) { a.CreatedBy = "" }},
		"unstorable name":      {mod: func(a *SBOM) { a.Name = "x\x00" }},
		"unstorable tool":      {mod: func(a *SBOM) { a.Tool = "\xff" }},
		"nameless component":   {comps: []SBOMComponent{{Version: "1"}}},
		"too many licences":    {comps: []SBOMComponent{{Name: "a", Licences: long}}},
		"empty licence":        {comps: []SBOMComponent{{Name: "a", Licences: []string{""}}}},
		"unstorable licence":   {comps: []SBOMComponent{{Name: "a", Licences: []string{"\xff"}}}},
		"unstorable component": {comps: []SBOMComponent{{Name: "a", PURL: "pkg:\x00"}}},
	} {
		t.Run(name, func(t *testing.T) {
			a := testSBOM(t, "npm:lib@1.0.0", "artifact", "doc")
			comps := sbomComponents
			if tt.comps != nil {
				comps = tt.comps
				a.Components = len(comps)
			}
			if tt.mod != nil {
				tt.mod(&a)
			}
			if _, _, err := s.PutSBOM(ctx, a, comps); !errors.Is(err, ErrInvalid) {
				t.Errorf("PutSBOM: err = %v, want ErrInvalid", err)
			}
		})
	}
	if l, _ := s.ListSBOMs(ctx, SBOMFilter{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "lib"}}); len(l) != 0 {
		t.Errorf("an invalid put stored %+v", l)
	}
}

// Concurrent puts of the same document leave one row, created once.
func testSBOMConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	var wg sync.WaitGroup
	ids := make([]int64, 8)
	created := make([]bool, len(ids))
	for i := range ids {
		wg.Go(func() {
			a, c, err := s.PutSBOM(ctx, testSBOM(t, "npm:lib@1.0.0", "artifact", "same"), sbomComponents)
			if err != nil {
				t.Error(err)
				return
			}
			ids[i], created[i] = a.ID, c
		})
	}
	wg.Wait()
	n := 0
	for i, id := range ids {
		if id != ids[0] {
			t.Errorf("ids = %v, want one row", ids)
		}
		if created[i] {
			n++
		}
	}
	if n != 1 {
		t.Errorf("created %d times, want once", n)
	}
	if comps, _ := s.ListSBOMComponents(ctx, ids[0]); len(comps) != len(sbomComponents) {
		t.Errorf("components = %d, want %d", len(comps), len(sbomComponents))
	}
}

// A version holds at most MaxSBOMsPerVersion SBOMs, also under concurrent
// puts; repeating one at the cap and adding one to another version still
// work.
func testSBOMCap(t *testing.T, s Store) {
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make([]error, MaxSBOMsPerVersion+4)
	for i := range errs {
		wg.Go(func() {
			_, _, errs[i] = s.PutSBOM(ctx, testSBOM(t, "npm:lib@1.0.0", "artifact", fmt.Sprintf("doc-%d", i)), sbomComponents)
		})
	}
	wg.Wait()
	refused := 0
	for _, err := range errs {
		switch {
		case errors.Is(err, ErrInvalid) && strings.Contains(err.Error(), "already has"):
			refused++
		case err != nil:
			t.Errorf("put: %v", err)
		}
	}
	if refused != 4 {
		t.Errorf("refused %d puts, want 4", refused)
	}
	list, err := s.ListSBOMs(ctx, SBOMFilter{Coordinates: mustCoord(t, "npm:lib@1.0.0")})
	if err != nil || len(list) != MaxSBOMsPerVersion {
		t.Fatalf("rows = %d, %v; want %d", len(list), err, MaxSBOMsPerVersion)
	}
	repeat := testSBOM(t, "npm:lib@1.0.0", "artifact", "")
	repeat.DocumentDigest, repeat.DocumentSize = list[0].DocumentDigest, list[0].DocumentSize
	if _, created, err := s.PutSBOM(ctx, repeat, sbomComponents); err != nil || created {
		t.Errorf("repeat at the cap: %v, %v", created, err)
	}
	if _, _, err := s.PutSBOM(ctx, testSBOM(t, "npm:lib@2.0.0", "artifact", "doc-0"), sbomComponents); err != nil {
		t.Errorf("another version: %v", err)
	}
}

// An SBOM from upstream has places of its own, gives way to the same document
// from anywhere else, and never the other way round.
func testSBOMUpstream(t *testing.T, s Store) {
	ctx := context.Background()
	put := func(doc, source string) (SBOM, bool, error) {
		a := testSBOM(t, "npm:lib@1.0.0", "artifact", doc)
		a.Source, a.CreatedBy = source, "by "+source
		if source != SBOMSourceUpstream {
			a.CreatedAt = t0.Add(time.Hour)
		}
		return s.PutSBOM(ctx, a, sbomComponents)
	}
	generation := func() int64 {
		g, err := s.ScanGeneration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	var first SBOM
	for i := range MaxUpstreamSBOMsPerVersion {
		row, created, err := put(fmt.Sprintf("up-%d", i), SBOMSourceUpstream)
		if err != nil || !created || row.Trusted() {
			t.Fatalf("put %d = %+v, %v, %v", i, row, created, err)
		}
		if i == 0 {
			first = row
		}
	}
	if _, _, err := put("one more", SBOMSourceUpstream); !errors.Is(err, ErrInvalid) {
		t.Errorf("past the cap: %v", err)
	}
	if _, created, err := put("up-0", SBOMSourceUpstream); err != nil || created {
		t.Errorf("repeat at the cap: %v, %v", created, err)
	}

	before := generation()
	row, created, err := put("up-0", SBOMSourceUpload)
	want := first
	want.Source, want.CreatedBy, want.CreatedAt = SBOMSourceUpload, "by "+SBOMSourceUpload, us(t0.Add(time.Hour))
	if err != nil || !created || !reflect.DeepEqual(row, want) {
		t.Errorf("the same from an upload = %+v, %v, %v; want %+v", row, created, err, want)
	}
	if generation() == before {
		t.Error("the scan generation did not move")
	}
	if comps, err := s.ListSBOMComponents(ctx, first.ID); err != nil || len(comps) != len(sbomComponents) {
		t.Errorf("components = %+v, %v", comps, err)
	}
	before = generation()
	for _, source := range []string{SBOMSourceUpstream, SBOMSourceAttestation} {
		if row, created, err := put("up-0", source); err != nil || created || !reflect.DeepEqual(row, want) {
			t.Errorf("then from %s = %+v, %v, %v", source, row, created, err)
		}
	}
	if generation() != before {
		t.Error("the scan generation moved for nothing")
	}

	// Neither kind takes the other's places.
	for i := 1; i < MaxSBOMsPerVersion; i++ {
		if _, _, err := put(fmt.Sprintf("doc-%d", i), SBOMSourceUpload); err != nil {
			t.Fatalf("upload %d: %v", i, err)
		}
	}
	if _, _, err := put("doc", SBOMSourceUpload); !errors.Is(err, ErrInvalid) {
		t.Errorf("past the cap of uploads: %v", err)
	}
	if _, _, err := put("up again", SBOMSourceUpstream); err != nil {
		t.Errorf("a place freed: %v", err)
	}
	// Taking one over needs a place too, or there would be no bound.
	if _, _, err := put("up-1", SBOMSourceUpload); !errors.Is(err, ErrInvalid) {
		t.Errorf("taken over at the cap: %v", err)
	}
	if l, err := s.ListSBOMs(ctx, SBOMFilter{Coordinates: first.Coordinates, Limit: MaxStoredSBOMsPerVersion}); err != nil || len(l) != MaxStoredSBOMsPerVersion {
		t.Errorf("%d rows, %v", len(l), err)
	}
}

// TestPostgresSBOMEncodingColumn: the column says 'json' for the zero
// value, takes only the encodings the store validates, and a row written
// without it, as the previous release writes every row, reads as JSON.
func TestPostgresSBOMEncodingColumn(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	a := testSBOM(t, "npm:lib@1.0.0", "artifact", "doc")
	b := testSBOM(t, "npm:lib@1.0.0", "artifact", "doc-xml")
	b.Encoding = SBOMEncodingXML
	for _, sb := range []SBOM{a, b} {
		if _, _, err := autoPin(pg).PutSBOM(ctx, sb, sbomComponents); err != nil {
			t.Fatal(err)
		}
	}
	var stored []string
	rows, err := pg.pool.Query(ctx, `SELECT encoding FROM sboms ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, e)
	}
	if err := rows.Err(); err != nil || !reflect.DeepEqual(stored, []string{"json", "xml"}) {
		t.Fatalf("stored encodings = %q, %v", stored, err)
	}
	old := testSBOM(t, "npm:lib@1.0.0", "artifact", "doc-old")
	if _, err := pg.pool.Exec(ctx, `INSERT INTO sboms (ecosystem, name, version, artifact_digest, format, spec_version, document_name, tool,
			document_digest, document_size, components, source, created_at, created_by)
		VALUES ('npm', 'lib', '1.0.0', $1, 'spdx', '2.3', '', '', $2, 1, 0, 'upload', now(), 'old')`,
		old.ArtifactDigest[:], old.DocumentDigest[:]); err != nil {
		t.Fatal(err)
	}
	l, err := pg.ListSBOMs(ctx, SBOMFilter{Coordinates: a.Coordinates})
	if err != nil || len(l) != 3 || l[0].Encoding != "" || l[1].Encoding != SBOMEncodingXML || l[2].Encoding != "" || l[2].CreatedBy != "old" {
		t.Fatalf("listed = %+v, %v", l, err)
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE sboms SET encoding = 'yaml'`); err == nil {
		t.Error("the column took an unknown encoding")
	}
}

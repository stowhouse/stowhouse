package meta

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

func testVEXDocument(t *testing.T, c, artifact, document, by string) VEXDocument {
	t.Helper()
	return VEXDocument{Coordinates: mustCoord(t, c), ArtifactDigest: blob.Sum([]byte(artifact)), Format: VEXFormatOpenVEX, SpecVersion: "0.2.0",
		Author: "Acme Security", DocumentDigest: blob.Sum([]byte(document)), DocumentSize: int64(len(document)), Source: VEXSourceUpload,
		CreatedAt: t0, CreatedBy: by, Statements: []VEXStatement{
			{Vulnerability: "CVE-2026-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Status: VEXNotAffected,
				Justification: "vulnerable_code_not_present", Detail: "never \"loaded\" <here>", Components: []string{"pkg:npm/lodash@4.17.20"}},
			{Vulnerability: "CVE-2026-0002", Status: VEXAffected},
		}}
}

// testVEX: one principal's upload replaces that principal's last one and
// nobody else's, referrers add up to a bound, the newest comes first, and
// each change moves the scan generation.
func testVEX(t *testing.T, s Store) {
	ctx := context.Background()
	const app = "npm:@acme/app@1.0.0"
	gen := func() int64 {
		t.Helper()
		g, err := s.ScanGeneration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	put := func(d VEXDocument, want bool) VEXDocument {
		t.Helper()
		before := gen()
		got, created, err := s.PutVEX(ctx, d)
		if err != nil || created != want || (gen() > before) != want {
			t.Fatalf("PutVEX = %+v, %v, %v (generation %d, was %d); want created %v", got, created, err, gen(), before, want)
		}
		return got
	}
	list := func(f VEXFilter) string {
		t.Helper()
		f.Coordinates = mustCoord(t, app)
		ds, err := s.ListVEX(ctx, f)
		if err != nil || ds == nil {
			t.Fatalf("ListVEX = %v, %v", ds, err)
		}
		out := make([]string, len(ds))
		for i, d := range ds {
			for _, doc := range []string{"d1", "d2", "d3", "r1", "r2", "other"} {
				if d.DocumentDigest == blob.Sum([]byte(doc)) {
					out[i] = d.CreatedBy + ":" + doc
				}
			}
		}
		return strings.Join(out, " ")
	}

	d1 := testVEXDocument(t, app, "tarball", "d1", "ci")
	got := put(d1, true)
	want := d1
	want.ID, want.CreatedAt = got.ID, us(t0)
	if got.ID == 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("stored = %+v, want %+v", got, want)
	}
	if ds, err := s.ListVEX(ctx, VEXFilter{Coordinates: d1.Coordinates}); err != nil || len(ds) != 1 || !reflect.DeepEqual(ds[0], want) {
		t.Errorf("listed = %+v, %v; want %+v", ds, err, want)
	}
	later := d1
	later.CreatedAt = t0.Add(time.Hour)
	if again := put(later, false); !reflect.DeepEqual(again, want) {
		t.Errorf("the same again = %+v, want %+v", again, want)
	}

	// Someone else's document of the same bytes is theirs, not ci's.
	put(testVEXDocument(t, app, "tarball", "d1", "security"), true)
	put(testVEXDocument(t, app, "tarball", "d2", "ci"), true)
	put(testVEXDocument(t, app, "elsewhere", "other", "ci"), true)
	put(testVEXDocument(t, "npm:@acme/app@2.0.0", "tarball", "d3", "ci"), true)
	if got, want := list(VEXFilter{}), "ci:other ci:d2 security:d1"; got != want {
		t.Errorf("documents %q, want %q", got, want)
	}
	if got, want := list(VEXFilter{ArtifactDigest: d1.ArtifactDigest}), "ci:d2 security:d1"; got != want {
		t.Errorf("of the artifact %q, want %q", got, want)
	}
	if got, want := list(VEXFilter{CreatedBy: []string{"security", "nobody"}}), "security:d1"; got != want {
		t.Errorf("of security %q, want %q", got, want)
	}
	if got := list(VEXFilter{CreatedBy: []string{}}); got != "" {
		t.Errorf("of nobody %q", got)
	}

	// Referrers stand beside the upload, which then replaces only uploads.
	for _, doc := range []string{"r1", "r2"} {
		r := testVEXDocument(t, app, "tarball", doc, "ci")
		r.Source = VEXSourceReferrer
		put(r, true)
	}
	// An older document sent again is the newest once more.
	put(testVEXDocument(t, app, "tarball", "d2", "ci"), true)
	if got, want := list(VEXFilter{ArtifactDigest: d1.ArtifactDigest, CreatedBy: []string{"ci"}}), "ci:d2 ci:r2 ci:r1"; got != want {
		t.Errorf("with referrers %q, want %q", got, want)
	}
	// Past the bound the oldest goes: the newest may take a statement back.
	for i := 2; i <= MaxVEXReferrers; i++ {
		r := testVEXDocument(t, app, "tarball", fmt.Sprintf("r-%d", i), "ci")
		r.Source = VEXSourceReferrer
		put(r, true)
	}
	ds, err := s.ListVEX(ctx, VEXFilter{Coordinates: d1.Coordinates, ArtifactDigest: d1.ArtifactDigest, CreatedBy: []string{"ci"}})
	if err != nil || len(ds) != MaxVEXReferrers+1 || ds[0].DocumentDigest != blob.Sum(fmt.Appendf(nil, "r-%d", MaxVEXReferrers)) ||
		ds[len(ds)-1].DocumentDigest != blob.Sum([]byte("r2")) || ds[len(ds)-2].Source != VEXSourceUpload {
		t.Errorf("past the bound: %d documents, %v: %+v", len(ds), err, ds)
	}

	// A personal token's documents are listed and count for nobody, and stay
	// in nobody's way who gets the name later.
	personal := testVEXDocument(t, app, "tarball", "d1", "team")
	personal.Personal = true
	if got := put(personal, true); !got.Personal {
		t.Errorf("stored as %+v", got)
	}
	if got := list(VEXFilter{CreatedBy: []string{"team"}}); got != "" {
		t.Errorf("a personal token's documents count: %q", got)
	}
	if got := list(VEXFilter{}); !strings.HasPrefix(got, "team:d1 ") {
		t.Errorf("a personal token's documents are not listed: %q", got)
	}
	put(testVEXDocument(t, app, "tarball", "d1", "team"), true)
	if got := list(VEXFilter{CreatedBy: []string{"team"}}); got != "team:d1" {
		t.Errorf("a service token's = %q", got)
	}
	put(testVEXDocument(t, app, "tarball", "d3", "ci"), true)

	if got, err := s.ListVEX(ctx, VEXFilter{Coordinates: mustCoord(t, "npm:@acme/app")}); err != nil || got == nil || len(got) != 0 {
		t.Errorf("without a version = %v, %v", got, err)
	}
}

func testVEXValidation(t *testing.T, s Store) {
	for name, edit := range map[string]func(*VEXDocument){
		"version":       func(d *VEXDocument) { d.Coordinates.Version = "" },
		"artifact":      func(d *VEXDocument) { d.ArtifactDigest = blob.Digest{} },
		"document":      func(d *VEXDocument) { d.DocumentDigest = blob.Digest{} },
		"format":        func(d *VEXDocument) { d.Format = "csaf" },
		"size":          func(d *VEXDocument) { d.DocumentSize = MaxVEXDocumentBytes + 1 },
		"no statements": func(d *VEXDocument) { d.Statements = nil },
		"too many":      func(d *VEXDocument) { d.Statements = make([]VEXStatement, MaxVEXStatements+1) },
		"source":        func(d *VEXDocument) { d.Source = "" },
		"time":          func(d *VEXDocument) { d.CreatedAt = time.Time{} },
		"creator":       func(d *VEXDocument) { d.CreatedBy = "" },
		"author":        func(d *VEXDocument) { d.Author = "a\x00" },
		"status":        func(d *VEXDocument) { d.Statements[0].Status = "fine" },
		"vulnerability": func(d *VEXDocument) { d.Statements[0].Vulnerability = "" },
		"component":     func(d *VEXDocument) { d.Statements[0].Components = []string{"\xff"} },
	} {
		d := testVEXDocument(t, "npm:@acme/app@1.0.0", "tarball", "d1", "ci")
		edit(&d)
		if _, _, err := s.PutVEX(context.Background(), d); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

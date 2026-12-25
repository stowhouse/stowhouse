package bundle

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestClaimFormats checks which hosted repositories take claim records:
// the formats whose publishes claim their package names (apt and rpm
// since ADR 0059, generic since ADR 0066), and oci, whose pushes claim their image names (ADR
// 0041, as amended).
func TestClaimFormats(t *testing.T) {
	for _, f := range []string{config.FormatNPM, config.FormatPyPI, config.FormatMaven, config.FormatGo, config.FormatCargo, config.FormatOCI, config.FormatApt, config.FormatRPM, config.FormatGeneric, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatAPK, config.FormatHuggingFace} {
		if err := needClaim.check(record.KindHostedName, config.Repository{Name: "r", Type: config.TypeHosted, Format: f}); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	// An imported version claims its name where a publish does; an oci
	// claim is written by its own records.
	for f, want := range map[string]bool{config.FormatNPM: true, config.FormatGo: true, config.FormatCargo: true,
		config.FormatApt: true, config.FormatRPM: true, config.FormatHelm: true, config.FormatNuGet: true, config.FormatConda: true, config.FormatRubyGems: true, config.FormatTerraform: true, config.FormatComposer: true, config.FormatConan: true, config.FormatAPK: true, config.FormatHuggingFace: true, config.FormatGitLFS: false, config.FormatOCI: false, config.FormatGeneric: true} {
		if got := claimsNames(f); got != want {
			t.Errorf("claimsNames(%s) = %v, want %v", f, got, want)
		}
	}
}

// TestImportClaimsNeedAVersion (S4): the claim of a name is imported
// only with a version of it. With every version of pkg refused, pkg's
// claim is refused and audited; a name the target holds a version of
// keeps its claim imported, and audited.
func TestImportClaimsNeedAVersion(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, map[string]string{"decade": "type: min-age, min_age: 87600h"},
		map[string]string{"npm-internal": "policy: [decade]"}))
	opts := tg.opts(s.pub)
	opts.OnConflict = ConflictSkip
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tg.store.GetHostedClaim(t.Context(), "npm-internal", "pkg"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the claim of a name whose every version was refused = %v", err)
	}
	if c := rep.Counts[record.KindHostedName]; c.Refused == 0 {
		t.Errorf("claims %+v: want pkg's refused", c)
	}
	found := false
	for _, i := range rep.Refusals {
		found = found || i.Kind == record.KindHostedName && strings.Contains(i.Reason, "no version of pkg")
	}
	if !found {
		t.Errorf("refusals %v lack pkg's claim", rep.Refusals)
	}
	if !strings.Contains(tg.audit.String(), "no version of pkg") {
		t.Error("the refused claim was not audited")
	}
	// Written versions bring their claims, with the bundle's claim time.
	c, err := tg.store.GetHostedClaim(t.Context(), "npm-runtime", "rt")
	if err != nil {
		t.Fatalf("claim of an imported name: %v", err)
	}
	src, err := s.store.GetHostedClaim(t.Context(), "npm-runtime", "rt")
	if err != nil || !c.ClaimedAt.Equal(src.ClaimedAt) || c.ClaimedBy != src.ClaimedBy {
		t.Errorf("claim = %+v, source's %+v (%v)", c, src, err)
	}
}

// TestImportOCIClaims: an oci image name's claim is imported as the
// source holds it, also bare (a name whose images were all deleted, or
// with only an upload session), so a deleted internal image name stays
// internal on the target (ADR 0041, as amended).
func TestImportOCIClaims(t *testing.T) {
	s := importableSource(t)
	bare := meta.HostedClaim{Repo: "images", Name: "gone/app", ClaimedAt: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), ClaimedBy: "ci-before"}
	if _, err := s.store.ImportHostedClaim(t.Context(), bare); err != nil {
		t.Fatal(err)
	}
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	if _, err := tg.importBytes(b, tg.opts(s.pub)); err != nil {
		t.Fatal(err)
	}
	src, err := s.store.ListHostedClaims(t.Context(), meta.HostedNameFilter{Repo: "images"})
	if err != nil || len(src) < 2 {
		t.Fatalf("source claims = %+v, %v: want the pushed images' and the bare one", src, err)
	}
	for _, want := range src {
		got, err := tg.store.GetHostedClaim(t.Context(), "images", want.Name)
		if err != nil || !got.ClaimedAt.Equal(want.ClaimedAt) || got.ClaimedBy != want.ClaimedBy {
			t.Errorf("claim of %s = %+v, %v; the source's is %+v", want.Name, got, err, want)
		}
	}
	if ok, err := tg.store.HasOCIName(t.Context(), "images", "gone/app"); err != nil || !ok {
		t.Errorf("the deleted name is not the target repository's: %v, %v", ok, err)
	}
	if !strings.Contains(tg.audit.String(), "imported the claim of gone/app") {
		t.Error("the imported claim was not audited")
	}
}

// TestPlanGenericClaim: a generic path's claim is written with no file
// under it (ADR 0066), so a path deleted at the source stays internal.
func TestPlanGenericClaim(t *testing.T) {
	store := testutil.NewStore()
	im := &importer{opts: ImportOptions{Store: store, OnConflict: ConflictReplace},
		repos:          map[string]config.Repository{"files": {Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted}},
		deferredClaims: map[string]meta.HostedClaim{}}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rec := record.FromHostedClaim(meta.HostedClaim{Repo: "files", Name: "acme/gone.tgz", ClaimedAt: at, ClaimedBy: "ci"})
	p, err := im.planClaim(t.Context(), rec)
	if err != nil || p.out != outWrite {
		t.Fatalf("plan = %+v, %v; want a write", p.out, err)
	}
	if wrote, err := p.write(t.Context()); err != nil || !wrote {
		t.Fatalf("write = %t, %v", wrote, err)
	}
	if c, err := store.GetHostedClaim(t.Context(), "files", "acme/gone.tgz"); err != nil || c.ClaimedBy != "ci" {
		t.Errorf("claim = %+v, %v", c, err)
	}
}

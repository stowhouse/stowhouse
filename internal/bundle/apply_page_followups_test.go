package bundle

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// pagePromotion is a promotions log row of npm-internal's pkg@version, as
// a puller hands it over: the replicated repository on one side, the
// source's repository, named as the source's, on the other.
func pagePromotion(origin, version string) *record.Promotion {
	return &record.Promotion{Origin: origin, From: "npm-internal", To: "https://source.example#npm-prod", Name: "pkg", Version: version,
		Actor: "promoter", Time: t0}
}

// refuseCount is the number of import_refuse events in tg's audit log.
func (tg *target) refuseCount(t *testing.T) int {
	t.Helper()
	n := 0
	for _, a := range tg.auditActions(t) {
		if a == meta.ActionImportRefuse {
			n++
		}
	}
	return n
}

// TestApplyPagePromotions checks a page's promotions log rows (ADR 0045
// section 3 as amended, issue 146): a row is written once, under its
// origin, when the repository holds the version it names; it follows its
// unit, so a row of a version the target's policy refused, or does not
// hold, is refused as a dependency and nothing is logged; and a row that
// names the page's repository on neither side refuses the page.
func TestApplyPagePromotions(t *testing.T) {
	ps := newPageSource(t)
	t.Run("written", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		p := ps.npmPage(t, tg)
		// Before its version in the page: kind order applies it after.
		row := record.Line{Kind: record.KindPromotion, V: 1, Op: record.OpPut, Rec: pagePromotion("src/7", "1.0.0")}
		p.Lines = append([]record.Line{row}, p.Lines...)
		for i := range 2 {
			rep, err := ApplyPage(t.Context(), tg.pageOptions(), p)
			if err != nil || len(rep.Refusals) != 0 {
				t.Fatalf("ApplyPage %d = %+v, %v", i, rep, err)
			}
			c := rep.Counts[record.KindPromotion]
			if c == nil || (i == 0 && c.Written != 1) || (i == 1 && (c.Written != 0 || c.Identical != 1)) {
				t.Errorf("apply %d counted %+v", i, c)
			}
		}
		log, err := tg.store.ListPromotions(t.Context(), meta.PromotionFilter{Repo: "npm-internal"})
		if err != nil || len(log) != 1 || log[0].Origin != "src/7" || log[0].From != "npm-internal" ||
			log[0].To != "https://source.example#npm-prod" || log[0].Version != "1.0.0" || log[0].Actor != "promoter" {
			t.Fatalf("promotions log = %+v, %v", log, err)
		}
	})
	t.Run("follows its unit", func(t *testing.T) {
		cfg := importConfig(t, map[string]string{"decade": "type: min-age, min_age: 87600h"}, map[string]string{"npm-internal": "policy: [decade]"})
		tg := newTarget(t, cfg)
		p := ps.npmPage(t, tg)
		p.Lines = append(p.Lines, record.Line{Kind: record.KindPromotion, V: 1, Op: record.OpPut, Rec: pagePromotion("src/7", "1.0.0")})
		rep, err := ApplyPage(t.Context(), tg.pageOptions(), p)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(rep.Refusals, func(i Issue) bool {
			return i.Kind == record.KindPromotion && i.Stage == "dependency" && strings.Contains(i.Reason, "pkg 1.0.0")
		}) {
			t.Errorf("refusals %+v lack the log row of the refused version", rep.Refusals)
		}
		if log, err := tg.store.ListPromotions(t.Context(), meta.PromotionFilter{}); err != nil || len(log) != 0 {
			t.Errorf("a promotion of a refused version was logged: %+v, %v", log, err)
		}
	})
	t.Run("version not held", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		p := Page{Repo: "npm-internal", Actor: pageActor,
			Lines: []record.Line{{Kind: record.KindPromotion, V: 1, Op: record.OpPut, Rec: pagePromotion("src/8", "9.9.9")}}}
		rep, err := ApplyPage(t.Context(), tg.pageOptions(), p)
		if err != nil || len(rep.Refusals) != 1 || rep.Refusals[0].Stage != "dependency" {
			t.Fatalf("ApplyPage = %+v, %v", rep, err)
		}
		if log, err := tg.store.ListPromotions(t.Context(), meta.PromotionFilter{}); err != nil || len(log) != 0 {
			t.Errorf("a promotion of a version the target lacks was logged: %+v, %v", log, err)
		}
	})
	t.Run("another repository", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		row := pagePromotion("src/9", "1.0.0")
		row.From = "generic-internal"
		_, err := ApplyPage(t.Context(), tg.pageOptions(), Page{Repo: "npm-internal", Actor: pageActor,
			Lines: []record.Line{{Kind: record.KindPromotion, V: 1, Op: record.OpPut, Rec: row}}})
		if !errors.Is(err, ErrPage) {
			t.Fatalf("a row of another repository = %v, want ErrPage", err)
		}
	})
}

// TestApplyPageRetryAuditsDependentsOnce checks the audit of a retried
// page (issue 146): a record refused again only because what it depends
// on still is (the bare claim of a refused version, its dist-tag, its
// SBOM) is reported but not audited as import_refuse again, while the
// policy's refusal of the version, decided afresh, is; a dependant whose
// reason changed, and a page that is not a retry, are audited.
func TestApplyPageRetryAuditsDependentsOnce(t *testing.T) {
	ps := newPageSource(t)
	cfg := importConfig(t, map[string]string{"decade": "type: min-age, min_age: 87600h"}, map[string]string{"npm-internal": "policy: [decade]"})
	tg := newTarget(t, cfg)
	p := ps.npmPage(t, tg)
	first, err := ApplyPage(t.Context(), tg.pageOptions(), p)
	if err != nil {
		t.Fatal(err)
	}
	decided, dependants := 0, 0
	prev := map[string]string{}
	key := func(kind string, key []string) string { return kind + " " + strings.Join(key, "|") }
	for _, r := range first.Refusals {
		prev[key(r.Kind, r.Key)] = r.RefusalReason()
		if r.Stage == "dependency" {
			dependants++
		} else {
			decided++
		}
	}
	if _, ok := prev["hosted_name npm-internal|pkg"]; !ok || decided == 0 || dependants < 2 {
		t.Fatalf("refusals %+v: want the versions, and the bare claim among their dependants", first.Refusals)
	}
	audited := tg.refuseCount(t)
	if audited != decided+dependants {
		t.Fatalf("the first page audited %d refusals of %d", audited, decided+dependants)
	}

	// The retry: the same refusals, the dependants not audited again.
	p.Retried = func(kind string, k []string) (string, bool) {
		r, ok := prev[key(kind, k)]
		return r, ok
	}
	again, err := ApplyPage(t.Context(), tg.pageOptions(), p)
	if err != nil || len(again.Refusals) != len(first.Refusals) {
		t.Fatalf("the retry refused %d records of %d, %v", len(again.Refusals), len(first.Refusals), err)
	}
	if got := tg.refuseCount(t) - audited; got != decided {
		t.Errorf("the retry audited %d refusals, want the %d the policy decided again and none of the %d dependants", got, decided, dependants)
	}
	audited = tg.refuseCount(t)

	// A dependant last refused for another reason is audited.
	prev["hosted_name npm-internal|pkg"] = "dependency: something else"
	if _, err := ApplyPage(t.Context(), tg.pageOptions(), p); err != nil {
		t.Fatal(err)
	}
	if got := tg.refuseCount(t) - audited; got != decided+1 {
		t.Errorf("a dependant whose reason changed: %d refusals audited, want %d", got, decided+1)
	}
	audited = tg.refuseCount(t)

	// A page that is not a retry audits every refusal.
	p.Retried = nil
	if _, err := ApplyPage(t.Context(), tg.pageOptions(), p); err != nil {
		t.Fatal(err)
	}
	if got := tg.refuseCount(t) - audited; got != decided+dependants {
		t.Errorf("a page audited %d refusals of %d", got, decided+dependants)
	}
}

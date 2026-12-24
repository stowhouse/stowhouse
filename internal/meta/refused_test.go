package meta

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

func TestPostgresListRefused(t *testing.T) {
	for name, fn := range RefusedConformance {
		t.Run(name, func(t *testing.T) { fn(t, newTestPostgres(t)) })
	}
}

// RefusedConformance exposes the tests of ListRefused, for the in-memory
// store server tests use as well.
var RefusedConformance = map[string]func(t *testing.T, s Store){
	"counts": testRefusedCounts,
	"pages":  testRefusedPages,
}

var refusedT0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func refusedEvent(minute int, repo, name, version, rule, asked string) AuditEvent {
	return AuditEvent{Time: refusedT0.Add(time.Duration(minute) * time.Minute), Repo: repo, Action: ActionDecision, Decision: "deny", Rule: rule,
		Reason: rule + " says no", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}, Asked: asked,
		ClientIP: "192.0.2.1", Principal: "ci", OwnerUserID: 7}
}

func testRefusedCounts(t *testing.T, s Store) {
	ctx := context.Background()
	allowed := refusedEvent(5, "npm", "a", "1", "age", AskedVersion)
	allowed.Decision, allowed.DryRun = "allow", true
	served := refusedEvent(6, "npm", "a", "1", "", "")
	served.Action, served.Decision = ActionServe, ""
	held := refusedEvent(8, "npm", "b", "2", "confusion", AskedVersion)
	held.Decision = "hold"
	// One by one and as a batch, the two ways events are stored.
	first := refusedEvent(0, "npm", "a", "1", "osv", AskedVersion)
	if _, err := s.AppendAudit(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAuditBatch(ctx, []AuditEvent{
		refusedEvent(1, "npm", "a", "1", "age", AskedListing),
		refusedEvent(2, "npm", "a", "1", "age", AskedVersion),
		refusedEvent(3, "npm", "a", "1", "age", ""),
		refusedEvent(4, "npm", "listed", "1", "age", AskedListing),
		allowed, served,
		refusedEvent(7, "other", "a", "1", "age", AskedVersion),
		held,
	}); err != nil {
		t.Fatal(err)
	}
	es, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil || len(es) != 9 || es[0].Asked != AskedVersion || es[1].Asked != AskedListing || es[3].Asked != "" {
		t.Fatalf("events = %+v, %v", es, err)
	}
	version := func(last int, rules []string, asked, listed, unrecorded int64, first int) RefusedVersion {
		e := es[last]
		e.Principal, e.ClientIP, e.OwnerUserID, e.Asked = "", "", 0, ""
		return RefusedVersion{Repo: e.Repo, Coordinates: e.Coordinates, Rules: rules, Asked: asked, Listed: listed, Unrecorded: unrecorded,
			First: es[first].Time, Last: e}
	}
	b := version(8, []string{"confusion"}, 1, 0, 0, 8)
	other := version(7, []string{"age"}, 1, 0, 0, 7)
	listed := version(4, []string{"age"}, 0, 1, 0, 4)
	a := version(3, []string{"age", "osv"}, 2, 1, 1, 0)
	for name, tt := range map[string]struct {
		f    RefusedFilter
		want []RefusedVersion
	}{
		"requested": {RefusedFilter{}, []RefusedVersion{b, other, a}},
		"listings":  {RefusedFilter{Listings: true}, []RefusedVersion{b, other, listed, a}},
		"repo":      {RefusedFilter{Repo: "npm"}, []RefusedVersion{b, a}},
		"package":   {RefusedFilter{Name: "a", Repo: "other"}, []RefusedVersion{other}},
		"rule":      {RefusedFilter{Rule: "osv"}, []RefusedVersion{version(0, []string{"osv"}, 1, 0, 0, 0)}},
		"except":    {RefusedFilter{Repo: "npm", ExceptRule: "age"}, []RefusedVersion{b, version(0, []string{"osv"}, 1, 0, 0, 0)}},
		"since":     {RefusedFilter{Since: es[2].Time, Repo: "npm", Name: "a"}, []RefusedVersion{version(3, []string{"age"}, 1, 0, 1, 2)}},
		"NUL":       {RefusedFilter{Rule: "a\x00"}, []RefusedVersion{}},
		"limit":     {RefusedFilter{Limit: 1}, []RefusedVersion{b}},
	} {
		got, err := s.ListRefused(ctx, tt.f)
		if err != nil || !reflect.DeepEqual(got.Versions, tt.want) || !got.ReadFrom.IsZero() {
			t.Errorf("%s = %+v, %v; want %+v", name, got, err, tt.want)
		}
	}
	if _, err := s.AppendAudit(ctx, refusedEvent(9, "npm", "a", "1", "age", "download")); err == nil {
		t.Error("an unknown kind of request was stored")
	}
}

// testRefusedPages reads pages while refusals of versions on both sides of
// the cursor arrive: each version is on one page.
func testRefusedPages(t *testing.T, s Store) {
	ctx := context.Background()
	for i, name := range []string{"a", "b", "c"} {
		if _, err := s.AppendAudit(ctx, refusedEvent(i, "npm", name, "1", "age", AskedVersion)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	f := RefusedFilter{Limit: 1}
	for range 5 {
		p, err := s.ListRefused(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Versions) == 0 {
			break
		}
		got = append(got, p.Versions[0].Coordinates.Name)
		f.Top, f.Before = p.Top, p.Versions[0].Last.ID
		for _, name := range []string{"a", "c"} {
			if _, err := s.AppendAudit(ctx, refusedEvent(10, "npm", name, "1", "age", AskedVersion)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if strings.Join(got, "") != "cba" {
		t.Errorf("pages = %v, want c, b, a", got)
	}
}

// TestPostgresListRefusedIsBounded reads no more than the newest events it
// is told to, by an index, and says from when on.
func TestPostgresListRefusedIsBounded(t *testing.T) {
	ctx := context.Background()
	s := newTestPostgres(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO audit_log (occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip, principal, listed)
		SELECT $1::timestamptz + i * interval '1 second', 'npm', 'decision', 'npm', 'p' || i, '1', 'deny', 'age', 'no', false, '', '', false
		FROM generate_series(1, 20000) i`, refusedT0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `ANALYZE audit_log`); err != nil {
		t.Fatal(err)
	}
	f := RefusedFilter{Limit: 1000}
	got, err := s.listRefused(ctx, f, 500)
	if want := refusedT0.Add(19501 * time.Second); err != nil || len(got.Versions) != 500 || !got.ReadFrom.Equal(want) {
		t.Errorf("read %d versions from %v, %v; want 500 from %v", len(got.Versions), got.ReadFrom, err, want)
	}
	// Nothing of a window that starts later was left out.
	f.Since = refusedT0.Add(19900 * time.Second)
	if got, err = s.listRefused(ctx, f, 500); err != nil || len(got.Versions) != 101 || !got.ReadFrom.IsZero() {
		t.Errorf("read %d versions from %v, %v; want 101 of the whole window", len(got.Versions), got.ReadFrom, err)
	}
	sql, args := refusedSQL(RefusedFilter{Since: refusedT0}, got.Top-500, got.Top)
	rows, err := s.pool.Query(ctx, `EXPLAIN (COSTS OFF) `+sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(l + "\n")
	}
	if p := plan.String(); rows.Err() != nil || strings.Contains(p, "Seq Scan") || !strings.Contains(p, "Index Cond: ((id > ") {
		t.Errorf("the plan does not read a range of ids (%v):\n%s", rows.Err(), p)
	}
}

package api_test

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func (e *env) appendAudit(t *testing.T, ev meta.AuditEvent) int64 {
	t.Helper()
	if ev.Time.IsZero() {
		ev.Time = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	}
	if ev.Action == "" {
		ev.Action = meta.ActionDecision
	}
	id, err := e.store.AppendAudit(t.Context(), ev)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func csvRows(t *testing.T, r *reply) [][]string {
	t.Helper()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("csv = %d %s", r.StatusCode, r.Body)
	}
	rows, err := csv.NewReader(strings.NewReader(string(r.Body))).ReadAll()
	if err != nil || len(rows) == 0 {
		t.Fatalf("csv: %v\n%s", err, r.Body)
	}
	return rows
}

func TestAuditCSV(t *testing.T) {
	e := newEnv(t, true)
	at := time.Date(2026, 11, 2, 3, 4, 5, 6000, time.UTC)
	id := e.appendAudit(t, meta.AuditEvent{Time: at, Repo: "npm", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@scope/a", Version: "=1+cmd|'/c'!A1"},
		Decision: "deny", Rule: "-rule", Reason: "+1, \"quoted\"\nsecond line", DryRun: true, ClientIP: "192.0.2.1", Principal: "＝evil", OwnerUserID: 7,
		AgentRun: 12, AgentName: "bot", RunID: "ci/42"})
	r := e.do(t, http.MethodGet, "/api/v1/audit?format=csv", admin(), nil)
	rows := csvRows(t, r)
	want := [][]string{
		{"id", "time", "repo", "action", "ecosystem", "package", "version", "decision", "rule", "reason", "dry_run", "client_ip", "principal", "owner", "agent_run", "agent_name", "run_id"},
		{strconv.FormatInt(id, 10), "2026-11-02T03:04:05.000006Z", "npm", "decision", "npm", "'@scope/a", "'=1+cmd|'/c'!A1", "deny", "'-rule", "'+1, \"quoted\"\nsecond line",
			"true", "192.0.2.1", "'＝evil", "7", "12", "bot", "ci/42"},
	}
	if len(rows) != 2 || !slices.Equal(rows[0], want[0]) || !slices.Equal(rows[1], want[1]) {
		t.Errorf("rows\n%q\nwant\n%q", rows, want)
	}
	if ct, cd := r.Header.Get("Content-Type"), r.Header.Get("Content-Disposition"); !strings.HasPrefix(ct, "text/csv; charset=utf-8") ||
		cd != `attachment; filename="stowhouse-audit.csv"` || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", r.Header)
	}
}

// TestAuditFilters: the listing and the export select the same events.
func TestAuditFilters(t *testing.T) {
	e := newEnv(t, true)
	day := func(d int) time.Time { return time.Date(2026, 11, d, 0, 0, 0, 0, time.UTC) }
	var ids []int64
	for _, ev := range []meta.AuditEvent{
		{Time: day(1), Principal: "ci", Coordinates: coord.Coordinates{Name: "a", Version: "1"}, Decision: "allow"},
		{Time: day(2), Principal: "ada", Coordinates: coord.Coordinates{Name: "a", Version: "2"}, Decision: "deny"},
		{Time: day(3), Principal: "ci", Coordinates: coord.Coordinates{Name: "b", Version: "2"}, Decision: "deny"},
		{Time: day(4), Principal: "ci", Coordinates: coord.Coordinates{Name: "b", Version: "2"}, Action: meta.ActionServe},
	} {
		ev.Repo, ev.Coordinates.Ecosystem = "npm", "npm"
		ids = append(ids, e.appendAudit(t, ev))
	}
	for q, want := range map[string][]int{
		"":                                  {3, 2, 1, 0},
		"principal=ci":                      {3, 2, 0},
		"version=2":                         {3, 2, 1},
		"version=2&principal=ci":            {3, 2},
		"action=serve":                      {3},
		"decision=deny&package=a":           {1},
		"since=2026-11-02":                  {3, 2, 1},
		"until=2026-11-02":                  {0},
		"since=2026-11-02&until=2026-11-04": {2, 1},
		"since=2026-11-02T01:00:00%2B01:00&until=2026-11-02T00:00:01Z": {1},
		"principal=nobody": {},
	} {
		var page struct{ Events []struct{ ID int64 } }
		r := e.do(t, http.MethodGet, "/api/v1/audit?"+q, admin(), nil)
		if expect(t, q, r, http.StatusOK, ""); decode(t, r, &page) != nil || len(page.Events) != len(want) {
			t.Errorf("%s: %s", q, r.Body)
			continue
		}
		rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/audit?format=csv&"+q, admin(), nil))[1:]
		if len(rows) != len(want) {
			t.Errorf("%s: csv has %d rows, want %d", q, len(rows), len(want))
			continue
		}
		for i, w := range want {
			if page.Events[i].ID != ids[w] || rows[i][0] != strconv.FormatInt(ids[w], 10) {
				t.Errorf("%s: event %d is %d and %s, want %d", q, i, page.Events[i].ID, rows[i][0], ids[w])
			}
		}
	}
	for q, field := range map[string]string{"since=yesterday": "since", "until=2026-13-01": "until", "since=2026-11-02&until=2026-11-02": "until",
		"format=xml": "format", "format=csv&limit=10": "format", "format=csv&before=3": "format", "format=csv&since=x": "since"} {
		expect(t, q, e.do(t, http.MethodGet, "/api/v1/audit?"+q, admin(), nil), http.StatusBadRequest, field)
	}
}

// TestAuditCSVAccess: the export is for whom the listing is, and shows them
// no more.
func TestAuditCSVAccess(t *testing.T) {
	e := newRolesEnv(t)
	bob := e.member(t, "bob", meta.UserRoleNone, "npm maintainer")
	for _, repo := range []string{"npm", "pypi"} {
		e.appendAudit(t, meta.AuditEvent{Repo: repo, Action: meta.ActionPromote, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "a", Version: "1"},
			Reason: "promoted npm:a@1 from secret-staging"})
	}
	expect(t, "the whole log", e.as(t, bob, http.MethodGet, "/api/v1/audit?format=csv", nil), http.StatusForbidden, "")
	expect(t, "another repository's", e.as(t, bob, http.MethodGet, "/api/v1/audit?format=csv&repo=pypi", nil), http.StatusForbidden, "")
	r := e.as(t, bob, http.MethodGet, "/api/v1/audit?format=csv&repo=npm&action=promote", nil)
	rows := csvRows(t, r)
	if len(rows) != 2 || rows[1][2] != "npm" || strings.Contains(string(r.Body), "secret-staging") {
		t.Errorf("a maintainer's export: %q", rows)
	}
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/audit?format=csv", nil, nil), http.StatusUnauthorized, "")
	expect(t, "reader", e.do(t, http.MethodGet, "/api/v1/audit?format=csv", map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
}

// failingAudit is a store whose failAt-th ListAudit fails.
type failingAudit struct {
	*testutil.Store
	calls, failAt atomic.Int64
}

func (f *failingAudit) ListAudit(ctx context.Context, q meta.AuditFilter) ([]meta.AuditEvent, error) {
	if f.calls.Add(1) == f.failAt.Load() {
		return nil, errors.New("database gone")
	}
	return f.Store.ListAudit(ctx, q)
}

// TestAuditCSVPages exports more events than a page holds, and then with a
// store that fails half way: the client must notice.
func TestAuditCSVPages(t *testing.T) {
	fs := &failingAudit{}
	e := newEnvStore(t, true, func(c string) string { return c }, func(s *testutil.Store) meta.Store {
		fs.Store = s
		return fs
	})
	const n = 2500
	for i := range n {
		e.appendAudit(t, meta.AuditEvent{Repo: "npm", Coordinates: coord.Coordinates{Ecosystem: "npm", Name: fmt.Sprint("p", i), Version: "1"}})
	}
	rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/audit?format=csv", admin(), nil))[1:]
	if len(rows) != n || rows[0][5] != "p2499" || rows[n-1][5] != "p0" {
		t.Fatalf("%d rows", len(rows))
	}

	get := func() (int, error) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, e.url+"/api/v1/audit?format=csv", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tokenAdmin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, err
	}
	fs.failAt.Store(fs.calls.Load() + 3)
	if code, err := get(); code != http.StatusOK || err == nil {
		t.Errorf("an export that failed half way = %d, %v; want a broken body", code, err)
	}
	fs.failAt.Store(fs.calls.Load() + 1)
	if code, err := get(); code != http.StatusInternalServerError || err != nil {
		t.Errorf("an export that failed at once = %d, %v", code, err)
	}
}

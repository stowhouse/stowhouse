package meta

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// hostileName is a package name with characters that must survive storage,
// ordering and every later encoding unchanged.
const hostileName = "\"><script>alert('x')</script>"

func testPackages(t *testing.T, s Store) {
	ctx := context.Background()
	if got, err := s.ListPackages(ctx, PackageFilter{Repo: "npm"}); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty repository: %#v, %v", got, err)
	}
	put := func(repo, c, file string, created time.Time) Artifact {
		t.Helper()
		a := Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: mustCoord(t, c), Filename: file},
			Digest: blob.Sum([]byte(repo + c + file)), Size: 1, UpstreamURL: "https://registry.example/" + file, CreatedAt: created}
		if err := s.PutArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
		a.CreatedAt = us(created)
		return a
	}
	b1 := put("npm", "npm:b@1.0.0", "b-1.0.0.tgz", t0)
	b2 := put("npm", "npm:b@2.0.0", "b-2.0.0.tgz", t0.Add(time.Hour))
	b2x := put("npm", "npm:b@2.0.0", "b-2.0.0-extra.tgz", t0.Add(time.Hour))
	put("npm", "npm:a@1.0.0", "a-1.0.0.tgz", t0)
	put("npm", "npm:ba@1.0.0", "ba-1.0.0.tgz", t0)
	put("npm", "npm:@scope/c@1.0.0", "c-1.0.0.tgz", t0)
	put("npm", "npm:été@1.0.0", "ete-1.0.0.tgz", t0)
	put("npm", "npm:"+hostileName+"@1.0.0", "x-1.0.0.tgz", t0)
	put("other", "npm:b@9.0.0", "b-9.0.0.tgz", t0.Add(2*time.Hour))
	put("other", "npm:zzz@1.0.0", "zzz-1.0.0.tgz", t0)

	// Byte order: '"' < '@' < 'a' < 'b' < "ba" < 0xC3 ("é").
	all := []string{hostileName, "@scope/c", "a", "b", "ba", "été"}
	tests := []struct {
		name string
		f    PackageFilter
		want []string
	}{
		{"all", PackageFilter{Repo: "npm"}, all},
		{"first page", PackageFilter{Repo: "npm", Limit: 2}, all[:2]},
		{"second page", PackageFilter{Repo: "npm", After: all[1], Limit: 2}, all[2:4]},
		{"last page", PackageFilter{Repo: "npm", After: all[3], Limit: 2}, all[4:]},
		{"past the end", PackageFilter{Repo: "npm", After: all[5], Limit: 2}, []string{}},
		{"cursor between names", PackageFilter{Repo: "npm", After: "aa"}, all[3:]},
		{"prefix", PackageFilter{Repo: "npm", Prefix: "b"}, []string{"b", "ba"}},
		{"prefix and cursor", PackageFilter{Repo: "npm", Prefix: "b", After: "b"}, []string{"ba"}},
		{"cursor before prefix", PackageFilter{Repo: "npm", Prefix: "b", After: "a"}, []string{"b", "ba"}},
		{"unicode prefix", PackageFilter{Repo: "npm", Prefix: "é"}, []string{"été"}},
		{"no match", PackageFilter{Repo: "npm", Prefix: "x"}, []string{}},
		{"other repository", PackageFilter{Repo: "other"}, []string{"b", "zzz"}},
		{"no repository", PackageFilter{}, []string{}},
		{"unstorable cursor", PackageFilter{Repo: "npm", After: "\x00"}, []string{}},
		{"unstorable prefix", PackageFilter{Repo: "npm", Prefix: "\xff"}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.ListPackages(ctx, tt.f)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ListPackages(%+v) = %q, %v; want %q", tt.f, got, err, tt.want)
			}
		})
	}

	got, err := s.ListPackageArtifacts(ctx, "npm", "b", 0)
	if want := []Artifact{b2x, b2, b1}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ListPackageArtifacts(b) =\n%+v, %v\nwant\n%+v", got, err, want)
	}
	if got, err := s.ListPackageArtifacts(ctx, "npm", "b", 2); err != nil || len(got) != 2 || got[1].Filename != b2.Filename {
		t.Errorf("ListPackageArtifacts(b, 2) = %+v, %v", got, err)
	}
	if got, err := s.ListPackageArtifacts(ctx, "npm", hostileName, 0); err != nil || len(got) != 1 || got[0].Coordinates.Name != hostileName {
		t.Errorf("ListPackageArtifacts(hostile) = %+v, %v", got, err)
	}
	for _, name := range []string{"missing", "\x00"} {
		if got, err := s.ListPackageArtifacts(ctx, "npm", name, 0); err != nil || got == nil || len(got) != 0 {
			t.Errorf("ListPackageArtifacts(%q) = %+v, %v; want empty", name, got, err)
		}
	}

	// One version's artifacts, by file name in byte order ('-' before
	// '.'); never another version's,
	// ecosystem's or repository's.
	got, err = s.ListVersionArtifacts(ctx, "npm", b2.Coordinates)
	if want := []Artifact{b2x, b2}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ListVersionArtifacts(b 2.0.0) =\n%+v, %v\nwant\n%+v", got, err, want)
	}
	if got, err := s.ListVersionArtifacts(ctx, "other", b2.Coordinates); err != nil || got == nil || len(got) != 0 {
		t.Errorf("ListVersionArtifacts in another repository = %+v, %v; want empty", got, err)
	}
	for _, c := range []coord.Coordinates{
		{Ecosystem: "npm", Name: "b", Version: "9.9.9"},
		{Ecosystem: "pypi", Name: "b", Version: "2.0.0"},
		{Ecosystem: "npm", Name: "b"},
		{Ecosystem: "npm", Name: "\x00", Version: "2.0.0"},
	} {
		if got, err := s.ListVersionArtifacts(ctx, "npm", c); err != nil || got == nil || len(got) != 0 {
			t.Errorf("ListVersionArtifacts(%q) = %+v, %v; want empty", c, got, err)
		}
	}
}

func testAuditQuery(t *testing.T, s Store) {
	ctx := context.Background()
	events := []AuditEvent{
		{Time: t0, Repo: "npm", Action: ActionDecision, Coordinates: mustCoord(t, "npm:evil@1.0.0"), Decision: "deny", Rule: "osv"},
		{Time: t0.Add(time.Second), Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:evil@1.0.0"), Principal: "ada-laptop", OwnerUserID: 7},
		{Time: t0.Add(2 * time.Second), Repo: "npm", Action: ActionDecision, Coordinates: mustCoord(t, "npm:evil@2.0.0"), Decision: "allow"},
		{Time: t0.Add(3 * time.Second), Repo: "pypi", Action: ActionDecision, Coordinates: mustCoord(t, "pypi:evil@1.0.0"), Decision: "deny"},
		{Time: t0.Add(4 * time.Second), Repo: "npm", Action: ActionDecision, Coordinates: mustCoord(t, "npm:good@1.0.0"), Decision: "deny"},
		{Time: t0.Add(5 * time.Second), Repo: "npm", Action: ActionDecision, Coordinates: mustCoord(t, "npm:"+hostileName+"@1.0.0"), Decision: "hold"},
		{Time: t0.Add(6 * time.Second), Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:good@1.0.0"), Principal: "ci", AgentRun: 1, AgentName: "fixer", RunID: "run/1"},
		{Time: t0.Add(7 * time.Second), Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:good@2.0.0"), Principal: "ci", AgentRun: 2, AgentName: "fixer", RunID: "run/2"},
		{Time: t0.Add(8 * time.Second), Repo: "pypi", Action: ActionServe, Coordinates: mustCoord(t, "pypi:good@1.0.0"), Principal: "ci", AgentRun: 1, AgentName: "fixer", RunID: "run/1"},
	}
	for i, e := range events {
		id, err := s.AppendAudit(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		events[i].ID, events[i].Time = id, us(e.Time)
	}
	ev := func(is ...int) []AuditEvent {
		out := []AuditEvent{}
		for _, i := range is {
			out = append(out, events[i])
		}
		return out
	}
	tests := []struct {
		name string
		f    AuditFilter
		want []AuditEvent
	}{
		{"newest first", AuditFilter{Newest: true}, ev(8, 7, 6, 5, 4, 3, 2, 1, 0)},
		{"newest page", AuditFilter{Newest: true, Limit: 2}, ev(8, 7)},
		{"before", AuditFilter{Newest: true, BeforeID: events[4].ID, Limit: 2}, ev(3, 2)},
		{"before, last page", AuditFilter{Newest: true, BeforeID: events[1].ID, Limit: 2}, ev(0)},
		{"before the first", AuditFilter{Newest: true, BeforeID: events[0].ID}, ev()},
		{"before, ascending", AuditFilter{BeforeID: events[2].ID}, ev(0, 1)},
		{"name", AuditFilter{Name: "evil"}, ev(0, 1, 2, 3)},
		{"repo and name", AuditFilter{Repo: "npm", Name: "evil", Newest: true}, ev(2, 1, 0)},
		{"action", AuditFilter{Repo: "npm", Name: "evil", Action: ActionDecision, Newest: true}, ev(2, 0)},
		{"decision", AuditFilter{Decision: "deny"}, ev(0, 3, 4)},
		{"version", AuditFilter{Name: "evil", Version: "1.0.0"}, ev(0, 1, 3)},
		{"principal", AuditFilter{Principal: "ada-laptop"}, ev(1)},
		{"until", AuditFilter{Until: t0.Add(2 * time.Second)}, ev(0, 1)},
		{"since and until", AuditFilter{Since: t0.Add(time.Second), Until: t0.Add(4 * time.Second), Newest: true}, ev(3, 2, 1)},
		{"agent run", AuditFilter{AgentRun: 1}, ev(6, 8)},
		{"agent run, newest page", AuditFilter{AgentRun: 1, Newest: true, Limit: 1}, ev(8)},
		{"agent run, next page", AuditFilter{AgentRun: 1, Newest: true, BeforeID: events[8].ID}, ev(6)},
		{"agent run and repo", AuditFilter{AgentRun: 1, Repo: "pypi"}, ev(8)},
		{"agent name", AuditFilter{AgentName: "fixer", Newest: true}, ev(8, 7, 6)},
		{"run ID", AuditFilter{RunID: "run/2"}, ev(7)},
		{"agent name and run ID", AuditFilter{AgentName: "other", RunID: "run/2"}, ev()},
		{"unstorable run ID", AuditFilter{RunID: "\x00"}, ev()},
		{"unstorable version", AuditFilter{Version: "\x00"}, ev()},
		{"unstorable principal", AuditFilter{Principal: "\xff"}, ev()},
		{"hostile name", AuditFilter{Name: hostileName}, ev(5)},
		{"unstorable name", AuditFilter{Name: "\xff"}, ev()},
		{"unstorable decision", AuditFilter{Decision: "\x00"}, ev()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.ListAudit(ctx, tt.f)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ListAudit(%+v) =\n%+v, %v\nwant\n%+v", tt.f, got, err, tt.want)
			}
		})
	}
}

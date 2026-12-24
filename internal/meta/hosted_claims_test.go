package meta

import (
	"context"
	"slices"
	"testing"
)

// testHostedClaimsIn checks the cross-repository claim listing the
// dependency-confusion rule loads: every claim of the repositories asked
// for, unpublished names included, by name and then repository.
func testHostedClaimsIn(t *testing.T, s Store) {
	ctx := context.Background()
	for _, p := range []struct {
		repo, name string
		claim      bool
	}{
		{"npm-a", "tool", true},
		{"npm-b", "tool", true},
		{"npm-b", "@acme/lib", true},
		{"npm-a", "unclaimed", false},
		{"pypi", "acme-lib", true},
	} {
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: p.repo, Name: p.name, Version: &HostedVersion{Version: "1"},
			Files: []HostedFile{hostedFile(p.name+"/1", p.repo+p.name)}, Claim: p.claim, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	// An unpublished name stays claimed, so it stays listed.
	if _, err := s.DeleteHostedPackage(ctx, "npm-b", "@acme/lib"); err != nil {
		t.Fatal(err)
	}
	keys := func(repos []string) []string {
		t.Helper()
		cs, err := s.ListHostedClaimsIn(ctx, repos)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, c := range cs {
			if c.ClaimedBy != "ci" || !c.ClaimedAt.Equal(us(t0)) {
				t.Errorf("claim %+v", c)
			}
			out = append(out, c.Repo+":"+c.Name)
		}
		return out
	}
	for _, tt := range []struct {
		repos []string
		want  []string
	}{
		{[]string{"npm-a", "npm-b"}, []string{"npm-b:@acme/lib", "npm-a:tool", "npm-b:tool"}},
		{[]string{"npm-b", "npm-a"}, []string{"npm-b:@acme/lib", "npm-a:tool", "npm-b:tool"}},
		{[]string{"npm-a"}, []string{"npm-a:tool"}},
		{[]string{"pypi", "nope"}, []string{"pypi:acme-lib"}},
		{[]string{"\x00", ""}, []string{}},
		{nil, []string{}},
	} {
		if got := keys(tt.repos); !slices.Equal(got, tt.want) {
			t.Errorf("ListHostedClaimsIn(%q) = %q, want %q", tt.repos, got, tt.want)
		}
	}
}

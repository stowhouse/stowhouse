package policy

import (
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestInternalNames: claims count without any rule, internal_names with a
// rule even when it ignores claims or runs dry, and unreadable claims are an
// error.
func TestInternalNames(t *testing.T) {
	claims := &fakeClaims{claims: map[string][]meta.HostedClaim{"npm": {{Repo: "internal", Name: "claimed"}}}}
	rule := depConfRule(config.FailOpen, config.DependencyConfusion{InternalNames: []string{"@acme/*"}})
	names := []string{"claimed", "@acme/x", "left-pad"}
	for _, tc := range []struct {
		rules []config.Rule
		want  []string
	}{
		{nil, []string{"claimed"}},
		{[]config.Rule{rule}, []string{"@acme/x", "claimed"}},
	} {
		e, err := New(Options{Repo: "npm", Rules: tc.rules, Store: newFakeStore(), Claims: claims, DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.InternalNames(t.Context(), "npm", names)
		if s := slices.Sorted(maps.Keys(got)); err != nil || !slices.Equal(s, tc.want) {
			t.Errorf("%d rules: %q, %v; want %q", len(tc.rules), s, err, tc.want)
		}
	}
	e, err := New(Options{Repo: "npm", Store: newFakeStore(), Claims: claims})
	if err != nil {
		t.Fatal(err)
	}
	claims.setErr(errors.New("down"))
	if _, err := e.InternalNames(t.Context(), "npm", names); err == nil {
		t.Error("unreadable claims are no error")
	}
}

// TestRefusedNames: a name is refused as asking for it would be: by the
// patterns, by a claim only where the rule reads them, and for its likeness
// to an internal one. A dry run refuses none, nothing reaches the queue of
// held names, and unreadable claims are an error.
func TestRefusedNames(t *testing.T) {
	claims := &fakeClaims{claims: map[string][]meta.HostedClaim{"pypi": {{Repo: "internal", Name: "claimed"}}}}
	names := []string{"acme-x", "claimed", "claimd", "six"}
	patterns := config.DependencyConfusion{InternalNames: []string{"acme-*"}}
	all := config.DependencyConfusion{InternalNames: []string{"acme-*"}, HostedClaims: true}
	dry := depConfRule(config.FailClosed, all)
	dry.DryRun = true
	for _, tc := range []struct {
		name  string
		rules []config.Rule
		repo  bool // dry-run of the repository
		want  []string
	}{
		{"no rule", nil, false, nil},
		{"patterns", []config.Rule{depConfRule(config.FailClosed, patterns)}, false, []string{"acme-x"}},
		{"claims", []config.Rule{depConfRule(config.FailClosed, all)}, false, []string{"acme-x", "claimd", "claimed"}},
		{"dry-run rule", []config.Rule{dry}, false, nil},
		{"dry-run repository", []config.Rule{depConfRule(config.FailClosed, all)}, true, nil},
	} {
		reviews := &fakeReviews{}
		e, err := New(Options{Repo: "py", Rules: tc.rules, Store: newFakeStore(), Claims: claims, Reviews: reviews, DryRun: tc.repo})
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.RefusedNames(t.Context(), "pypi", names)
		if s := slices.Sorted(maps.Keys(got)); err != nil || !slices.Equal(s, tc.want) {
			t.Errorf("%s: %q, %v; want %q", tc.name, s, err, tc.want)
		}
		if len(reviews.held) != 0 {
			t.Errorf("%s: held %v", tc.name, reviews.held)
		}
	}
	e, err := New(Options{Repo: "py", Rules: []config.Rule{depConfRule(config.FailOpen, all)}, Store: newFakeStore(), Claims: claims})
	if err != nil {
		t.Fatal(err)
	}
	claims.setErr(errors.New("down"))
	if _, err := e.RefusedNames(t.Context(), "pypi", names); err == nil {
		t.Error("unreadable claims are no error")
	}
}

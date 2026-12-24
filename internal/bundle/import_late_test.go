package bundle

import (
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestOrderLate: a referrer whose subject is another late referrer comes
// after it, however the bundle sorted them; flags travel with records.
func TestOrderLate(t *testing.T) {
	d := func(s string) blob.Digest { return blob.Sum([]byte(s)) }
	ref := func(name, subject string) *record.OCIManifest {
		s := d(subject)
		return &record.OCIManifest{Repo: "images", Name: "app", Digest: d(name), Subject: &s}
	}
	a, b, c := ref("a", "image"), ref("b", "c"), ref("c", "a")
	got := orderLate([]lateRecord{{b, true}, {c, false}, {a, true}})
	if len(got) != 3 || got[0].rec != a || got[1].rec != c || got[2].rec != b || !got[0].resumed || got[1].resumed || !got[2].resumed {
		t.Errorf("order = %+v", got)
	}
	cycle := orderLate([]lateRecord{{ref("x", "y"), false}, {ref("y", "x"), false}})
	if len(cycle) != 2 {
		t.Errorf("cycle = %+v", cycle)
	}
}

// TestImportClaimFollowsItsVersion: a deferred claim written just before
// its version is removed again when the version's write fails, and the
// run's report still counts it refused.
func TestImportClaimFollowsItsVersion(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	calls := 0
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy, opts.Store = true, flakyStore{Store: tg.store, err: errInjected, calls: &calls}
	rep, err := tg.importBytes(b, opts)
	if !errors.Is(err, errInjected) {
		t.Fatalf("import = %v", err)
	}
	cs, err := tg.store.ListHostedClaimsIn(t.Context(), []string{"npm-internal", "npm-runtime"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		vs, err := tg.store.ListHostedVersions(t.Context(), c.Repo, c.Name)
		if err != nil {
			t.Fatal(err)
		}
		if len(vs) == 0 {
			t.Errorf("claim of %s/%s without a version left after the failed write", c.Repo, c.Name)
		}
	}
	if rep == nil || rep.Counts[record.KindHostedName] == nil || rep.Counts[record.KindHostedName].Refused == 0 {
		t.Errorf("claims not counted after the failure: %+v", rep)
	}
	if _, err := tg.store.GetHostedClaim(t.Context(), "npm-internal", "pkg"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("claim of pkg = %v", err)
	}
}

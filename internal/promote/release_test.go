package promote

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// release makes the release name 1 of items' versions and returns its
// promotion, whose items are in the release's order.
func (e *env) release(name string, items ...BuildItem) ReleaseRequest {
	e.t.Helper()
	r := meta.Release{Name: name, Version: "1", CreatedAt: t0, CreatedBy: "ci"}
	for _, it := range items {
		a := meta.BuildArtifact{Repo: it.Request.From, Name: it.Request.Package, Version: it.Request.Version, Ecosystem: e.repos[it.Request.From].Config.Format}
		if it.File {
			a.Version = ""
		}
		r.Entries = append(r.Entries, a)
	}
	got, _, err := e.store.PutRelease(e.t.Context(), r, meta.BuildClaim{Repo: r.Entries[0].Repo, Package: r.Entries[0].Name},
		func(meta.Release, string) (manifest, signatures []byte, err error) { return []byte("{}"), nil, nil })
	if err != nil {
		e.t.Fatal(err)
	}
	req := ReleaseRequest{ID: got.ID, Name: name, Version: "1"}
	for _, a := range got.Entries {
		i := slices.IndexFunc(items, func(it BuildItem) bool { return it.Request.From == a.Repo && it.Request.Package == a.Name })
		req.Items = append(req.Items, items[i])
	}
	return req
}

func (e *env) promotions() int {
	e.t.Helper()
	ps, err := e.store.ListPromotions(e.t.Context(), meta.PromotionFilter{})
	if err != nil {
		e.t.Fatal(err)
	}
	return len(ps)
}

// TestPromoteReleaseChecks: a release passes each check of a promotion, for
// every version, and none is promoted when one fails.
func TestPromoteReleaseChecks(t *testing.T) {
	e := newEnv(t)
	item := func(to, name string) BuildItem {
		return buildItem("staging", to, name, e.publish("staging", name, "1.0.0", npmTarball(name, "1.0.0")))
	}
	a, b := item("prod", "a"), item("prod", "b")
	req := e.release("app", a, b)
	into := func(to string) ReleaseRequest {
		out := req
		out.Items = slices.Clone(req.Items)
		for i := range out.Items {
			out.Items[i].Request.To = to
		}
		return out
	}
	stale := into("prod")
	stale.Items[1].Pin = Pin{Files: a.Pin.Files}
	e.publish("frozen", "b", "1.0.0", npmTarball("b", "other"))
	for name, tc := range map[string]struct {
		c    Caller
		req  ReleaseRequest
		kind func(error) bool
		want string
	}{
		"other files":                 {admin, stale, isKind(ErrConflict), "not_attempted failed"},
		"other content in the target": {admin, into("frozen"), isKind(ErrConflict), "not_attempted failed"},
		"a rule of the target":        {admin, into("aged"), refusedIn("aged", "week"), "failed failed"},
		"a replica":                   {admin, into("replica"), isKind(ErrConflict), "failed failed"},
		"a proxy":                     {admin, into("npm-proxy"), isKind(ErrInvalid), "failed failed"},
		"another format":              {admin, into("pypi-prod"), isKind(ErrInvalid), "failed failed"},
		"no right to write one": {Caller{Principal: "ci", Authorize: func(repo string, a auth.Action, name string) error {
			if repo == "prod" && a == auth.ActionWrite && name == "b" {
				return errDeniedBuild
			}
			return nil
		}}, into("prod"), isKind(errDeniedBuild), "not_attempted failed"},
	} {
		out, rec, err := e.svc.PromoteRelease(t.Context(), tc.c, tc.req)
		if !tc.kind(err) || statuses(out) != tc.want || rec.ID != 0 {
			t.Errorf("%s = %s, %v", name, statuses(out), err)
		}
	}
	if n := e.promotions(); n != 0 {
		t.Fatalf("%d promotions by refused releases", n)
	}
	out, rec, err := e.svc.PromoteRelease(t.Context(), admin, req)
	if err != nil || statuses(out) != "promoted promoted" || rec.ID == 0 || out[1].Result.Promotion.ID == 0 || rec.Targets[1].PromotionID != out[1].Result.Promotion.ID {
		t.Fatalf("PromoteRelease = %s, %+v, %v", statuses(out), rec, err)
	}
	if n := len(e.auditLines(meta.ActionPromote)); n != 4 { // In either repository.
		t.Errorf("%d promotion events", n)
	}
	if n := len(e.auditLines(meta.ActionReleasePromote)); n != 1 {
		t.Errorf("%d release events", n)
	}
	if out, rec, err = e.svc.PromoteRelease(t.Context(), admin, req); err != nil || statuses(out) != "unchanged unchanged" || rec.ID != 0 {
		t.Errorf("repeated = %s, %+v, %v", statuses(out), rec, err)
	}
}

func isKind(kind error) func(error) bool { return func(err error) bool { return errors.Is(err, kind) } }

// changing runs change between the checks of a release and its transaction.
type changing struct {
	Store
	change func()
}

func (s changing) PromoteRelease(ctx context.Context, p meta.ReleasePromotion) (meta.ReleasePromoteResult, error) {
	s.change()
	return s.Store.PromoteRelease(ctx, p)
}

// changedRepos serves a repository by another policy from the second time on
// that it is asked for after armed.
type changedRepos struct {
	repoMap
	after int
	to    *policy.Engine
}

func (r *changedRepos) Repository(name string) (Repository, bool) {
	got, ok := r.repoMap.Repository(name)
	if name == "redeploy" {
		if r.after--; r.after < 0 {
			got.Policy = r.to
		}
	}
	return got, ok
}

// TestPromoteReleaseRaces: what changes between the checks and the transaction
// stops the release whole, with an error that says to retry, and what the
// client does after the checks does not.
func TestPromoteReleaseRaces(t *testing.T) {
	newRelease := func(t *testing.T) (*env, ReleaseRequest) {
		e := newEnv(t)
		var items []BuildItem
		for _, name := range []string{"a", "b"} {
			items = append(items, buildItem("staging", "redeploy", name, e.publish("staging", name, "1.0.0", npmTarball(name, "1.0.0"))))
		}
		return e, e.release("app", items...)
	}
	t.Run("source deleted", func(t *testing.T) {
		e, req := newRelease(t)
		e.svc.store = changing{e.store, func() {
			if _, err := e.store.DeleteHostedVersion(t.Context(), "staging", "b", "1.0.0"); err != nil {
				t.Error(err)
			}
		}}
		out, _, err := e.svc.PromoteRelease(t.Context(), admin, req)
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "retry") || e.promotions() != 0 {
			t.Errorf("= %s, %v", statuses(out), err)
		}
		if len(e.auditLines(meta.ActionPromoteRefuse)) != 1 {
			t.Error("the refusal is not audited")
		}
	})
	t.Run("policy changed", func(t *testing.T) {
		e, req := newRelease(t)
		e.svc.repos = &changedRepos{e.repos, 2, e.repos["aged"].Policy}
		out, _, err := e.svc.PromoteRelease(t.Context(), admin, req)
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "configuration") || e.promotions() != 0 {
			t.Errorf("= %s, %v", statuses(out), err)
		}
	})
	t.Run("client gone", func(t *testing.T) {
		e, req := newRelease(t)
		ctx, cancel := context.WithCancel(t.Context())
		e.svc.store = changing{e.store, cancel}
		if out, _, err := e.svc.PromoteRelease(ctx, admin, req); err != nil || statuses(out) != "promoted promoted" {
			t.Errorf("= %s, %v", statuses(out), err)
		}
	})
	t.Run("another one under way", func(t *testing.T) {
		e, req := newRelease(t)
		e.svc.store = changing{e.store, func() {
			if out, _, err := e.svc.PromoteRelease(t.Context(), admin, req); !errors.Is(err, ErrConflict) || statuses(out) != "not_attempted not_attempted" {
				t.Errorf("a second one = %s, %v", statuses(out), err)
			}
		}}
		if _, _, err := e.svc.PromoteRelease(t.Context(), admin, req); err != nil {
			t.Error(err)
		}
	})
	t.Run("store fails", func(t *testing.T) {
		e, req := newRelease(t)
		req.ID += 7
		if out, _, err := e.svc.PromoteRelease(t.Context(), admin, req); !errors.Is(err, ErrNotFound) || statuses(out) != "not_attempted not_attempted" {
			t.Errorf("a release that is gone = %s, %v", statuses(out), err)
		}
	})
}

// TestPromoteReleaseEqualVersions: two versions that clients take for one are
// refused also when they come together.
func TestPromoteReleaseEqualVersions(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"gems", "gems2", "gems-prod"} {
		e.repos[name] = hostedRepo(t, e.store, name, config.FormatRubyGems, config.DeployDisableRedeploy, false)
	}
	gem := func(from, version string) BuildItem {
		files := e.publish(from, "web", version, "gems/web-"+version+".gem")
		return BuildItem{Request: Request{From: from, To: "gems-prod", Package: "web", Version: version}, Pin: Pin{Files: meta.PromotedFiles(files)}}
	}
	req := e.release("web", gem("gems", "1.0"), gem("gems2", "1.0.0"))
	if out, _, err := e.svc.PromoteRelease(t.Context(), admin, req); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "same version") || e.promotions() != 0 {
		t.Errorf("= %s, %v", statuses(out), err)
	}
}

// TestPromoteReleaseOCI: images go with what refers to them, a tag that moved
// stops the release, and so do too many manifests.
func TestPromoteReleaseOCI(t *testing.T) {
	e := newOCIEnv(t)
	item := func(name, ref string) BuildItem {
		return BuildItem{Request: Request{From: ociStage, To: "oci-free", Package: name, Version: ref}, Pin: Pin{Digest: e.image(name, ref, name)}}
	}
	e.repos["oci-free"] = e.repo("oci-free", false, nil)
	items := []BuildItem{item("acme/api", "v1"), item("acme/app", "v1")}
	r := meta.Release{Name: "app", Version: "1", CreatedAt: t0, CreatedBy: "ci"}
	for _, it := range items {
		r.Entries = append(r.Entries, meta.BuildArtifact{Repo: ociStage, Ecosystem: config.FormatOCI, Name: it.Request.Package, Tag: "v1"})
	}
	got, _, err := e.store.PutRelease(t.Context(), r, meta.BuildClaim{Repo: ociStage, Package: "acme/api"},
		func(meta.Release, string) (manifest, signatures []byte, err error) { return []byte("{}"), nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	req := ReleaseRequest{ID: got.ID, Name: "app", Version: "1", Items: items}
	limit := maxReleaseManifests
	maxReleaseManifests = 10
	out, _, err := e.svc.PromoteRelease(t.Context(), admin, req)
	maxReleaseManifests = limit
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "manifests together") {
		t.Errorf("too many manifests = %s, %v", statuses(out), err)
	}
	if out, rec, err := e.svc.PromoteRelease(t.Context(), admin, req); err != nil || statuses(out) != "promoted promoted" || rec.ID == 0 {
		t.Fatalf("PromoteRelease = %s, %v", statuses(out), err)
	}
	if out, _, err := e.svc.PromoteRelease(t.Context(), admin, req); err != nil || statuses(out) != "unchanged unchanged" {
		t.Errorf("repeated = %s, %v", statuses(out), err)
	}
	e.image("acme/app", "v1", "moved")
	if out, _, err := e.svc.PromoteRelease(t.Context(), admin, req); !errors.Is(err, ErrConflict) || statuses(out) != "not_attempted failed" || !strings.Contains(err.Error(), "the release recorded") {
		t.Errorf("after the tag moved = %s, %v", statuses(out), err)
	}
}

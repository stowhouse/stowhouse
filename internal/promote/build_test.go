package promote

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func buildItem(from, to, name string, files []meta.HostedFile) BuildItem {
	const version = "1.0.0"
	return BuildItem{Request: Request{From: from, To: to, Package: name, Version: version}, Pin: Pin{Files: meta.PromotedFiles(files)}}
}

func statuses(out []BuildOutcome) string {
	var s []string
	for _, o := range out {
		s = append(s, o.Status)
	}
	return strings.Join(s, " ")
}

// TestPromoteBuildInPart: what the checks cannot foresee stops a build part
// way. What was promoted stays, the answer says so, and repeating the call
// promotes the rest.
func TestPromoteBuildInPart(t *testing.T) {
	e := newEnv(t)
	small := hostedRepo(t, e.store, "small", config.FormatNPM, config.DeployDisableRedeploy, false)
	var items []BuildItem
	size := int64(0)
	for _, name := range []string{"a", "b", "c"} {
		tarball := npmTarball(name, "1.0.0")
		size = int64(len(tarball))
		items = append(items, buildItem("staging", "small", name, e.publish("staging", name, "1.0.0", tarball)))
	}
	small.Config.Quota = &config.RepositoryQuota{MaxBytes: size}
	e.repos["small"] = small
	out, err := e.svc.PromoteBuild(t.Context(), admin, items)
	if !errors.Is(err, ErrConflict) || statuses(out) != "promoted failed not_attempted" || !strings.Contains(out[1].Err.Error(), "quota") || out[0].Result.Promotion.ID == 0 {
		t.Fatalf("PromoteBuild = %s, %v", statuses(out), err)
	}
	small.Config.Quota.MaxBytes = 3 * size
	out, err = e.svc.PromoteBuild(t.Context(), admin, items)
	if err != nil || statuses(out) != "unchanged promoted promoted" {
		t.Errorf("repeated = %s, %v", statuses(out), err)
	}
	if n := len(e.auditLines(meta.ActionPromote)); n != 6 { // In either repository.
		t.Errorf("%d promotion events", n)
	}
}

var errDeniedBuild = errors.New("denied")

// TestPromoteBuildChecks: a build passes each check of a promotion, and none
// of it is promoted when one version fails one.
func TestPromoteBuildChecks(t *testing.T) {
	e := newEnv(t)
	good := e.publish("staging", "a", "1.0.0", npmTarball("a", "1.0.0"))
	first := buildItem("staging", "prod", "a", good)
	e.publish("staging", "b", "1.0.0", npmTarball("b", "1.0.0"))
	other := buildItem("staging", "prod", "b", good)
	proxied := buildItem("npm-proxy", "prod", "b", good)
	twice := first
	twice.Request.From = "redeploy"
	for name, tc := range map[string]struct {
		c     Caller
		items []BuildItem
		kind  error
		want  string
	}{
		"other files":     {admin, []BuildItem{first, other}, ErrConflict, "not_attempted failed"},
		"no pinned files": {admin, []BuildItem{first, {Request: other.Request}}, ErrConflict, "not_attempted failed"},
		"a proxy by now":  {admin, []BuildItem{first, proxied}, ErrConflict, "not_attempted failed"},
		"two sources":     {admin, []BuildItem{first, twice}, ErrInvalid, "not_attempted failed"},
		"no right to write": {Caller{Principal: "ci", Authorize: func(repo string, a auth.Action, _ string) error {
			if repo == "prod" && a == auth.ActionWrite {
				return errDeniedBuild
			}
			return nil
		}}, []BuildItem{first, other}, errDeniedBuild, "failed failed"},
	} {
		out, err := e.svc.PromoteBuild(t.Context(), tc.c, tc.items)
		if !errors.Is(err, tc.kind) || statuses(out) != tc.want {
			t.Errorf("%s = %s, %v", name, statuses(out), err)
		}
	}
	if _, err := e.store.GetHostedVersion(t.Context(), "prod", "a", "1.0.0"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("promoted by a refused build: %v", err)
	}
	// A target that redeploys takes a rebuilt version, as from Promote; one
	// that does not refuses before it promotes the other.
	rebuilt := func(to string) []BuildItem {
		e.publish(to, "b", "1.0.0", npmTarball("b", "old"))
		files, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "staging", Name: "b", Version: "1.0.0"})
		if err != nil {
			t.Fatal(err)
		}
		return []BuildItem{buildItem("staging", to, "a", good), buildItem("staging", to, "b", files)}
	}
	if out, err := e.svc.PromoteBuild(t.Context(), admin, rebuilt("frozen")); !errors.Is(err, ErrConflict) || statuses(out) != "not_attempted failed" {
		t.Errorf("into a target with other files = %s, %v", statuses(out), err)
	}
	if out, err := e.svc.PromoteBuild(t.Context(), admin, rebuilt("redeploy")); err != nil || statuses(out) != "promoted promoted" {
		t.Errorf("into a target that redeploys = %s, %v", statuses(out), err)
	}
}

// TestPromoteBuildOCI: the image a build recorded is promoted, by its tag
// while the tag still names it, and an immutable tag of the target is seen
// before anything is promoted.
func TestPromoteBuildOCI(t *testing.T) {
	e := newOCIEnv(t)
	e.repos["oci-tags"] = e.repo("oci-tags", false, []string{"v*"})
	item := func(name, ref string, d blob.Digest) BuildItem {
		return BuildItem{Request: Request{From: ociStage, To: "oci-tags", Package: name, Version: ref}, Pin: Pin{Digest: d}}
	}
	one, api := e.image("acme/app", "v1", "one"), e.image("acme/api", "v1", "api")
	items := []BuildItem{item("acme/api", "v1", api), item("acme/app", "v1", one)}
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); err != nil || statuses(out) != "promoted promoted" {
		t.Fatalf("PromoteBuild = %s, %v", statuses(out), err)
	}
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); err != nil || slices.ContainsFunc(out, func(o BuildOutcome) bool { return o.Err != nil }) {
		t.Errorf("repeated = %s, %v", statuses(out), err)
	}
	two := e.image("acme/app", "v1", "two")
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); !errors.Is(err, ErrConflict) || statuses(out) != "not_attempted failed" || !strings.Contains(err.Error(), "no longer the image") {
		t.Errorf("after the tag moved = %s, %v", statuses(out), err)
	}
	before, err := e.store.ListPromotions(t.Context(), meta.PromotionFilter{})
	if err != nil {
		t.Fatal(err)
	}
	items[1] = item("acme/app", "v1", two)
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); !errors.Is(err, ErrConflict) || statuses(out) != "not_attempted failed" || !strings.Contains(err.Error(), "immutable") {
		t.Errorf("over an immutable tag = %s, %v", statuses(out), err)
	}
	if after, err := e.store.ListPromotions(t.Context(), meta.PromotionFilter{}); err != nil || len(after) != len(before) {
		t.Errorf("%d promotions, %d before, %v", len(after), len(before), err)
	}
	// Policy decides as for one image: oci-prod wants a signature.
	signed := e.image("acme/signed", "s1", "signed")
	e.in(ociStage, t0.Add(time.Minute)).sign("acme/signed", signed, e.key)
	for i, it := range []BuildItem{item("acme/signed", "s1", signed), item("acme/api", api.String(), api)} {
		it.Request.To = "oci-prod"
		items[i] = it
	}
	var refused *RefusedError
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items); !errors.As(err, &refused) || statuses(out) != "not_attempted failed" {
		t.Errorf("an unsigned image in the build = %s, %v", statuses(out), err)
	}
	if out, err := e.svc.PromoteBuild(t.Context(), admin, items[:1]); err != nil || statuses(out) != "promoted" {
		t.Errorf("the signed image = %s, %v", statuses(out), err)
	}
}

package hosted

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

func gatedRepo(t *testing.T, dryRun bool, out *testutil.SyncBuffer) *Repo {
	t.Helper()
	store := testutil.NewStore()
	eng, err := policy.New(policy.Options{Repo: "h", Store: store, Rules: []config.Rule{testutil.PublishGateRule()}, DryRun: dryRun})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: out})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	h, err := New(repoConfig("", 0), format.Deps{Hosted: store, Blobs: &fakeBlobs{}, Policy: eng, Audit: rec}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCheckPublish(t *testing.T) {
	ctx := t.Context()
	var out testutil.SyncBuffer
	h := gatedRepo(t, false, &out)
	ok := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "fine.tgz"}
	if check, err := h.CheckPublish(ctx, policy.VersionInfo{Coordinates: ok, ArtifactDigest: "sha256:aa"}); err != nil || check.DryRunFindings != nil {
		t.Errorf("allowed publish: %+v, %v", check, err)
	}

	bad := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "blocked.tgz"}
	_, err := h.CheckPublish(ctx, policy.VersionInfo{Coordinates: bad, ArtifactDigest: "sha256:bb"})
	var he *Error
	if !errors.As(err, &he) || he.Status != http.StatusForbidden || he.Result != ResultRefused ||
		he.Msg != "refused by policy rule gate: test gate refuses blocked.tgz (sha256:bb)" {
		t.Fatalf("refused publish: %#v", err)
	}
	// FailUpload answers it with its status and audits the refusal.
	w := httptest.NewRecorder()
	h.FailUpload(w, httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/blocked.tgz", nil), bad, err)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "test gate refuses") {
		t.Errorf("response %d %q", w.Code, w.Body.String())
	}
	if log := out.String(); !strings.Contains(log, `"action":"hosted_refuse"`) || !strings.Contains(log, `"result":"refused"`) {
		t.Errorf("audit log:\n%s", log)
	}

	if _, err := h.CheckPublish(ctx, policy.VersionInfo{Coordinates: coord.Coordinates{Ecosystem: "npm"}}); !errors.Is(err, policy.ErrInvalid) {
		t.Errorf("invalid coordinates: %v, want policy.ErrInvalid", err)
	}
}

// TestPublishKeepsCallerRedeploy checks a publish the caller marks
// replaceable (a Maven SNAPSHOT file) replaces an existing file in a
// repository that does not redeploy, while an unmarked one is refused.
func TestPublishKeepsCallerRedeploy(t *testing.T) {
	ctx := t.Context()
	var out testutil.SyncBuffer
	h := gatedRepo(t, false, &out)
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "fine.tgz"}
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/fine.tgz", nil)
	publish := func(d byte, redeploy bool) (bool, error) {
		f := meta.HostedFile{Path: "fine.tgz", Digest: blob.Digest{d}, Size: 1, ContentType: "application/octet-stream", SHA1: make([]byte, 20),
			Pin: testutil.PinBlob(t, h.store.(testutil.Pinner), blob.Digest{d})}
		return h.Publish(ctx, r, c, meta.HostedPublish{Name: c.Name, Files: []meta.HostedFile{f}, Redeploy: redeploy})
	}
	if replaced, err := publish(1, false); err != nil || replaced {
		t.Fatalf("first publish: %v, %v", replaced, err)
	}
	var he *Error
	if _, err := publish(2, false); !errors.As(err, &he) || he.Status != http.StatusConflict {
		t.Errorf("unmarked republish: %v, want 409", err)
	}
	if replaced, err := publish(3, true); err != nil || !replaced {
		t.Errorf("marked republish: %v, %v", replaced, err)
	}
}

// TestCheckPublishDryRun checks a repository in policy dry-run publishes
// what a rule would refuse, and the publish's audit event carries the
// finding.
func TestCheckPublishDryRun(t *testing.T) {
	ctx := t.Context()
	var out testutil.SyncBuffer
	h := gatedRepo(t, true, &out)
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: "blocked.tgz"}
	check, err := h.CheckPublish(ctx, policy.VersionInfo{Coordinates: c})
	if err != nil {
		t.Fatalf("a repository in policy dry-run refused: %v", err)
	}
	if len(check.DryRunFindings) != 1 || check.DryRunFindings[0] != "gate" || !strings.Contains(check.Reason, "test gate refuses") {
		t.Fatalf("check = %+v", check)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/blocked.tgz", nil)
	f := meta.HostedFile{Path: "blocked.tgz", Digest: blob.Digest{1}, Size: 1, ContentType: "application/octet-stream", SHA1: make([]byte, 20), SHA512: make([]byte, 64),
		Pin: testutil.PinBlob(t, h.store.(testutil.Pinner), blob.Digest{1})}
	if _, err := h.Publish(ctx, r, c, meta.HostedPublish{Name: c.Name, Files: []meta.HostedFile{f}}, check); err != nil {
		t.Fatal(err)
	}
	log := out.String()
	if !strings.Contains(log, `"action":"hosted_publish"`) || !strings.Contains(log, `"dry_run_findings":["gate"]`) ||
		!strings.Contains(log, `"policy_reason":"allowed; dry-run rule gate would deny`) {
		t.Errorf("audit log:\n%s", log)
	}
}

// TestPublishForgetsReplacedDecisions checks a publish that replaces a
// version, or publishes again one that was deleted (by retention, an admin
// or an unpublish), drops the cached policy decisions of its coordinates,
// whichever format called it, because a verdict reached on the old bytes
// must not answer for the new.
func TestPublishForgetsReplacedDecisions(t *testing.T) {
	ctx := t.Context()
	var out testutil.SyncBuffer
	h := gatedRepo(t, false, &out)
	store := h.store.(*testutil.Store)
	c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "1.0.0"}
	now := h.now()
	decide := func() {
		t.Helper()
		if err := store.PutDecision(ctx, meta.Decision{Coordinates: c, RuleSetHash: "rules", Verdict: "allow", Reason: "ok",
			DecidedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	cached := func() bool {
		_, err := store.GetDecision(ctx, c, "rules", now)
		return err == nil
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/lib", nil)
	publish := func(d byte, redeploy bool) {
		t.Helper()
		f := meta.HostedFile{Path: "lib/-/lib-1.0.0.tgz", Digest: blob.Digest{d}, Size: 1, ContentType: "application/octet-stream", SHA1: make([]byte, 20),
			Pin: testutil.PinBlob(t, store, blob.Digest{d})}
		if _, err := h.Publish(ctx, r, c, meta.HostedPublish{Name: c.Name, Version: &meta.HostedVersion{Version: c.Version},
			Files: []meta.HostedFile{f}, Redeploy: redeploy}); err != nil {
			t.Fatal(err)
		}
	}
	publish(1, false)
	decide()
	publish(2, true)
	if cached() {
		t.Error("a publish that replaced the version kept its cached decision")
	}
	decide()
	if _, err := store.DeleteHostedVersion(ctx, "h", c.Name, c.Version); err != nil {
		t.Fatal(err)
	}
	publish(3, false)
	if cached() {
		t.Error("a publish of a deleted version kept the decision cached on its old bytes")
	}
}

// TestPublishForgetsMovedVersionDecisions checks a redeploy that moves a
// file to another version (an apt or rpm package rebuilt as a new version
// at the same path) drops the cached decisions of the version the file
// belonged to, not only the new version's (#145).
func TestPublishForgetsMovedVersionDecisions(t *testing.T) {
	ctx := t.Context()
	var out testutil.SyncBuffer
	h := gatedRepo(t, false, &out)
	store := h.store.(*testutil.Store)
	now := h.now()
	v1 := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "1.0.0"}
	v2 := coord.Coordinates{Ecosystem: config.FormatNPM, Name: "lib", Version: "2.0.0"}
	r := httptest.NewRequestWithContext(ctx, http.MethodPut, "/repository/h/lib", nil)
	publish := func(c coord.Coordinates, d byte, redeploy bool) {
		t.Helper()
		f := meta.HostedFile{Path: "pool/lib.pkg", Version: c.Version, Digest: blob.Digest{d}, Size: 1, ContentType: "application/octet-stream",
			SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, store, blob.Digest{d})}
		if _, err := h.Publish(ctx, r, c, meta.HostedPublish{Name: c.Name, Version: &meta.HostedVersion{Version: c.Version},
			Files: []meta.HostedFile{f}, Redeploy: redeploy}); err != nil {
			t.Fatal(err)
		}
	}
	publish(v1, 1, false)
	if err := store.PutDecision(ctx, meta.Decision{Coordinates: v1, RuleSetHash: "rules", Verdict: "allow", Reason: "ok",
		DecidedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	publish(v2, 2, true)
	if _, err := store.GetDecision(ctx, v1, "rules", now); err == nil {
		t.Error("the version the file moved from kept its cached decision")
	}
}

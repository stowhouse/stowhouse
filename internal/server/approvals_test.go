package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

func TestStaticApprovals(t *testing.T) {
	if as := staticApprovals(&config.Config{}); len(as) != 0 {
		t.Errorf("no approvals: got %v", as)
	}
	exp := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := &config.Config{Policy: config.Policy{Approvals: []config.Approval{{
		ID: "pi-1-10", Repository: config.AllRepositories, Ecosystem: "npm", Package: "@earendil-works/*",
		Versions: []string{"1.10.0"}, Rules: []string{"min-age"}, Reason: "installer lockfile", Expires: exp,
	}}}}
	got := newApprovals(newFakeStore(), staticApprovals(cfg), 0, nil).Approvals()
	if len(got) != 1 {
		t.Fatalf("got %d approvals", len(got))
	}
	a := got[0]
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.ID != "pi-1-10" || a.Repo != policy.AllRepos || a.Ecosystem != "npm" || a.Package != "@earendil-works/*" ||
		len(a.Versions) != 1 || a.Rules[0] != "min-age" || a.Reason != "installer lockfile" || !a.Expires.Equal(exp) {
		t.Errorf("approval: %+v", a)
	}
}

// The running server serves an approved version min-age refuses, tarball
// and packument, with the approval in the audited reason; an approval of
// the name does not serve a malicious version, and other packages and an
// expired approval change nothing.
func TestApprovedVersionIsServed(t *testing.T) {
	w := newWorld(t)
	cfg := w.config(t, "public")
	later := time.Now().Add(time.Hour)
	cfg.Policy.Approvals = []config.Approval{
		{ID: "fresh-npm", Repository: "npm", Package: "fresh-lib", Versions: []string{"1.0.0"}, Rules: []string{"min-age"},
			Reason: "lockfile pins it", Expires: later},
		{ID: "names", Repository: config.AllRepositories, Package: "left-pad", Rules: []string{"osv", "min-age"},
			Reason: "trusted name", Expires: later},
		{ID: "lapsed", Repository: "pypi", Package: "fresh-lib", Rules: []string{"min-age"},
			Reason: "was needed", Expires: time.Now().Add(-time.Hour)},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)

	if code, body := r.get(t, "/repository/npm/fresh-lib/-/fresh-lib-1.0.0.tgz"); code != http.StatusOK {
		t.Errorf("approved tarball = %d %.300s", code, body)
	}
	if code, body := r.get(t, "/repository/npm/fresh-lib"); code != http.StatusOK || !strings.Contains(body, `"1.0.0"`) {
		t.Errorf("approved version missing from the packument: %d %.300s", code, body)
	}
	if code, body := r.get(t, "/repository/npm/left-pad/-/left-pad-1.3.0.tgz"); code != http.StatusForbidden || !strings.Contains(body, malNPM) {
		t.Errorf("malicious version under a name approval = %d %.300s", code, body)
	}
	if code, body := r.get(t, "/repository/pypi/files/fresh-lib/1.0.0/fresh_lib-1.0.0-py3-none-any.whl"); code != http.StatusForbidden || !strings.Contains(body, "min-age") {
		t.Errorf("version under an expired approval = %d %.300s", code, body)
	}
	found := false
	for _, l := range r.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		if l["coords"] == "npm:fresh-lib@1.0.0" && l["decision"] == "allow" &&
			strings.Contains(reason, "approved by fresh-npm (lockfile pins it)") && strings.Contains(reason, "under the minimum age") {
			found = true
		}
	}
	if !found {
		t.Errorf("audit log lacks the approved allow:\n%s", r.audit.String())
	}
}

// TestRuntimeApproval: an approval added through the admin service of one
// replica serves the refused version there at once and on the other
// replica, which had cached the refusal, within its poll interval; a
// change, a revocation and an expiry follow the same way, and each is
// audited once with its principal.
func TestRuntimeApproval(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\nruntime_repositories: {poll_interval: 100ms}\n")
	store := newFakeStore()
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()

	const tarball = "/repository/npm/fresh-lib/-/fresh-lib-1.0.0.tgz"
	served := func(r *running) bool {
		t.Helper()
		code, body := r.get(t, tarball)
		listed, packument := r.get(t, "/repository/npm/fresh-lib")
		inListing := listed == http.StatusOK && strings.Contains(packument, `"1.0.0"`)
		if (code == http.StatusOK) != inListing {
			// The tarball and the packument are decided at different
			// moments of a change; the caller polls.
			return false
		}
		if code != http.StatusOK && code != http.StatusForbidden {
			t.Fatalf("tarball = %d %.300s", code, body)
		}
		return code == http.StatusOK
	}
	if served(a) || served(b) {
		t.Fatal("a version under the minimum age was served")
	}

	spec := config.Approval{ID: "sec-1", Repository: "npm", Ecosystem: "npm", Package: "fresh-lib", Versions: []string{"1.0.0"},
		Rules: []string{"min-age"}, Reason: "lockfile pins it", Expires: time.Now().Add(time.Hour)}
	if _, err := a.srv.admin.CreateApproval(ctx, "alice", spec); err != nil {
		t.Fatal(err)
	}
	if !served(a) {
		t.Fatal("an approved version is not served by the replica that took the approval")
	}
	waitFor(t, "the other replica to serve the approved version", func() bool { return served(b) })
	servedUnder := false
	for _, l := range b.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		servedUnder = servedUnder || (l["action"] == "serve" && l["coords"] == "npm:fresh-lib@1.0.0" &&
			strings.Contains(reason, "approved by sec-1 (lockfile pins it)"))
	}
	if !servedUnder {
		t.Errorf("audit log lacks the serve under the approval: %s", b.audit.String())
	}

	// A change that no longer covers the version, through the other
	// replica.
	spec.Versions = []string{"9.9.9"}
	if _, err := b.srv.admin.UpdateApproval(ctx, "bob", "sec-1", spec); err != nil {
		t.Fatal(err)
	}
	if served(b) {
		t.Fatal("the version is served by the replica that narrowed the approval")
	}
	waitFor(t, "the other replica to refuse the version", func() bool { return !served(a) })
	spec.Versions = []string{"1.0.0"}
	if _, err := b.srv.admin.UpdateApproval(ctx, "bob", "sec-1", spec); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both replicas to serve the version again", func() bool { return served(a) && served(b) })

	if _, err := a.srv.admin.RevokeApproval(ctx, "carol", "sec-1", "resolved upstream"); err != nil {
		t.Fatal(err)
	}
	if served(a) {
		t.Fatal("the version is served by the replica that revoked the approval")
	}
	waitFor(t, "the other replica to refuse the version", func() bool { return !served(b) })

	// Expiry: served until the approval ends, then refused on both
	// replicas with no write, and audited once by whichever recorded it.
	spec.ID, spec.Expires = "sec-2", time.Now().Add(1500*time.Millisecond)
	if _, err := a.srv.admin.CreateApproval(ctx, "alice", spec); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both replicas to serve the version under the second approval", func() bool { return served(a) && served(b) })
	waitFor(t, "both replicas to refuse the version once the approval expired", func() bool { return !served(a) && !served(b) })

	count := func(action, id, principal string) int {
		n := 0
		for _, r := range []*running{a, b} {
			for _, l := range r.audit.Lines(t) {
				if l["action"] == action && l["name"] == id && l["ecosystem"] == meta.AuditEcosystemApproval && l["principal"] == principal {
					if l["rule"] != "min-age" || l["repo"] != "npm" {
						t.Errorf("%s of %s: rule %v, repo %v", action, id, l["rule"], l["repo"])
					}
					n++
				}
			}
		}
		return n
	}
	waitFor(t, "the expiry to be audited", func() bool { return count(meta.ActionApprovalExpire, "sec-2", meta.AuditPrincipalSystem) > 0 })
	time.Sleep(300 * time.Millisecond) // Three more polls of both replicas.
	for _, want := range []struct {
		action, id, principal string
		n                     int
	}{
		{meta.ActionApprovalAdd, "sec-1", "alice", 1},
		{meta.ActionApprovalChange, "sec-1", "bob", 2},
		{meta.ActionApprovalRevoke, "sec-1", "carol", 1},
		{meta.ActionApprovalAdd, "sec-2", "alice", 1},
		{meta.ActionApprovalExpire, "sec-2", meta.AuditPrincipalSystem, 1},
		{meta.ActionApprovalExpire, "sec-1", meta.AuditPrincipalSystem, 0},
	} {
		if got := count(want.action, want.id, want.principal); got != want.n {
			t.Errorf("%s of %s by %s audited %d times, want %d\n%s\n%s", want.action, want.id, want.principal, got, want.n, a.audit.String(), b.audit.String())
		}
	}
}

// The poll interval of the approvals never exceeds half a minute, so an
// approval applies on every replica within a minute whatever
// runtime_repositories.poll_interval is.
func TestApprovalPollIntervalIsCapped(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		0: 5 * time.Second, 100 * time.Millisecond: 100 * time.Millisecond, 30 * time.Second: 30 * time.Second,
		10 * time.Minute: 30 * time.Second,
	} {
		if got := newApprovals(newFakeStore(), nil, in, nil).interval; got != want {
			t.Errorf("poll interval %s: approvals poll every %s, want %s", in, got, want)
		}
	}
}

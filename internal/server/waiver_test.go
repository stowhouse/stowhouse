package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestRuntimeWaiver: on two replicas of one store, a waiver written through
// one serves the version its advisory refuses there at once, tarball and
// package document, and on the other within the poll interval, although both
// had cached the refusal; a revocation and an expiry follow the same way. No
// other advisory is waived with it. The audit log names it.
func TestRuntimeWaiver(t *testing.T) {
	w := newWorld(t)
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, p := range []string{"leaky", "worse"} {
		w.npm.Add(t, p, "1.0.0", nil, old)
	}
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	cfg.OSV.Vulnerabilities, cfg.OSV.SyncInterval = true, config.Duration(time.Hour)
	store := newFakeStore()
	a, b := start(t, fakeOptions(cfg, store)), start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()
	record := func(name, id, cve string) meta.VulnerabilityRecord {
		return meta.VulnerabilityRecord{Ecosystem: "npm", Name: name, ID: id, Aliases: []string{cve}, Severity: "critical", Versions: []string{"1.0.0"}}
	}
	now := time.Now()
	if err := store.ReplaceVulnerabilities(ctx, "npm", []meta.VulnerabilityRecord{record("leaky", "GHSA-1", "CVE-2099-0001"), record("worse", "GHSA-1", "CVE-2099-0001"),
		record("worse", "GHSA-2", "CVE-2099-0002")}, meta.FeedState{Ecosystem: "npm", ETag: "test", LastSuccess: now, LastAttempt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.srv.Admin().CreateRule(ctx, "alice", vulnRule("cves", config.OSVVulnerabilityParams{MaxSeverity: "high"})); err != nil {
		t.Fatal(err)
	}
	if _, err := a.srv.Admin().Create(ctx, "alice", w.npm2("cves")); err != nil {
		t.Fatal(err)
	}
	served := func(r *running) bool {
		t.Helper()
		code, body := r.get(t, "/repository/npm2/leaky/-/leaky-1.0.0.tgz")
		listed, doc := r.get(t, "/repository/npm2/leaky")
		if code != http.StatusOK && code != http.StatusForbidden && code != http.StatusNotFound {
			t.Fatalf("tarball = %d %.300s", code, body)
		}
		if other, body := r.get(t, "/repository/npm2/worse/-/worse-1.0.0.tgz"); other == http.StatusOK {
			t.Fatalf("a version with another advisory was served: %.300s", body)
		}
		return code == http.StatusOK && listed == http.StatusOK && strings.Contains(doc, `"1.0.0":`)
	}
	refused := func(r *running) bool {
		t.Helper()
		code, body := r.get(t, "/repository/npm2/leaky/-/leaky-1.0.0.tgz")
		return code == http.StatusForbidden && strings.Contains(body, "GHSA-1")
	}
	waitFor(t, "both replicas to refuse", func() bool { return refused(a) && refused(b) })

	spec := config.Approval{ID: "sec-1", Repository: "npm2", Package: "*", Advisory: "cve-2099-0001", Reason: "the parser is not used", Expires: time.Now().Add(time.Hour)}
	if _, err := a.srv.Admin().CreateApproval(ctx, "alice", spec); err != nil {
		t.Fatal(err)
	}
	if !served(a) {
		t.Fatal("the replica that took the waiver does not serve the version")
	}
	waitFor(t, "the other replica to serve the version", func() bool { return served(b) })
	if code, body := b.get(t, "/repository/npm2/worse/-/worse-1.0.0.tgz"); code != http.StatusForbidden || !strings.Contains(body, "GHSA-2") || strings.Contains(body, "parser") {
		t.Errorf("one waived of two = %d %s; want GHSA-2 and not the waiver's reason", code, body)
	}
	if !strings.Contains(b.audit.String(), "waived by sec-1 until ") {
		t.Errorf("the audit log does not name the waiver: %s", b.audit.String())
	}

	if _, err := b.srv.Admin().RevokeApproval(ctx, "bob", "sec-1", ""); err != nil {
		t.Fatal(err)
	}
	if !refused(b) {
		t.Fatal("the replica that revoked the waiver still serves the version")
	}
	waitFor(t, "the other replica to refuse the version", func() bool { return refused(a) })

	spec.ID, spec.Expires = "sec-2", time.Now().Add(2*time.Second)
	if _, err := a.srv.Admin().CreateApproval(ctx, "alice", spec); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "both replicas to serve it under a second waiver", func() bool { return served(a) && served(b) })
	waitFor(t, "both replicas to refuse it once that expired", func() bool { return refused(a) && refused(b) })
	waitFor(t, "the expiry to be audited", func() bool {
		return strings.Contains(a.audit.String()+b.audit.String(), "waiver sec-2 of cve-2099-0001 for * (every version) until ")
	})
}

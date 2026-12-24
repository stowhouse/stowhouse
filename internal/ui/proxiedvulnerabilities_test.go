package ui_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestProxiedVulnerabilitiesPage lists the known vulnerabilities of a
// cached version with their gate status, links its filters, and says when
// the records are missing.
func TestProxiedVulnerabilitiesPage(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) { c.OSV.Vulnerabilities = true })
	ctx := t.Context()
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "never synced", e.get(t, "/ui/vulnerabilities/proxied", viewer), http.StatusOK, "never synced", "No record covers")

	if _, err := e.srv.Admin().CreateRule(ctx, "alice", config.Rule{Name: "no-cves", Type: config.RuleOSVVulnerability,
		Params: &config.OSVVulnerabilityParams{MaxSeverity: meta.SeverityHigh}}); err != nil {
		t.Fatal(err)
	}
	c := coord.Coordinates{Ecosystem: "npm", Name: "lodash", Version: "4.17.11"}
	d := blob.Sum([]byte("lodash"))
	at := time.Now().Add(-time.Hour)
	if err := e.store.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm", Coordinates: c, Filename: "lodash-4.17.11.tgz"},
		Digest: d, Size: 6, UpstreamURL: "https://registry.npmjs.org/lodash", CreatedAt: at, Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
		t.Fatal(err)
	}
	ranges := func(fixed string) []meta.Range {
		return []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}, {Fixed: fixed}}}}
	}
	if err := e.store.ReplaceVulnerabilities(ctx, "npm", []meta.VulnerabilityRecord{
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-jf85-cpcp-j695", Aliases: []string{"CVE-2019-10744"}, Severity: meta.SeverityCritical, Ranges: ranges("4.17.12")},
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-<odd>", Severity: meta.SeverityHigh, Ranges: ranges("not a version")},
	}, meta.FeedState{Ecosystem: "npm", LastSuccess: at, LastAttempt: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AppendAudit(ctx, meta.AuditEvent{Time: at, Repo: "npm", Action: meta.ActionDecision, Coordinates: c, Decision: "deny", Rule: "no-cves"}); err != nil {
		t.Fatal(err)
	}

	r := e.get(t, "/ui/vulnerabilities/proxied", viewer)
	expect(t, "page", r, http.StatusOK, `href="/ui/vulnerabilities" aria-current="page"`,
		`href="/api/v1/vulnerabilities/proxied?format=csv" download>Export CSV</a>`,
		`<a class="advisory" href="/ui/vulnerabilities/proxied?advisory=GHSA-jf85-cpcp-j695">GHSA-jf85-cpcp-j695</a> <span class="reason advisory">CVE-2019-10744</span>`,
		`<span class="filename">4.17.12</span>`, `>Blocked</span>`, `<a href="/ui/rules/no-cves">no-cves</a>`,
		`GHSA-&lt;odd&gt;`, `>Undetermined</span>`, `No refusal on record`, `npm 2 (synced`, `<option value="npm">`)
	expect(t, "filtered", e.get(t, "/ui/vulnerabilities/proxied?repo=npm&severity=critical&fixable=true", viewer), http.StatusOK,
		"GHSA-jf85-cpcp-j695", `<option value="critical" selected>`, `<option value="npm" selected>`, `<a href="/ui/vulnerabilities/proxied">Clear</a>`)
	expect(t, "no match", e.get(t, "/ui/vulnerabilities/proxied?advisory=CVE-1999-0001", viewer), http.StatusOK, "No finding matches.")
	expect(t, "bad severity", e.get(t, "/ui/vulnerabilities/proxied?severity=awful", viewer), http.StatusBadRequest, "severity")
	expect(t, "bad offset", e.get(t, "/ui/vulnerabilities/proxied?offset=x", viewer), http.StatusBadRequest, "offset")
	expect(t, "unknown repository", e.get(t, "/ui/vulnerabilities/proxied?repo=nope", viewer), http.StatusNotFound)
	if r := e.get(t, "/ui/vulnerabilities/proxied", nil); r.code != http.StatusSeeOther {
		t.Errorf("without a session = %d, want the login redirect", r.code)
	}
	expect(t, "overview", e.get(t, "/ui/", viewer), http.StatusOK, ">OSV feeds<", `<th scope="row">npm vulnerabilities</th>`)
	expect(t, "linked", e.get(t, "/ui/vulnerabilities", viewer), http.StatusOK, `<a href="/ui/vulnerabilities/proxied">`)
	if _, err := e.store.CreatePolicyApproval(ctx, meta.PolicyApprovalSpec{ID: "sec-1", Repo: "npm", Package: "lodash", Advisory: "cve-2019-10744",
		Reason: "not called", Expires: time.Now().Add(time.Hour), Actor: "alice", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	expect(t, "waived", e.get(t, "/ui/vulnerabilities/proxied?repo=npm", viewer), http.StatusOK, ">Waived</span>", "by sec-1",
		`href="/api/v1/vulnerabilities.vex?repo=npm" download>Export VEX</a>`)

	off := newEnvConfig(t, true, nil, func(*config.Config) {})
	viewer, _ = off.signIn(t, "victor", "viewers")
	expect(t, "off", off.get(t, "/ui/vulnerabilities/proxied", viewer), http.StatusOK, "osv.vulnerabilities")
}

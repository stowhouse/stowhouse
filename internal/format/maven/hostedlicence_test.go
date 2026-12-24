package maven

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// licensedHosted returns a hosted repository named licensed in e whose
// licence rule reads POMs, and the clock its engine runs on.
func licensedHosted(t *testing.T, e *hostedEnv, onUnknown string) *time.Time {
	t.Helper()
	now := time.Now()
	rule := licenceRule(config.FailClosed, config.LicenceSourcePOM)
	rule.Params.(*config.LicenceParams).OnUnknown = onUnknown
	eng, err := policy.New(policy.Options{Repo: "licensed", Rules: []config.Rule{rule}, Store: e.store, DecisionCacheTTL: time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(audit.Options{Output: e.audit})
	if err != nil {
		t.Fatal(err)
	}
	authn := e.raw["releases"].deps.Auth
	repo := config.Repository{Name: "licensed", Format: config.FormatMaven, Type: config.TypeHosted, Hosted: &config.Hosted{Deployment: config.DeployDisableRedeploy}}
	h, err := NewHosted(repo, format.Deps{Hosted: e.store, Blobs: e.blobs, Policy: eng, Audit: rec, Auth: authn, Usage: e.store})
	if err != nil {
		t.Fatal(err)
	}
	e.raw["licensed"], e.h["licensed"] = h, authn.WritableMiddleware("licensed", h)
	return &now
}

func TestHostedPOMLicence(t *testing.T) {
	e := newHostedEnv(t)
	now := licensedHosted(t, e, config.OnUnknownDeny)
	const repo = "licensed"
	file := func(name, v, suffix string) string {
		return "org/example/" + name + "/" + v + "/" + name + "-" + v + suffix
	}
	refused := func(method, p, body, why string) {
		t.Helper()
		rec := e.do(method, repo, p, tokWriter, []byte(body))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), why) {
			t.Errorf("%s %s = %d %s; want 403 with %q", method, p, rec.Code, rec.Body.String(), why)
		}
	}

	// The jar comes before its POM: stored, and not served until the
	// licence is known, which the POM's upload changes at once.
	e.put(repo, file("mit", "1.0", ".jar"), "jar", http.StatusCreated)
	refused(http.MethodGet, file("mit", "1.0", ".jar"), "", "its POM is not in this repository")
	e.put(repo, file("mit", "1.0", ".pom"), pomXML("", "MIT"), http.StatusCreated)
	e.get(repo, file("mit", "1.0", ".jar"), http.StatusOK)

	// Once the POM is deleted, the licence it stated ends with the
	// short-lived decision, not with the decision cache's own TTL.
	if rec := e.do(http.MethodDelete, repo, file("mit", "1.0", ".pom"), tokDeleter, nil); rec.Code/100 != 2 {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body.String())
	}
	*now = now.Add(time.Minute)
	refused(http.MethodGet, file("mit", "1.0", ".jar"), "", "its POM is not in this repository")

	// Only the POM and its signatures are served whatever the licence, not
	// any file whose name starts as the POM's.
	for _, suffix := range []string{".pom.jar", ".pom.asc.jar", ".pom.asc"} {
		e.put(repo, file("mit", "1.0", suffix), suffix, http.StatusCreated)
	}
	refused(http.MethodGet, file("mit", "1.0", ".pom.jar"), "", "its POM is not in this repository")
	refused(http.MethodGet, file("mit", "1.0", ".pom.asc.jar"), "", "its POM is not in this repository")
	e.get(repo, file("mit", "1.0", ".pom.asc"), http.StatusOK)

	// A POM with a refused licence is not accepted.
	refused(http.MethodPut, file("gpl", "1.0", ".pom"), pomXML("", "GPL-3.0-only"), "GPL-3.0-only is not allowed")

	// A parent is looked for in the repository, and may come later.
	e.put(repo, file("child", "1.0", ".jar"), "jar", http.StatusCreated)
	refused(http.MethodPut, file("child", "1.0", ".pom"), pomXML("org.example:parent:1.0"), "its parent org.example:parent:1.0 is not in this repository")
	e.put(repo, file("parent", "1.0", ".pom"), pomXML("", "MIT"), http.StatusCreated)
	e.put(repo, file("child", "1.0", ".pom"), pomXML("org.example:parent:1.0"), http.StatusCreated)
	e.get(repo, file("child", "1.0", ".jar"), http.StatusOK)

	// A child whose parent goes away: its POM is still served, its jar
	// not, once the short-lived decision ends.
	if rec := e.do(http.MethodDelete, repo, file("parent", "1.0", ".pom"), tokDeleter, nil); rec.Code/100 != 2 {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body.String())
	}
	*now = now.Add(time.Minute)
	refused(http.MethodGet, file("child", "1.0", ".jar"), "", "its parent org.example:parent:1.0")
	e.get(repo, file("child", "1.0", ".pom"), http.StatusOK)

	// A SNAPSHOT build is judged by its own POM, a SNAPSHOT parent by its
	// newest build's.
	snap := "org/example/snap/1-SNAPSHOT/snap-1-20261201.120000-1"
	e.put(repo, "org/example/base/1-SNAPSHOT/base-1-20261201.120000-1.pom", pomXML("", "Apache-2.0"), http.StatusCreated)
	e.put(repo, "org/example/base/1-SNAPSHOT/base-1-20261201.120000-2.pom", pomXML("", "MIT"), http.StatusCreated)
	e.put(repo, snap+".jar", "jar", http.StatusCreated)
	refused(http.MethodGet, snap+".jar", "", "its POM is not in this repository")
	e.get(repo, "org/example/snap/1-SNAPSHOT/maven-metadata.xml", http.StatusOK)
	e.put(repo, snap+".pom", pomXML("org.example:base:1-SNAPSHOT"), http.StatusCreated)
	e.get(repo, snap+".jar", http.StatusOK)
	d, err := e.raw[repo].hostedPOMs().describe(policy.VersionInfo{}, route{kind: routeFile, group: "org.example", artifact: "snap", version: "1-SNAPSHOT", file: "snap-1-20261201.120000-1.jar"}).LicenceDocument(t.Context())
	if err != nil || len(d.Licences) != 1 || d.Licences[0] != "MIT" || !d.Temporary {
		t.Errorf("licence by the parent's newest build = %+v, %v", d, err)
	}
}

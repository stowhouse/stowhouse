//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// licenceSourcesConfig is a node with a maven proxy of %[1]q whose licence
// rule reads POMs, and hosted repositories whose rule reads SBOMs: a
// staging and a production one of npm, and of images, where the
// components of an image are judged.
const licenceSourcesConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: maven, format: maven, type: proxy, upstream: {url: %[1]q, timeout: 120s}, policy: [pom-licences]}
  - {name: npm-staging, format: npm, type: hosted}
  - {name: npm-prod, format: npm, type: hosted, policy: [sbom-licences]}
  - {name: img-staging, format: oci, type: hosted}
  - {name: img-prod, format: oci, type: hosted, policy: [component-licences]}
policy:
  rules:
    - name: pom-licences
      type: licence
      licence:
        allow: [MIT, Apache-2.0]
        on_unknown: deny
        sources: [pom]
        exceptions: [{packages: ["org.codehaus.plexus:*"], reason: Maven's own}]
    - {name: sbom-licences, type: licence, licence: {allow: [MIT], on_unknown: deny, sources: [sbom]}}
    - {name: component-licences, type: licence, licence: {deny: [GPL-3.0-only], on_unknown: deny, sources: [sbom], sbom_components: true}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[2]s, repositories: ["*"], scopes: [read, write, admin]}
`

// TestLicenceSources judges versions by licences their own metadata does
// not state (ADR 0090): the real mvn builds with extensions a maven
// proxy's POMs allow, by their own licence and an inherited one, and fails
// on one refused and one unknown; a hosted npm version and an image are
// promoted once an SBOM states an allowed licence, and refused by one that
// does not.
func TestLicenceSources(t *testing.T) {
	t.Parallel()
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	up := fakeupstream.NewMaven(t)
	add := func(artifact, packaging, parent string, licence ...[2]string) {
		a := fakeupstream.MavenArtifact{Group: "e2e.maven", Artifact: artifact, Version: "1.0", Packaging: packaging, Published: old, Licences: licence}
		if parent != "" {
			a.Parent = &fakeupstream.MavenDep{Group: "e2e.maven", Artifact: parent, Version: "1.0"}
		}
		up.Add(t, a)
	}
	add("parent", "pom", "") // The project's own, a POM: served without a licence.
	add("apache-parent", "pom", "", [2]string{"The Apache Software License, Version 2.0", "http://www.apache.org/licenses/LICENSE-2.0.txt"})
	add("allowed", "", "", [2]string{"The MIT License", "https://opensource.org/licenses/MIT"})
	add("inherited", "", "apache-parent")
	add("denied", "", "apache-parent", [2]string{"GNU General Public License, version 3", "https://www.gnu.org/licenses/gpl-3.0.html"})
	add("unknown", "", "", [2]string{"Our Company License", "https://example.org/licence"})
	addPlexusUtils(t, up, old)
	token, digest := newToken(t)
	n := boot(t, fmt.Sprintf(licenceSourcesConfig, up.URL, digest), 60*time.Second)
	promote := func(t *testing.T, from, to, pkg, version string) (int, string) {
		t.Helper()
		code, body := promotePost(t, n.url, token, fmt.Sprintf(`{"from":%q,"to":%q,"package":%q,"version":%q}`, from, to, pkg, version))
		return code, fmt.Sprint(body["error"])
	}

	t.Run("maven", func(t *testing.T) {
		repoURL := n.url + "/repository/maven"
		jar := func(a string) string { return fakeupstream.MavenFile("e2e.maven", a, "1.0", ".jar") }
		for a, want := range map[string]string{
			"denied":  `licence "GPL-3.0-only" in its POM refused`,
			"unknown": `"Our Company License" is not a known licence name`,
		} {
			if code, body := basicGet(t, repoURL+"/"+jar(a), token); code != http.StatusForbidden || !strings.Contains(body, want) {
				t.Errorf("%s: %d %s", a, code, body)
			}
			n.requireRefusal(t, "maven:e2e.maven:"+a+"@1.0", "pom-licences", want)
		}
		mvn := mavenTools(t)
		e := newMavenEnv(t, mvn, repoURL, token)
		if out, err := e.run(t, mavenProject(t, "1.0", "allowed:1.0", "inherited:1.0"), "validate"); err != nil {
			t.Fatalf("mvn validate: %v\n%s", err, out)
		}
		for _, a := range []string{"allowed", "inherited"} {
			if !e.has(jar(a)) || !n.served(t, "maven:e2e.maven:"+a+"@1.0") {
				t.Errorf("%s was not downloaded", a)
			}
		}
		for _, a := range []string{"denied", "unknown"} {
			out, err := e.run(t, mavenProject(t, "1.0", a+":1.0"), "-X", "validate")
			if err == nil || !strings.Contains(out, "403") {
				t.Errorf("mvn validate with %s: %v\n%s", a, err, out)
			}
			if e.has(jar(a)) {
				t.Errorf("the jar of %s reached the local repository", a)
			}
			if !e.has(fakeupstream.MavenFile("e2e.maven", a, "1.0", ".pom")) {
				t.Errorf("the POM of %s was not served\n%s", a, out)
			}
		}
	})

	// sbom is a CycloneDX document about name@version of an ecosystem,
	// itself under own ("" for none), with one component under comp.
	sbom := func(purl, name, version, own, comp string) string {
		lic := ""
		if own != "" {
			lic = fmt.Sprintf(`,"licenses":[{"license":{"id":%q}}]`, own)
		}
		return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"metadata":{"component":{"type":"application","name":%q,"version":%q,"purl":%q%s}},
"components":[{"type":"library","name":"dep","version":"1.0.0","purl":"pkg:npm/dep@1.0.0","licenses":[{"license":{"id":%q}}]}]}`, name, version, purl, lic, comp)
	}

	t.Run("npm sbom", func(t *testing.T) {
		for name, own := range map[string]string{"sbom-mit": "MIT", "sbom-gpl": "GPL-3.0-only"} {
			tgz := ociGzip(t, ociTar(t, "package/package.json", `{"name":"`+name+`","version":"1.0.0"}`))
			// The manifest states no licence: only the SBOM will.
			manifest := bytes.Replace(npmPublishBody(name, "1.0.0", tgz, nil), []byte(`"license":"MIT",`), nil, 1)
			if code, body := putPublish(t, n.url+"/repository/npm-staging/"+name, token, manifest); code != http.StatusCreated {
				t.Fatalf("publish %s = %d %s", name, code, body)
			}
			if code, why := promote(t, "npm-staging", "npm-prod", name, "1.0.0"); code != http.StatusUnprocessableEntity || !strings.Contains(why, "no SBOM is stored for it") {
				t.Errorf("%s before its SBOM: %d %s", name, code, why)
			}
			putSBOM(t, n.url+"/api/v1/hosted/npm-staging/sboms/"+name+"/1.0.0", token, sbom("pkg:npm/"+name+"@1.0.0", name, "1.0.0", own, "GPL-3.0-only"))
			code, why := promote(t, "npm-staging", "npm-prod", name, "1.0.0")
			if own != "MIT" {
				if code != http.StatusUnprocessableEntity || !strings.Contains(why, `"GPL-3.0-only" in its SBOM refused`) {
					t.Errorf("%s: %d %s", name, code, why)
				}
				continue
			}
			// Its component is under the GPL: this rule judges only the
			// package itself.
			if code != http.StatusCreated {
				t.Fatalf("%s: %d %s", name, code, why)
			}
			if code, body := bearer(t, http.MethodGet, n.url+"/repository/npm-prod/"+name+"/-/"+name+"-1.0.0.tgz", token, ""); code != http.StatusOK {
				t.Errorf("download of %s = %d %s", name, code, body)
			}
		}
	})

	t.Run("image sbom", func(t *testing.T) {
		crane := testutil.LookClient(t, "crane")
		c := newOCIClients(t, n, token)
		// c.ref names the repository "images"; these are two others.
		ref := func(repo, image string) string { return c.host + "/" + repo + "/" + image }
		for image, comp := range map[string]string{"clean": "MIT", "copyleft": "GPL-3.0-only"} {
			writeLayer(t, filepath.Join(c.dir, "layer.tar"), "file.txt", image+"\n")
			c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", ref("img-staging", image)+":1.0")
			d := strings.TrimSpace(c.must(crane, "digest", "--insecure", ref("img-staging", image)+":1.0"))
			if code, why := promote(t, "img-staging", "img-prod", image, d); code != http.StatusUnprocessableEntity || !strings.Contains(why, "no SBOM is stored for it") {
				t.Errorf("%s before its SBOM: %d %s", image, code, why)
			}
			putSBOM(t, n.url+"/api/v1/hosted/img-staging/sboms/"+image+"/"+url.PathEscape(d), token, sbom("pkg:oci/"+image+"@"+d, image, d, "", comp))
			code, why := promote(t, "img-staging", "img-prod", image, d)
			if comp != "MIT" {
				if code != http.StatusUnprocessableEntity || !strings.Contains(why, "1 of the 1 components in its SBOM refused: dep 1.0.0 (GPL-3.0-only)") {
					t.Errorf("%s: %d %s", image, code, why)
				}
				continue
			}
			if code != http.StatusCreated {
				t.Fatalf("%s: %d %s", image, code, why)
			}
			out := filepath.Join(c.dir, "pulled.tar")
			c.must(crane, "pull", "--insecure", ref("img-prod", image)+"@"+d, out)
			if _, err := os.Stat(out); err != nil {
				t.Error(err)
			}
		}
	})
}

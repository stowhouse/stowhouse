//go:build e2e

package e2e

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// licenceReportConfig is a node with hosted and proxy npm and PyPI
// repositories, the npm ones under a licence rule, which the proxy's
// dry-run only records. %[1]q is the node's own URL, %[2]q and %[3]q the
// upstreams', %[4]q the OSV bucket's, %[5]s and %[6]s the sha256s of a
// publisher's and a viewer's token; the doubled verbs are boot's.
const licenceReportConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm, format: npm, type: proxy, upstream: {url: %[2]q, artifact_hosts: []}, policy: [licences], dry_run: true}
  - {name: pypi, format: pypi, type: proxy, upstream: {url: %[3]q, artifact_hosts: []}}
  - {name: npm-int, format: npm, type: hosted, policy: [licences]}
  - {name: pypi-int, format: pypi, type: hosted}
policy:
  rules:
    - {name: licences, type: licence, licence: {allow: [MIT, Apache-2.0]}}
osv: {url: %[4]q, sync_interval: 1h, vulnerabilities: true}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[5]s, repositories: ["*"], scopes: [read, write]}
    - {name: auditor, sha256: %[6]s, repositories: ["*"], scopes: [viewer]}
ui: {enabled: true, local_users: {enabled: true}}
`

// licenceReportSBOM lists one component of each kind of declaration.
const licenceReportSBOM = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"metadata":{"component":{"type":"application","bom-ref":"app","name":"@e2e/licensed","version":"1.0.0"}},
"components":[
{"type":"library","bom-ref":"a","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21","licenses":[{"license":{"id":"MIT"}}]},
{"type":"library","bom-ref":"b","name":"=cmd","version":"1","licenses":[{"expression":"MIT OR GPL-3.0-only"}]},
{"type":"library","bom-ref":"c","name":"mystery","version":"1"}]}`

// TestLicenceReport publishes with real npm and uv, installs with them
// through proxies, uploads an SBOM, and reads the licences of all of it as
// JSON and as CSV, and the CSV of the proxies' known vulnerabilities.
func TestLicenceReport(t *testing.T) {
	t.Parallel()
	npm, uv, python := testutil.LookClient(t, "npm"), testutil.LookClient(t, "uv"), testutil.LookClient(t, "python3")
	reg, idx, feed := fakeupstream.NewNPM(t), fakeupstream.NewPyPI(t), fakeupstream.NewOSV(t)
	reg.Add(t, "e2e-undeclared", "1.0.0", nil, time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC))
	feed.Set(t, "npm", append(fakeupstream.RecordedOSV(t, "npm"),
		fakeupstream.VulnRecord(t, "GHSA-e2e0-0000-0001", "CVE-2099-0001", "CRITICAL", "npm", "left-pad", "2.0.0"))...)
	feed.Set(t, "PyPI", fakeupstream.RecordedOSV(t, "PyPI")...)
	token, sum := newToken(t)
	viewer, viewerSum := newToken(t)
	n := bootAt(t, func(base string) string {
		return fmt.Sprintf(licenceReportConfig, base, reg.URL, idx.URL, feed.URL, sum, viewerSum)
	}, 60*time.Second)

	publish := func(version, licence string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "@e2e/licensed", "version": version, "license": licence})
		return npmRun(t, npm, dir, n.url+"/repository/npm-int", token, "publish")
	}
	// In ascending order: npm 11 refuses to publish a version below the
	// highest one without --tag.
	for _, v := range [][2]string{{"1.0.0", "MIT OR Apache-2.0"}, {"1.1.0", "(Apache-2.0 OR MIT)"}, {"2.0.0", "SEE LICENSE IN EULA"}} {
		if out, err := publish(v[0], v[1]); err != nil {
			t.Fatalf("npm publish %s: %v\n%s", v[0], err, out)
		}
	}
	if out, err := publish("3.0.0", "GPL-3.0-only"); err == nil {
		t.Errorf("a version the licence rule refuses was published:\n%s", out)
	}
	putSBOM(t, n.url+"/api/v1/hosted/npm-int/sboms/@e2e%2Flicensed/1.0.0", token, licenceReportSBOM)
	proj := writeProject(t, "stw-licensed-lib", "0.1.0")
	if out, err := uvRun(t, uv, proj, "build", "--no-cache"); err != nil {
		t.Fatalf("uv build: %v\n%s", err, out)
	}
	dists, _ := filepath.Glob(filepath.Join(proj, "dist", "*"))
	if out, err := uvRun(t, uv, proj, append([]string{"publish", "--publish-url", n.url + "/repository/pypi-int/legacy/", "--no-cache",
		"--username", "__token__", "--password", token}, dists...)...); err != nil {
		t.Fatalf("uv publish: %v\n%s", err, out)
	}

	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{"name": "project", "version": "1.0.0", "private": true})
	if out, err := npmRun(t, npm, dir, n.url+"/repository/npm", token, "install", "left-pad@1.3.0", "is-number@7.0.0", "e2e-undeclared"); err != nil {
		t.Fatalf("npm install: %v\n%s", err, out)
	}
	if out, err := uvRun(t, uv, t.TempDir(), "pip", "install", "--no-cache", "--python", python, "--target", t.TempDir(),
		"--index-url", withToken(t, n.url+"/repository/pypi/simple/", token), "six==1.17.0"); err != nil {
		t.Fatalf("uv pip install: %v\n%s", err, out)
	}

	get := func(path string) string {
		t.Helper()
		code, body, err := haDo(t, http.MethodGet, n.url+path, viewer, "")
		if err != nil || code != http.StatusOK {
			t.Fatalf("GET %s = %d %s %v", path, code, body, err)
		}
		return body
	}
	table := func(path string) [][]string {
		t.Helper()
		body := get(path)
		rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
		if err != nil || len(rows) == 0 {
			t.Fatalf("GET %s: %v\n%s", path, err, body)
		}
		return rows[1:]
	}
	var page struct {
		Licences []struct {
			Repository, Licence, Status string
			Versions, Components        int
			Policy                      *struct {
				Outcome string
				DryRun  bool `json:"dry_run"`
			}
		}
	}
	if err := json.Unmarshal([]byte(get("/api/v1/licences")), &page); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range page.Licences {
		s := fmt.Sprintf("%s: %s (%s) %d+%d", l.Repository, l.Licence, l.Status, l.Versions, l.Components)
		if l.Policy != nil {
			s += fmt.Sprintf(" %s %v", l.Policy.Outcome, l.Policy.DryRun)
		}
		got = append(got, s)
	}
	want := []string{
		"npm-int: Apache-2.0 OR MIT (recognised) 2+0 allowed false",
		"npm-int: GPL-3.0-only OR MIT (recognised) 0+1",
		"npm: MIT (recognised) 1+0 allowed false",
		"npm-int: MIT (recognised) 0+1",
		"pypi: MIT (recognised) 1+0",
		"npm: WTFPL (recognised) 1+0 refused true",
		"npm-int: SEE LICENSE IN EULA (unrecognised) 1+0 allowed false",
		"npm: (none) 1+0 allowed false",
		"npm-int: (none) 0+1",
		"pypi-int: (none) 1+0",
	}
	for i := range want {
		want[i] = strings.Replace(want[i], ": (none)", ":  (none)", 1)
	}
	if !slices.Equal(got, want) {
		t.Errorf("licences\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if rows := table("/api/v1/licences?format=csv"); len(rows) != len(want) || rows[5][2] != "WTFPL" || rows[5][7] != "refused" || rows[5][9] != "true" {
		t.Errorf("the CSV of the licences: %q", rows)
	}

	// Everything that names MIT, one per row, with names a spreadsheet
	// would run made harmless.
	var names []string
	for _, r := range table("/api/v1/licences/components?format=csv&identifier=MIT") {
		names = append(names, strings.Join([]string{r[0], r[2], r[3], r[5], r[8]}, "|"))
	}
	if want := []string{"npm|is-number|7.0.0||MIT", "npm-int|'@e2e/licensed|1.0.0||Apache-2.0 OR MIT", "npm-int|'@e2e/licensed|1.1.0||Apache-2.0 OR MIT",
		"pypi|six|1.17.0||MIT", "npm-int|'@e2e/licensed|1.0.0|lodash|MIT", "npm-int|'@e2e/licensed|1.0.0|'=cmd|GPL-3.0-only OR MIT"}; !slices.Equal(names, want) {
		t.Errorf("what names MIT\n%s\nwant\n%s", strings.Join(names, "\n"), strings.Join(want, "\n"))
	}
	if rows := table("/api/v1/vulnerabilities/proxied?format=csv"); len(rows) != 1 || rows[0][2] != "left-pad" || rows[0][5] != "GHSA-e2e0-0000-0001" ||
		rows[0][6] != "CVE-2099-0001" || rows[0][7] != "critical" {
		t.Errorf("the CSV of the proxied vulnerabilities: %q", rows)
	}
	if code, body, err := haDo(t, http.MethodGet, n.url+"/api/v1/licences?format=csv", token, ""); err != nil || code != http.StatusForbidden {
		t.Errorf("the report for a token without the viewer scope = %d %s %v", code, body, err)
	}
}

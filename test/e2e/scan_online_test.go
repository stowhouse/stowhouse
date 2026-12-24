//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// scanOnlineConfig is a node with one hosted npm repository under a
// vulnerability rule that refuses findings above medium, and scanning on
// with the real Trivy (%[2]q) and Grype (%[3]q) binaries. "e2e" (%[1]s)
// may read and write it; "e2e-viewer" (%[4]s) reads the stored scans
// through the admin API, which is served only with the UI on, hence the
// base_url (%[7]q, the node's own URL) and the OIDC provider (%[5]q,
// client %[6]s), which nobody signs in to. The doubled verbs are boot's.
const scanOnlineConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[7]q}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npmscan, format: npm, type: hosted, policy: [vulns]}
policy:
  rules:
    - name: vulns
      type: vulnerability
      on_error: fail-closed
      vulnerability: {max_severity: medium}
scan:
  enabled: true
  poll_interval: 1s
  timeout: 5m
  scanners:
    - {name: trivy, driver: trivy, path: %[2]q}
    - {name: grype, driver: grype, path: %[3]q}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: e2e, sha256: %[1]s, repositories: [npmscan], scopes: [read, write]}
    - {name: e2e-viewer, sha256: %[4]s, repositories: ["*"], scopes: [viewer]}
ui:
  enabled: true
  oidc:
    issuer: %[5]q
    client_id: %[6]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
`

// The package versions the scan test publishes, and the component each
// one's SBOM names: lodash 4.17.20 has high-severity advisories
// (CVE-2021-23337, fixed in 4.17.21, and CVE-2026-4800, fixed in 4.18.0)
// and 4.18.1 has none at all. Should an advisory above medium be
// published against 4.18.1, move scanFixedDep to the release that fixes it.
const (
	scanAppName       = "scan-app"
	scanVulnerable    = "1.0.0"
	scanFixed         = "1.0.1"
	scanVulnerableDep = "4.17.20"
	scanFixedDep      = "4.18.1"
	trivyDBRepository = "ghcr.io/aquasecurity/trivy-db:2"
)

// scanScanners are the scanners scanOnlineConfig configures.
var scanScanners = []string{"trivy", "grype"}

// TestScanOnline runs the real Trivy and Grype binaries against stored
// SBOMs (ADR 0042), which the unit tests cover only with fixtures shaped
// like their reports. Each scanner's database is downloaded first, with
// the runner's egress settings (Trivy's from ghcr.io, Grype's from
// grype.anchore.io); the node then runs both offline against those
// databases. Two versions of a hosted npm package each get a CycloneDX
// SBOM. The test waits until the node has stored a successful scan of each
// SBOM by each scanner, and reads the findings from the admin API: both
// scanners must have found the vulnerable lodash, which the vulnerability
// rule then refuses at download, and neither anything above medium in the
// fixed one, which installs. It runs only with
// STOWHOUSE_E2E_ONLINE=1 (the weekly CI job); a missing trivy, grype or
// npm fails it under STOWHOUSE_REQUIRE_CLIENTS=1, which that job sets.
func TestScanOnline(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("%s is not 1", onlineEnv)
	}
	npm := testutil.LookClient(t, "npm")
	trivy := absClient(t, "trivy")
	grype := absClient(t, "grype")
	trivyCache, grypeCache := t.TempDir(), t.TempDir()
	downloadScannerDBs(t, trivy, grype, trivyCache, grypeCache)

	// The node passes every TRIVY_ and GRYPE_ variable to its scanners
	// (ADR 0042): scan against the downloaded databases, without updating
	// them or checking for new releases. This test is not parallel, so
	// t.Setenv is safe.
	for k, v := range map[string]string{
		"TRIVY_CACHE_DIR":            trivyCache,
		"TRIVY_SKIP_DB_UPDATE":       "true",
		"TRIVY_SKIP_VERSION_CHECK":   "true",
		"TRIVY_DISABLE_TELEMETRY":    "true",
		"GRYPE_DB_CACHE_DIR":         grypeCache,
		"GRYPE_DB_AUTO_UPDATE":       "false",
		"GRYPE_CHECK_FOR_APP_UPDATE": "false",
	} {
		t.Setenv(k, v)
	}

	tok, digest := newToken(t)
	viewerTok, viewerDigest := newToken(t)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	n := bootAt(t, func(baseURL string) string {
		return fmt.Sprintf(scanOnlineConfig, digest, trivy, grype, viewerDigest, idp.URL, idp.ClientID, baseURL)
	}, 2*time.Minute)
	registry := n.url + "/repository/npmscan"

	// A slice and an explicit dist-tag keep the publish deterministic: npm
	// refuses to move "latest" to a lower version, so publishing 1.0.1 first
	// (map order) made the 1.0.0 publish fail. The installs below name the
	// exact version, not a tag.
	for _, p := range []struct{ version, dep, tag string }{
		{scanVulnerable, scanVulnerableDep, "vulnerable"},
		{scanFixed, scanFixedDep, "fixed"},
	} {
		v, dep := p.version, p.dep
		if out, err := npmRun(t, npm, npmHostedPackage(t, scanAppName, v), registry, tok, "publish", "--tag", p.tag); err != nil {
			t.Fatalf("npm publish %s@%s: %v\n%s", scanAppName, v, err, out)
		}
		putSBOM(t, n.url+"/api/v1/hosted/npmscan/sboms/"+scanAppName+"/"+v, tok, lodashSBOM(v, dep))
	}

	stored := waitForScans(t, n, viewerTok)

	t.Run("a vulnerable SBOM refuses the download", func(t *testing.T) {
		coords := "npm:" + scanAppName + "@" + scanVulnerable
		// A decision cached before the scans landed expires with the scan
		// generation, which the rule reads at most every 30 seconds.
		deadline := time.Now().Add(2 * time.Minute)
		for {
			out, err := npmInstall(t, npm, registry, tok, scanVulnerable)
			if err != nil {
				if !strings.Contains(out, "E403") {
					t.Fatalf("npm install %s failed, but not with the 403 of a refusal: %v\n%s", coords, err, out)
				}
				t.Logf("npm install %s refused as expected:\n%s", coords, out)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("npm install %s still succeeds 2 minutes after both scanners finished:\n%s", coords, out)
			}
			time.Sleep(5 * time.Second)
		}
		l, ok := scanRefusal(t, n, coords)
		if !ok {
			t.Fatalf("audit log has no vulns decision refusing %s", coords)
		}
		t.Logf("audit: %s %s by rule %q: %s", coords, l.Decision, l.Rule, l.Reason)
		// The reason names a finding once, under the first scanner that
		// reported it, and at most five of them, so it need not carry a
		// finding of each scanner. It does name every scanner whose scan
		// it read; what each one found is checked in the stored scans.
		for _, want := range append([]string{"above medium", "lodash " + scanVulnerableDep}, scanScanners...) {
			if !strings.Contains(l.Reason, want) {
				t.Errorf("refusal reason has no %q: %s", want, l.Reason)
			}
		}
		for _, sc := range scanScanners {
			if hits := refusable(stored[scanVulnerable][sc], scanVulnerableDep); len(hits) == 0 {
				t.Errorf("%s stored no finding above medium for lodash %s: %+v", sc, scanVulnerableDep, stored[scanVulnerable][sc])
			} else {
				t.Logf("%s found %s in lodash %s", sc, strings.Join(hits, ", "), scanVulnerableDep)
			}
		}
	})

	t.Run("a fixed SBOM installs", func(t *testing.T) {
		// Both scans of this SBOM are stored and hold nothing the rule
		// refuses, so the install below is allowed on clean scans, not by
		// on_unscanned: warn.
		for _, sc := range scanScanners {
			if hits := refusable(stored[scanFixed][sc], scanFixedDep); len(hits) > 0 {
				t.Errorf("%s found %s in lodash %s; see scanFixedDep", sc, strings.Join(hits, ", "), scanFixedDep)
			}
		}
		out, err := npmInstall(t, npm, registry, tok, scanFixed)
		if err != nil {
			t.Fatalf("npm install %s@%s: %v\n%s", scanAppName, scanFixed, err, out)
		}
		coords := "npm:" + scanAppName + "@" + scanFixed
		if _, ok := scanRefusal(t, n, coords); ok {
			t.Errorf("audit log refuses %s", coords)
		}
	})

	n.stop(t)
}

// absClient is testutil.LookClient's path made absolute and clean, as
// scan.scanners[].path must be.
func absClient(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(testutil.LookClient(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(p)
}

// downloadScannerDBs fills trivyCache and grypeCache with each scanner's
// vulnerability database, through the runner's egress proxy (egressEnv)
// and with its CA settings. Trivy's comes from ghcr.io, which the pool
// already reaches for the OCI tests, rather than its default mirror.gcr.io.
func downloadScannerDBs(t *testing.T, trivy, grype, trivyCache, grypeCache string) {
	t.Helper()
	env := egressEnv()
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	run := func(bin string, extra []string, args ...string) {
		t.Helper()
		home := t.TempDir()
		cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // Test runs the scanner found on PATH.
		cmd.Env = append(append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "NO_COLOR=1"}, env...), extra...)
		start := time.Now()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, out)
		}
		t.Logf("%s %s: %s", filepath.Base(bin), strings.Join(args, " "), time.Since(start).Round(time.Second))
	}
	run(trivy, []string{"TRIVY_SKIP_VERSION_CHECK=true", "TRIVY_DISABLE_TELEMETRY=true"},
		"image", "--download-db-only", "--cache-dir", trivyCache, "--db-repository", trivyDBRepository, "--quiet")
	run(grype, []string{"GRYPE_DB_CACHE_DIR=" + grypeCache, "GRYPE_CHECK_FOR_APP_UPDATE=false"}, "db", "update")
}

// lodashSBOM is a CycloneDX document for scan-app@version whose one
// component is lodash@dep, named by purl as both scanners match it.
func lodashSBOM(version, dep string) string {
	purl := "pkg:npm/lodash@" + dep
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"metadata":{"component":{"type":"application","bom-ref":"scan-app","name":%q,"version":%q}},
"components":[{"type":"library","bom-ref":%q,"name":"lodash","version":%q,"purl":%q}],
"dependencies":[{"ref":"scan-app","dependsOn":[%q]},{"ref":%q,"dependsOn":[]}]}`,
		scanAppName, version, purl, dep, purl, purl, purl)
}

// putSBOM uploads a CycloneDX document to target with token (ADR 0036).
func putSBOM(t *testing.T, target, token, doc string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, target, strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/vnd.cyclonedx+json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT %s = %d", target, resp.StatusCode)
	}
}

// storedScan is one scanner's latest scan of an SBOM, as the admin API's
// GET /api/v1/packages/{repo}/{name}/{version}/sbom returns it.
type storedScan struct {
	Scanner   string             `json:"scanner"`
	ScannedAt *time.Time         `json:"scanned_at"`
	Error     string             `json:"error"`
	Findings  []meta.ScanFinding `json:"findings"`
}

// waitForScans waits until the node has stored a successful scan of both
// versions' SBOMs by every scanner, and returns their findings by version
// and scanner. It reads the stored results rather than the scan counters:
// a scan is counted before its result is stored, and a result that could
// not be stored is not counted as a failure. It fails at the first failed
// scan, whose error the node logs.
func waitForScans(t *testing.T, n *node, viewerToken string) map[string]map[string][]meta.ScanFinding {
	t.Helper()
	deadline := time.Now().Add(10 * time.Minute)
	for {
		out := map[string]map[string][]meta.ScanFinding{}
		missing := 0
		for _, v := range []string{scanVulnerable, scanFixed} {
			out[v] = map[string][]meta.ScanFinding{}
			for _, sc := range storedScans(t, n, viewerToken, v) {
				switch {
				case sc.Error != "":
					t.Fatalf("%s failed to scan the SBOM of %s@%s: %s\nlogs:\n%s", sc.Scanner, scanAppName, v, sc.Error, n.logs.String())
				case sc.ScannedAt != nil:
					out[v][sc.Scanner] = sc.Findings
				}
			}
			for _, sc := range scanScanners {
				if _, ok := out[v][sc]; !ok {
					missing++
				}
			}
		}
		if missing == 0 {
			t.Logf("every scanner's scan of both SBOMs is stored")
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d scans not stored within 10 minutes\nlogs:\n%s", missing, 2*len(scanScanners), n.logs.String())
		}
		time.Sleep(2 * time.Second)
	}
}

// storedScans returns the latest scans of the one SBOM stored for
// scan-app@version.
func storedScans(t *testing.T, n *node, viewerToken, version string) []storedScan {
	t.Helper()
	target := n.url + "/api/v1/packages/npmscan/" + scanAppName + "/" + version + "/sbom"
	code, body := bearer(t, http.MethodGet, target, viewerToken, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d\n%s", target, code, body)
	}
	var got struct {
		SBOMs []struct {
			Scans []storedScan `json:"scans"`
		} `json:"sboms"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("GET %s: %v\n%s", target, err, body)
	}
	if len(got.SBOMs) != 1 {
		t.Fatalf("GET %s lists %d SBOMs, want the 1 uploaded\n%s", target, len(got.SBOMs), body)
	}
	return got.SBOMs[0].Scans
}

// refusable names the findings in fs for lodash dep that the vulns rule
// (max_severity: medium) refuses.
func refusable(fs []meta.ScanFinding, dep string) []string {
	var hits []string
	for _, f := range fs {
		if f.Package == "lodash" && f.Version == dep && meta.SeverityRank(f.Severity) > meta.SeverityRank(meta.SeverityMedium) {
			hits = append(hits, f.ID+" ("+f.Severity+")")
		}
	}
	return hits
}

// npmInstall installs scan-app@version into a fresh project.
func npmInstall(t *testing.T, npm, registry, token, version string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
		"name": "consumer", "version": "1.0.0", "private": true,
		"dependencies": map[string]any{scanAppName: version},
	})
	return npmRun(t, npm, dir, registry, token, "install")
}

// scanRefusal returns the download decision of the vulns rule refusing
// coords, or false.
func scanRefusal(t *testing.T, n *node, coords string) (auditLine, bool) {
	t.Helper()
	for _, l := range n.audit(t) {
		if l.Action == "decision" && l.Rule == "vulns" && l.Coords == coords && l.Decision != "allow" {
			return l, true
		}
	}
	return auditLine{}, false
}

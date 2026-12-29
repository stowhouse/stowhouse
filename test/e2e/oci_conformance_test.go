//go:build e2e

package e2e

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// ociConformanceReportEnv names a directory to keep the conformance
// suite's results.yaml, junit.xml and report.html in (CI keeps them);
// without it they go to a temporary directory.
const ociConformanceReportEnv = "STOWHOUSE_OCI_CONFORMANCE_REPORT_DIR"

// ociConformanceDevEnv, set to 1, adds TestOCIConformanceDev: the suite at
// `version: dev`, the spec's main branch, as a report only. The weekly
// online job sets it.
const ociConformanceDevEnv = "STOWHOUSE_OCI_CONFORMANCE_DEV"

// ociConformanceSuite is the suite's main package, pinned by the tool line
// in test/conformance/go.mod.
const ociConformanceSuite = "github.com/opencontainers/distribution-spec/conformance"

// ociConformanceConfig is a node with one hosted oci repository, a group
// "cgroup" whose only (and writable) member it is, and one token that may
// read, write and delete in both. %[1]s is its sha256; the doubled verbs
// are boot's.
const ociConformanceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: conformance, format: oci, type: hosted}
  - {name: cgroup, format: oci, type: group, group: {members: [conformance], writable_member: conformance}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: conformance, sha256: %[1]s, repositories: [conformance, cgroup], scopes: [read, write, delete]}
`

// ociConformanceNotPassed is every result that the version 1.1 runs (hosted
// and group alike) end without passing, with its status and the reason:
// "api" and "data" are results.yaml's per-API and per-data statuses
// (Skip, Disabled), "case" is a junit.xml test case (skipped). Anything else
// must pass: a result missing here, or one listed here that ends otherwise,
// fails the run.
var ociConformanceNotPassed = map[string]ociConformanceExpect{
	// Disabled by stowhouse's configuration of the suite.
	"data Blobs sha512":            {"Disabled", "data.sha512: false: stowhouse stores sha256 content only (ADR 0021)"},
	"data Digest Algorithm sha512": {"Disabled", "data.sha512: false, as above"},
	"data Tag Param sha512":        {"Disabled", "data.sha512: false, as above"},
	"data Non-distributable Layers": {"Disabled", "data.nondistributable: false: a manifest push must reference only blobs the image holds " +
		"(ADR 0021, MANIFEST_BLOB_UNKNOWN), which the spec allows; image-spec 1.1 deprecates non-distributable layers"},
	// Disabled by the suite's own defaults for version 1.1.
	"data Sparse Manifests": {"Disabled", "data.sparse is off by default: a manifest whose blobs were not pushed, which stowhouse refuses as above"},
	// Skipped by the suite: optional behavior stowhouse does not have.
	"api Blob anonymous mount": {"Skip", "a mount without from opens an upload session (202) rather than mounting (ADR 0021), which the spec allows"},
	"case OCI Conformance Test/sha256 blobs/mount anonymous/blob-mount-anonymous": {"skipped", "as api Blob anonymous mount"},
	"case OCI Conformance Test/sha256 blobs/range requests/range -500": {"skipped", "a suffix range gets the whole blob (200): " +
		"stowhouse serves bytes=N-M and bytes=N- only (ADR 0021), and the spec does not require ranges"},
	"case OCI Conformance Test/sha256 blobs/range requests/range 500-0": {"skipped", "an inverted range gets the whole blob (200), " +
		"as RFC 9110 has a server ignore an invalid range"},
}

// ociConformanceExpect is the status a result ends with and why.
type ociConformanceExpect struct {
	status, reason string
}

// TestOCIConformance runs the OCI distribution-spec conformance suite,
// pinned in test/conformance, against a booted stowhouse at spec version
// 1.1, with every API on, the main branch's tag parameter included. The
// suite is built from its own module, so its dependencies never enter
// stowhouse's go.mod.
func TestOCIConformance(t *testing.T) {
	t.Parallel()
	runOCIConformance(t, "conformance", "", "1.1")
}

// TestOCIGroupConformance runs the same suite against an oci group whose
// writable member is the hosted repository (ADR 0041): every push goes
// through the group to the member, and every pull, tag listing and
// referrers query is answered by the group.
func TestOCIGroupConformance(t *testing.T) {
	t.Parallel()
	runOCIConformance(t, "cgroup", "group", "1.1")
}

// TestOCIConformanceDev runs the suite at `version: dev` (the spec's main
// branch, which adds MUSTs such as Docker-Content-Digest on a blob GET and
// Content-Length on a HEAD) against the hosted repository, and only
// reports: a FAIL is logged, so that the spec's next release is no
// surprise, and the job does not fail on it.
func TestOCIConformanceDev(t *testing.T) {
	if os.Getenv(ociConformanceDevEnv) != "1" {
		t.Skip(ociConformanceDevEnv + " is not 1; the report-only dev run is the weekly job's")
	}
	t.Parallel()
	runOCIConformance(t, "conformance", "dev", "dev")
}

// runOCIConformance builds the suite and runs it at spec version version
// against repository repo of a node booted with ociConformanceConfig,
// keeping its reports in sub of the report directory. At version dev it
// only reports.
func runOCIConformance(t *testing.T, repo, sub, version string) {
	t.Helper()
	bin := buildOCIConformance(t)
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(ociConformanceConfig, digest), 60*time.Second)
	runOCIConformanceOn(t, bin, n, ociConformanceRun{
		repo1: repo + "/main", repo2: repo + "/other", user: "conformance", password: tok,
		sub: sub, version: version, notPassed: ociConformanceNotPassed,
	})
}

// ociConformanceRun is one run of the suite against a booted node.
type ociConformanceRun struct {
	// repo1 and repo2 are the suite's two image names, each with its
	// repository; user and password are the node's credentials.
	repo1, repo2, user, password string
	// sub names the run's report directory, version the spec version.
	sub, version string
	// roData, when set, makes the run read-only: push and the delete APIs
	// are off, and the suite reads the content it names (the suite's
	// roData: tags, manifests, blobs and referrers) from repo1.
	roData map[string][]string
	// notPassed is every result the run ends without passing.
	notPassed map[string]ociConformanceExpect
}

// buildOCIConformance builds the suite, pinned by the tool line in
// test/conformance/go.mod, and returns the binary.
func buildOCIConformance(t *testing.T) string {
	t.Helper()
	goBin := testutil.LookClient(t, "go")
	bin := filepath.Join(t.TempDir(), "oci-conformance")
	modDir := filepath.Join(fakeupstream.RepoRoot(t), "test", "conformance")
	// The suite reports the commit it was built from; a module build has no
	// VCS stamp, so it gets the pinned pseudo-version instead.
	list := exec.CommandContext(t.Context(), goBin, "list", "-mod=readonly", "-m", "-f", "{{.Version}}", ociConformanceSuite) //nolint:gosec // Test lists the pinned suite.
	list.Dir = modDir
	pin, err := list.Output()
	if err != nil {
		t.Fatalf("reading the conformance suite's pin: %v", err)
	}
	build := exec.CommandContext(t.Context(), goBin, "build", "-mod=readonly", "-o", bin, //nolint:gosec // Test builds the pinned suite.
		"-ldflags=-X main.Version="+strings.TrimSpace(string(pin)), ociConformanceSuite)
	build.Dir = modDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the conformance suite: %v\n%s", err, out)
	}
	return bin
}

// runOCIConformanceOn runs the suite binary bin against node n as rc
// says, and fails t unless every result passes or ends as rc.notPassed
// lists it. At version dev it only reports.
func runOCIConformanceOn(t *testing.T, bin string, n *node, rc ociConformanceRun) {
	t.Helper()
	reports := os.Getenv(ociConformanceReportEnv)
	if reports == "" {
		reports = t.TempDir()
	} else if reports = filepath.Join(reports, rc.sub); os.MkdirAll(reports, 0o750) != nil { //nolint:gosec // The test runner names the directory.
		t.Fatalf("cannot create %s", reports)
	}
	u, err := url.Parse(n.url)
	if err != nil {
		t.Fatal(err)
	}
	// stowhouse cancels an upload session on DELETE, and sets the tags a push
	// by digest names in ?tag= (the spec's main branch; off by default at
	// 1.1, ADR 0021).
	apis := map[string]any{
		"blobs":     map[string]any{"uploadCancel": true},
		"manifests": map[string]any{"tagParam": true},
	}
	if rc.roData != nil {
		apis = map[string]any{
			"push":      false,
			"blobs":     map[string]any{"delete": false},
			"manifests": map[string]any{"delete": false, "tagParam": true},
			"tags":      map[string]any{"delete": false},
		}
	}
	cfg := map[string]any{
		"version":    rc.version,
		"registry":   u.Host,
		"tls":        "disabled",
		"repo1":      rc.repo1,
		"repo2":      rc.repo2,
		"username":   rc.user,
		"password":   rc.password,
		"resultsDir": reports,
		"apis":       apis,
		// stowhouse stores sha256 content only and refuses a manifest whose
		// blobs the image does not hold (ADR 0021).
		"data": map[string]any{"sha512": false, "nondistributable": false},
	}
	if rc.roData != nil {
		cfg["roData"] = rc.roData
	}
	conf, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(runDir, "oci-conformance.yaml"), conf, 0o600); err != nil {
		t.Fatal(err)
	}
	run := exec.CommandContext(t.Context(), bin) //nolint:gosec // The suite built above.
	run.Dir = runDir
	// The suite lets any OCI_ variable override its configuration file, the
	// old suite's included; none from the caller's environment may.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "OCI_") {
			run.Env = append(run.Env, kv)
		}
	}
	out, runErr := run.CombinedOutput()
	// The suite exits 1 on a FAIL or an Error, but 0 when it cannot load its
	// configuration or write its reports, so its reports are read either way.
	var got map[string]string
	if rc.roData != nil {
		// A read-only run writes neither results.yaml nor junit.xml: the
		// pinned suite panics on the sha256 blob tests' data status, which
		// push: false leaves without data, and cannot encode the Unknown
		// status of the range API, which only those tests set. The text
		// report it prints first has every result, so that is read and kept.
		if err := os.WriteFile(filepath.Join(reports, "report.txt"), out, 0o600); err != nil { //nolint:gosec // The test runner names the directory.
			t.Fatal(err)
		}
		got, err = parseOCIConformanceReport(out)
		if err == nil && runErr != nil && !bytes.Contains(out, []byte("main.(*runner).ReportResultsYAML")) {
			err = fmt.Errorf("exit %w is not the read-only report panic", runErr)
		}
		runErr = nil
	} else {
		got, err = readOCIConformanceResults(reports)
	}
	if err != nil {
		t.Fatalf("conformance suite wrote no results (exit: %v): %v\n%s\nserver logs:\n%s", runErr, err, out, n.logs.String())
	}
	if rc.version == "dev" {
		t.Logf("report-only run at version dev (exit: %v); reports in %s\n%s", runErr, reports, tail(out, 80))
		for _, k := range slices.Sorted(maps.Keys(got)) {
			if !ociConformancePassed(got[k]) {
				t.Logf("dev: %s: %s", k, got[k])
			}
		}
		return
	}
	var problems []string
	for _, k := range slices.Sorted(maps.Keys(got)) {
		want, listed := rc.notPassed[k]
		switch {
		case listed && got[k] != want.status:
			problems = append(problems, fmt.Sprintf("%s: %s, listed as %s (%s)", k, got[k], want.status, want.reason))
		case !listed && !ociConformancePassed(got[k]):
			problems = append(problems, fmt.Sprintf("%s: %s", k, got[k]))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(rc.notPassed)) {
		if _, ok := got[k]; !ok {
			problems = append(problems, k+": listed but not reported")
		}
	}
	// A FAIL the run lists makes the suite exit 1.
	var exit *exec.ExitError
	if errors.As(runErr, &exit) && exit.ExitCode() == 1 && slices.ContainsFunc(slices.Collect(maps.Values(rc.notPassed)), func(e ociConformanceExpect) bool {
		return !ociConformanceSkipped(e.status)
	}) {
		runErr = nil
	}
	if runErr != nil || len(problems) > 0 {
		t.Fatalf("conformance suite failed (exit: %v):\n%s\n%s\nserver logs:\n%s", runErr, strings.Join(problems, "\n"), out, n.logs.String())
	}
	t.Logf("conformance suite passed; reports in %s\n%s", reports, tail(out, 40))
}

// ociConformancePassed reports whether status, of results.yaml or of
// junit.xml, is a pass.
func ociConformancePassed(status string) bool { return status == "Pass" || status == "passed" }

// ociConformanceSkipped reports whether status, of results.yaml, of
// junit.xml or of the text report, is one a run may end with and exit 0.
func ociConformanceSkipped(status string) bool {
	switch status {
	case "Skip", "Disabled", "Unknown", "skipped":
		return true
	}
	return ociConformancePassed(status)
}

// parseOCIConformanceReport reads the text report the suite prints into
// the keys readOCIConformanceResults uses: "api <name>" and "data <name>"
// from its API and data tables, and "case <name>" for each leaf of its
// result tree. A case name the suite repeats keeps its first status that
// is not a pass.
func parseOCIConformanceReport(out []byte) (map[string]string, error) {
	type node struct {
		indent       int
		name, status string
	}
	var tree []node
	got := map[string]string{}
	section := ""
	for line := range strings.SplitSeq(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case line == "Test results" || line == "API conformance:" || line == "Data conformance:":
			section = line
			continue
		case trimmed == "":
			section = ""
			continue
		}
		name, status, ok := strings.Cut(trimmed, ": ")
		status = strings.TrimSpace(status)
		if !ok || strings.Contains(status, " ") {
			continue
		}
		switch section {
		case "Test results":
			if strings.HasPrefix(name, "OCI Conformance Test") {
				tree = append(tree, node{len(line) - len(strings.TrimLeft(line, " ")), name, status})
			}
		case "API conformance:":
			got["api "+strings.TrimRight(name, ".")] = status
		case "Data conformance:":
			got["data "+strings.TrimRight(name, ".")] = status
		}
	}
	if len(tree) == 0 || !slices.ContainsFunc(slices.Collect(maps.Keys(got)), func(k string) bool { return strings.HasPrefix(k, "api ") }) {
		return nil, errors.New("the text report has no result tree or API table")
	}
	for i, c := range tree {
		if i+1 < len(tree) && tree[i+1].indent > c.indent {
			continue // not a leaf
		}
		k := "case " + c.name
		if prev := got[k]; prev == "" || ociConformancePassed(prev) {
			got[k] = c.status
		}
	}
	return got, nil
}

// readOCIConformanceResults reads the suite's results.yaml and junit.xml
// in dir into one map from "api <name>", "data <name>" (results.yaml) and
// "case <name>" (junit.xml) to the status. A case name the suite repeats
// keeps its first status that is not a pass.
func readOCIConformanceResults(dir string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "results.yaml")) //nolint:gosec // The suite's own report.
	if err != nil {
		return nil, err
	}
	var r struct {
		APIs map[string]string `yaml:"apis"`
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("results.yaml: %w", err)
	}
	if len(r.APIs) == 0 {
		return nil, errors.New("results.yaml lists no API tests")
	}
	got := map[string]string{}
	for k, v := range r.APIs {
		got["api "+k] = v
	}
	for k, v := range r.Data {
		got["data "+k] = v
	}
	b, err = os.ReadFile(filepath.Join(dir, "junit.xml")) //nolint:gosec // The suite's own report.
	if err != nil {
		return nil, err
	}
	var j struct {
		Suites []struct {
			Cases []struct {
				Name   string `xml:"name,attr"`
				Status string `xml:"status,attr"`
			} `xml:"testcase"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(b, &j); err != nil { //nolint:gosec // The suite's own report.
		return nil, fmt.Errorf("junit.xml: %w", err)
	}
	for _, s := range j.Suites {
		for _, c := range s.Cases {
			k := "case " + c.Name
			if prev := got[k]; prev == "" || ociConformancePassed(prev) {
				got[k] = c.Status
			}
		}
	}
	return got, nil
}

// tail returns the last n lines of b.
func tail(b []byte, n int) string {
	lines := 0
	for i, v := range slices.Backward(b) {
		if v == '\n' {
			if lines++; lines > n {
				return string(b[i+1:])
			}
		}
	}
	return string(b)
}

package api_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var secretFinding = meta.ScanFinding{ID: "secret:private-key", Package: "package/id_rsa", Severity: meta.SeverityHigh, Kind: meta.FindingKindSecret,
	Layer: "sha256:" + strings.Repeat("ab", 32), Line: 3, Excerpt: "RSA private key (PEM), body not stored"}

// secretEnvOf adds to vulnEnv, with content inspection on, a generated SBOM of the
// same artifact and the secret inspection found in it.
func secretEnvOf(t *testing.T, e *env) meta.SBOM {
	t.Helper()
	ctx := t.Context()
	row := meta.SBOM{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0"}, ArtifactDigest: blob.Sum([]byte("a")),
		Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.5", Tool: "stowhouse 1", DocumentDigest: blob.Sum([]byte("generated")), DocumentSize: 9,
		Source: meta.SBOMSourceGenerated, CreatedAt: time.Now(), CreatedBy: "stowhouse"}
	row.Pin = testutil.PinBlob(t, e.store, row.DocumentDigest)
	sb, _, err := e.store.PutSBOM(ctx, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.PutScanResult(ctx, meta.ScanResult{SBOMID: sb.ID, Scanner: config.ScannerSecrets, Driver: meta.ScanDriverSecrets,
		ScannerVersion: "1", Findings: []meta.ScanFinding{secretFinding}, ScannedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, in := range []meta.Inspection{
		{Coordinates: row.Coordinates, ArtifactDigest: row.ArtifactDigest, State: meta.InspectionDone, Extractor: 1, Components: 4, Secrets: 1, InspectedAt: time.Now()},
		{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "big", Version: "2.0.0"}, ArtifactDigest: blob.Sum([]byte("big")), State: meta.InspectionSkipped, Extractor: 1,
			Detail: "the file is more than inspect.max_artifact_bytes", InspectedAt: time.Now().Add(-time.Minute)},
	} {
		if err := e.store.PutInspection(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	return sb
}

// TestSecretFindings: the secrets content inspection found are findings
// like the scanners', told apart by their kind, in the listing, the CSV,
// the SARIF log and the summary; no rule's gate is theirs.
func TestSecretFindings(t *testing.T) {
	e, _ := vulnEnvWith(t, scanConfig+"inspect: {enabled: true}\n")
	sb := secretEnvOf(t, e)

	type secretReply struct {
		findingReply
		Kind, Layer, Excerpt string
		Line                 int
	}
	var page struct {
		SecretsEnabled bool `json:"secrets_enabled"`
		Scanners       []string
		Findings       []secretReply
	}
	read := func(query string) {
		t.Helper()
		page.Findings = nil
		r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities"+query, viewerToken(), nil)
		if expect(t, "findings"+query, r, http.StatusOK, ""); decode(t, r, &page) != nil {
			t.Fatalf("findings%s = %s", query, body(r))
		}
	}
	read("")
	if !page.SecretsEnabled || !slices.Equal(page.Scanners, []string{"trivy", "grype"}) || len(page.Findings) != 5 {
		t.Fatalf("all findings = %+v", page)
	}
	read("?kind=vulnerability")
	if len(page.Findings) != 4 || slices.ContainsFunc(page.Findings, func(f secretReply) bool { return f.Kind != "" }) {
		t.Errorf("vulnerabilities = %+v", page.Findings)
	}
	read("?kind=secret")
	if len(page.Findings) != 1 {
		t.Fatalf("secrets = %+v", page.Findings)
	}
	f := page.Findings[0]
	if f.Kind != "secret" || f.ID != secretFinding.ID || f.Scanner != config.ScannerSecrets || f.Component.Name != "package/id_rsa" || f.Severity != "high" ||
		f.Layer != secretFinding.Layer || f.Line != 3 || f.Excerpt != secretFinding.Excerpt || f.SBOMID != sb.ID || f.Repository != "npm-int" ||
		f.File != "@acme/widget/-/widget-1.0.0.tgz" {
		t.Errorf("secret = %+v", f)
	}
	// The repository's vulnerability rule refuses above medium, and the
	// secret is high: its gate is open all the same, since no rule reads
	// the secrets scanner.
	if _, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Now().Add(-time.Minute), Repo: "npm-int", Action: meta.ActionDecision,
		Coordinates: sb.Coordinates, Decision: "deny", Rule: "no-high", Reason: "1 vulnerability above medium"}); err != nil {
		t.Fatal(err)
	}
	read("")
	for _, f := range page.Findings {
		if want := map[bool]string{true: "open", false: "blocked"}[f.Kind == "secret" || f.ID != "CVE-2024-0001"]; f.Gate.Status != want {
			t.Errorf("gate of %s by %s = %q, want %q", f.ID, f.Scanner, f.Gate.Status, want)
		}
	}
	expectCode(t, "unknown kind", e.do(t, http.MethodGet, "/api/v1/vulnerabilities?kind=licence", viewerToken(), nil), http.StatusBadRequest, "invalid")
	read("?advisory=secret:private-key")
	if len(page.Findings) != 1 {
		t.Errorf("by rule = %+v", page.Findings)
	}

	rows := csvRows(t, e.do(t, http.MethodGet, "/api/v1/vulnerabilities?format=csv&kind=secret", viewerToken(), nil))
	if n := len(rows[0]); len(rows) != 2 || !slices.Equal(rows[0][n-4:], []string{"kind", "layer", "line", "excerpt"}) ||
		!slices.Equal(rows[1][n-4:], []string{"secret", secretFinding.Layer, "3", secretFinding.Excerpt}) || rows[1][11] != "secret:private-key" {
		t.Errorf("CSV = %q", rows)
	}

	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string
						Properties struct{ Tags []string }
					}
				}
			}
			Results []struct {
				RuleID     string
				Message    struct{ Text string }
				Properties struct {
					Kind, Layer string
					Line        int
				}
				Locations []struct {
					LogicalLocations []struct{ Name, Kind string }
				}
			}
		}
	}
	r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities.sarif?kind=secret", viewerToken(), nil)
	if r.StatusCode != http.StatusOK || decode(t, r, &log) != nil || len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 {
		t.Fatalf("sarif = %d %s", r.StatusCode, body(r))
	}
	res, rule := log.Runs[0].Results[0], log.Runs[0].Tool.Driver.Rules[0]
	if rule.ID != "secret:private-key" || !slices.Equal(rule.Properties.Tags, []string{"security", "secret"}) || res.Properties.Kind != "secret" ||
		res.Properties.Line != 3 || res.Locations[0].LogicalLocations[0].Kind != "resource" || res.Locations[0].LogicalLocations[0].Name != "package/id_rsa" ||
		!strings.Contains(res.Message.Text, secretFinding.Excerpt) || !strings.Contains(res.Message.Text, "line 3") {
		t.Errorf("sarif result = %+v, rule %+v", res, rule)
	}

	var sum struct {
		SecretsEnabled bool `json:"secrets_enabled"`
		Secrets        int64
		Findings       int64
		SBOMs          int64 `json:"sboms"`
		Scanned        int64 `json:"sboms_scanned"`
	}
	r = e.do(t, http.MethodGet, "/api/v1/vulnerabilities/summary", viewerToken(), nil)
	if expect(t, "summary", r, http.StatusOK, ""); decode(t, r, &sum) != nil || !sum.SecretsEnabled || sum.Secrets != 1 || sum.Findings != 4 {
		t.Errorf("summary = %s", body(r))
	}

	r = e.do(t, http.MethodGet, "/api/v1/sboms?source=generated", viewerToken(), nil)
	expect(t, "generated SBOMs", r, http.StatusOK, `"source":"generated"`)
	if strings.Contains(body(r), `"source":"upload"`) {
		t.Errorf("source=generated lists an uploaded SBOM: %s", body(r))
	}
}

// TestSecretsOff: without secret detection the secrets of an earlier
// configuration are not listed, and with neither scanning nor secret
// detection there is nothing to export.
func TestSecretsOff(t *testing.T) {
	e, _ := vulnEnvWith(t, scanConfig+"inspect: {enabled: true, secrets: false}\n")
	secretEnvOf(t, e)
	if got := e.findings(t, ""); len(got.Findings) != 4 {
		t.Errorf("findings = %+v", got.Findings)
	}
	if got := e.findings(t, "?kind=secret"); len(got.Findings) != 0 {
		t.Errorf("secrets = %+v", got.Findings)
	}

	only := newEnvWith(t, true, "inspect: {enabled: true}\n")
	expect(t, "create repository", only.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "npm-int", "format": "npm", "type": "hosted"}), http.StatusCreated, "")
	p := meta.HostedPublish{Repo: "npm-int", Name: "@acme/widget", Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
		Files: []meta.HostedFile{hostedFile("@acme/widget/-/widget-1.0.0.tgz", "a")}, Actor: "ci", Time: time.Now()}
	testutil.PinFiles(t, only.store, p.Files)
	if _, err := only.store.PutHosted(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	secretEnvOf(t, only)
	// Secrets without a scanner: listed and exported.
	if got := only.findings(t, ""); got.ScanEnabled || len(got.Findings) != 1 || got.Findings[0].Scanner != config.ScannerSecrets {
		t.Errorf("secrets without scanning = %+v", got)
	}
	if rows := csvRows(t, only.do(t, http.MethodGet, "/api/v1/vulnerabilities?format=csv", viewerToken(), nil)); len(rows) != 2 {
		t.Errorf("CSV without scanning = %q", rows)
	}
}

// TestInspectionsAPI: the state of content inspection, for who may read
// the audit log.
func TestInspectionsAPI(t *testing.T) {
	e, _ := vulnEnvWith(t, scanConfig+"inspect: {enabled: true}\n")
	secretEnvOf(t, e)
	var got struct {
		Enabled        bool
		SecretsEnabled bool   `json:"secrets_enabled"`
		SecretsScanner string `json:"secrets_scanner"`
		Repositories   []string
		Extractor      int
		Counts         map[string]int64
		Inspections    []struct {
			Format, Package, Version, State, Detail string
			ArtifactDigest                          string `json:"artifact_digest"`
			Components, Secrets, Attempts           int
		}
	}
	r := e.do(t, http.MethodGet, "/api/v1/inspections", admin(), nil)
	if expect(t, "inspections", r, http.StatusOK, ""); decode(t, r, &got) != nil {
		t.Fatal(body(r))
	}
	if !got.Enabled || !got.SecretsEnabled || got.SecretsScanner != "stowhouse-secrets" || got.Extractor < 1 || !slices.Contains(got.Repositories, "npm-int") ||
		got.Counts["done"] != 1 || got.Counts["skipped"] != 1 || got.Counts["failed"] != 0 || len(got.Inspections) != 2 {
		t.Fatalf("inspections = %s", body(r))
	}
	if in := got.Inspections[0]; in.Package != "@acme/widget" || in.Format != "npm" || in.State != "done" || in.Components != 4 || in.Secrets != 1 ||
		in.ArtifactDigest != blob.Sum([]byte("a")).String() {
		t.Errorf("latest = %+v", in)
	}
	r = e.do(t, http.MethodGet, "/api/v1/inspections?state=skipped&limit=5", admin(), nil)
	if expect(t, "skipped", r, http.StatusOK, ""); decode(t, r, &got) != nil || len(got.Inspections) != 1 || got.Inspections[0].Package != "big" ||
		!strings.Contains(got.Inspections[0].Detail, "max_artifact_bytes") {
		t.Errorf("skipped = %s", body(r))
	}
	expectCode(t, "unknown state", e.do(t, http.MethodGet, "/api/v1/inspections?state=pending", admin(), nil), http.StatusBadRequest, "invalid")
	expectCode(t, "limit", e.do(t, http.MethodGet, "/api/v1/inspections?limit=0", admin(), nil), http.StatusBadRequest, "invalid")
	if r := e.do(t, http.MethodGet, "/api/v1/inspections", nil, nil); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", r.StatusCode)
	}
}

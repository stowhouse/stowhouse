package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sbom"
)

// TestVEXUploadRoute: the upload API is served without the admin API, behind
// repository authentication. A document of who publishes the image changes
// nothing; the same one from whom the rule names lets it be promoted, and a
// later one of theirs takes that back.
func TestVEXUploadRoute(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	const publisher, security = "stw_vex_route_publisher", "stw_vex_route_security"
	cfg := w.configWith(t, "public", `auth:
  tokens:
    - {name: ci, sha256: `+auth.Hash(tokenCI)+`, repositories: ["*"]}
    - {name: publisher, sha256: `+auth.Hash(publisher)+`, repositories: ["*"], scopes: [read, write]}
    - {name: security, sha256: `+auth.Hash(security)+`, repositories: ["*"], scopes: [read, write]}
`)
	cfg.Scan.Enabled = true
	cfg.Scan.PollInterval = config.Duration(time.Hour)
	cfg.Scan.Scanners = []config.Scanner{{Name: "trivy", Driver: config.ScanDriverTrivy, Path: "/nonexistent/trivy"}}
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "vulns", Type: config.RuleVulnerability, OnError: config.FailClosed,
		Params: &config.VulnerabilityParams{MaxSeverity: config.SeverityHigh, VEXFrom: []string{"security", "team"}}})
	repo := imagesRepo("vex-images")
	repo.Policy = []string{"vulns"}
	cfg.Repositories = append(cfg.Repositories, repo)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// A personal token that had its name before the rule trusted it.
	const personal = "stw_vex_route_personal"
	ada, err := store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: "ada", PasswordHash: "x", Role: meta.UserRoleAdmin, CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRobotToken(t.Context(), meta.RobotToken{Name: "team", SHA256: auth.Hash(personal), Repositories: []string{"*"}, Scopes: []string{"read", "write"},
		Paths: []string{}, OwnerUserID: ada.ID, CreatedAt: time.Now(), CreatedBy: "local:ada"}); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	d := seedImage(t, r, store, "vex-images", "library/app", "1.0")
	c := coord.Coordinates{Ecosystem: "oci", Name: "library/app", Version: d.String()}
	row, _, err := sbom.NewIngester(store, r.srv.blobs, nil).Ingest(t.Context(), sbom.Subject{Coordinates: c, ArtifactDigest: d, Source: meta.SBOMSourceUpload, Actor: "ci"},
		meta.SBOMFormatCycloneDX, strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"lodash","version":"4.17.20"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutScanResult(t.Context(), meta.ScanResult{SBOMID: row.ID, Scanner: "trivy", Driver: "trivy", ScannedAt: time.Now(),
		Findings: []meta.ScanFinding{{ID: "CVE-2021-23337", Package: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Severity: meta.SeverityCritical}}}); err != nil {
		t.Fatal(err)
	}
	verdict := func() policy.Verdict {
		t.Helper()
		res, err := r.srv.router.snapshot()["vex-images"].policy.EvaluatePromote(t.Context(), c, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Verdict
	}
	put := func(token, status string) (int, string) {
		t.Helper()
		return r.send(t, http.MethodPut, "/api/v1/hosted/vex-images/vex/library%2Fapp/"+d.String(), `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example/vex",
			"author":"Acme","timestamp":"2026-01-02T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2021-23337"},
			"products":[{"@id":"pkg:oci/app@`+d.String()+`","subcomponents":[{"@id":"pkg:npm/lodash@4.17.20"}]}],"status":`+status+`}]}`, bearer(token)...)
	}
	if verdict() != policy.Deny {
		t.Fatal("the image is not refused to begin with")
	}
	if code, body := put(tokenCI, `"fixed"`); code != http.StatusForbidden {
		t.Errorf("read-only token = %d %s", code, body)
	}
	if code, body := put(publisher, `"fixed"`); code != http.StatusCreated {
		t.Fatalf("the publisher's = %d %s", code, body)
	}
	if ds, err := store.ListVEX(t.Context(), meta.VEXFilter{Coordinates: c}); err != nil || len(ds) != 1 || ds[0].DocumentDigest == (blob.Digest{}) {
		t.Fatalf("stored = %+v, %v", ds, err)
	}
	if verdict() != policy.Deny {
		t.Error("the publisher cleared a finding about their own image")
	}
	if code, body := put(personal, `"fixed"`); code != http.StatusCreated {
		t.Fatalf("the personal token's = %d %s", code, body)
	}
	if ds, err := store.ListVEX(t.Context(), meta.VEXFilter{Coordinates: c}); err != nil || len(ds) != 2 || !ds[0].Personal || ds[1].Personal {
		t.Fatalf("stored = %+v, %v", ds, err)
	}
	if ds, err := store.ListVEX(t.Context(), meta.VEXFilter{Coordinates: c, CreatedBy: []string{"team"}}); err != nil || len(ds) != 0 {
		t.Errorf("a personal token of a trusted name is trusted: %+v, %v", ds, err)
	}
	if code, body := put(security, `"fixed"`); code != http.StatusCreated {
		t.Fatalf("security's = %d %s", code, body)
	}
	waitFor(t, "the trusted document to count", func() bool { return verdict() == policy.Allow })
	if code, body := put(security, `"affected","action_statement":"Upgrade"`); code != http.StatusCreated {
		t.Fatalf("security's second = %d %s", code, body)
	}
	waitFor(t, "the finding to count again", func() bool { return verdict() == policy.Deny })
}

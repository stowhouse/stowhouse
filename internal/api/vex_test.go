package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

type openVEX struct {
	Author     string
	Statements []struct {
		Vulnerability struct {
			Name    string
			Aliases []string
		}
		Status      string
		StatusNotes string `json:"status_notes"`
		Action      string `json:"action_statement"`
		Products    []struct {
			ID            string `json:"@id"`
			Hashes        map[string]string
			Subcomponents []struct {
				ID string `json:"@id"`
			}
		}
	}
}

func (e *env) vex(t *testing.T, query string) openVEX {
	t.Helper()
	r := e.do(t, http.MethodGet, "/api/v1/vulnerabilities.vex"+query, viewerToken(), nil)
	if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "application/openvex+json" ||
		!strings.Contains(r.Header.Get("Content-Disposition"), `filename="stowhouse-vex.openvex.json"`) {
		t.Fatalf("vex%s = %d %v %s", query, r.StatusCode, r.Header, r.Body)
	}
	var d openVEX
	if err := json.Unmarshal(r.Body, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestExportVEX: a document states what is waived and nothing else, as a risk
// accepted, never as not affected.
func TestExportVEX(t *testing.T) {
	e, sb := vulnEnv(t)
	const path = "/api/v1/vulnerabilities.vex"
	get := func(query string) *reply { return e.do(t, http.MethodGet, path+query, viewerToken(), nil) }
	expectCode(t, "nothing waived", get("?repo=npm-int"), http.StatusNotFound, api.CodeNotFound)
	waive(t, e, "elsewhere", map[string]any{"repository": "npm"})
	expectCode(t, "waived elsewhere", get("?repo=npm-int"), http.StatusNotFound, api.CodeNotFound)
	waive(t, e, "sec-1", nil)

	d := e.vex(t, "?repo=npm-int")
	if len(d.Statements) != 1 || !strings.HasPrefix(d.Author, "stowhouse") {
		t.Fatalf("document = %+v", d)
	}
	st := d.Statements[0]
	if st.Vulnerability.Name != "CVE-2024-0001" || st.Status != "affected" || !strings.HasPrefix(st.Action, "Risk accepted until 20") ||
		!strings.Contains(st.Action, "(waiver sec-1): =not called") {
		t.Errorf("statement = %+v", st)
	}
	if len(st.Products) != 1 || st.Products[0].ID != "pkg:npm/%40acme/widget@1.0.0" || st.Products[0].Hashes["sha-256"] != sb.ArtifactDigest.Hex() ||
		len(st.Products[0].Subcomponents) != 1 || !strings.HasPrefix(st.Products[0].Subcomponents[0].ID, "pkg:") {
		t.Errorf("products = %+v", st.Products)
	}
	if got := e.vex(t, "?repo=npm-int&package=%40acme%2Fwidget&version=1.0.0"); len(got.Statements) != 1 {
		t.Errorf("one version = %+v", got)
	}
	expectCode(t, "another version", get("?repo=npm-int&package=%40acme%2Fwidget&version=2.0.0"), http.StatusNotFound, api.CodeNotFound)
	expectCode(t, "another package", get("?repo=npm-int&package=other"), http.StatusNotFound, api.CodeNotFound)

	r := get("?repo=npm-int&format=cyclonedx")
	var bom struct {
		BOMFormat       string
		Vulnerabilities []struct {
			ID       string
			Analysis struct{ State, Justification, Detail string }
		}
	}
	if err := json.Unmarshal(r.Body, &bom); err != nil || r.Header.Get("Content-Type") != "application/vnd.cyclonedx+json" || bom.BOMFormat != "CycloneDX" ||
		len(bom.Vulnerabilities) != 1 || bom.Vulnerabilities[0].Analysis.State != "exploitable" || bom.Vulnerabilities[0].Analysis.Justification != "" ||
		!strings.Contains(bom.Vulnerabilities[0].Analysis.Detail, "waiver sec-1") {
		t.Errorf("CycloneDX = %s, %v", r.Body, err)
	}

	for query, field := range map[string]string{"": "repo", "?repo=npm-int&version=1": "version", "?repo=npm-int&format=csaf": "format"} {
		expect(t, query, get(query), http.StatusBadRequest, field)
	}
	expect(t, "unknown repository", get("?repo=missing"), http.StatusNotFound, "")

	expect(t, "revoke", e.do(t, http.MethodPost, "/api/v1/approvals/sec-1/revoke", admin(), nil), http.StatusOK, "")
	expectCode(t, "revoked", get("?repo=npm-int"), http.StatusNotFound, api.CodeNotFound)
}

// TestExportVEXProxied: the vulnerabilities of a proxy's cached versions are
// stated too, and one whose records do not say whether the version is
// affected is under investigation.
func TestExportVEXProxied(t *testing.T) {
	e := proxiedEnv(t)
	waive(t, e, "lodash", map[string]any{"package": "lodash", "advisory": "cve-2024-0001"})
	waive(t, e, "odd", map[string]any{"package": "odd*", "advisory": "GHSA-gggg-hhhh-jjjj"})
	d := e.vex(t, "?repo=npm")
	var got []string
	for _, s := range d.Statements {
		for _, p := range s.Products {
			if len(p.Subcomponents) != 0 {
				t.Errorf("%s names components: %+v", p.ID, p)
			}
			got = append(got, s.Vulnerability.Name+" "+s.Status+" "+p.ID)
		}
		if s.Status == "under_investigation" && s.StatusNotes == "" {
			t.Errorf("no word on why: %+v", s)
		}
	}
	if want := []string{"GHSA-aaaa-bbbb-cccc affected pkg:npm/lodash@4.17.20", "GHSA-gggg-hhhh-jjjj under_investigation pkg:npm/oddball@1.0.0"}; !slices.Equal(got, want) {
		t.Errorf("stated %q, want %q", got, want)
	}
	if !strings.HasSuffix(d.Statements[0].Action, ". Fixed in lodash 4.17.21") {
		t.Errorf("action = %q", d.Statements[0].Action)
	}
}

// TestExportVEXLimited: who reads single repositories learns that a finding
// is waived, not why.
func TestExportVEXLimited(t *testing.T) {
	e, _ := vulnEnv(t)
	waive(t, e, "sec-1", nil)
	bob := session.Identity{Principal: "bob", Role: oidc.RoleNone, Via: session.ViaSession, UserID: 1, RepositoryRoles: map[string]meta.RepositoryRole{"npm-int": meta.RepositoryReader}}
	doc, _, err := e.srv.API().VEX(t.Context(), bob, api.VEXQuery{Repo: "npm-int"})
	if err != nil || !strings.Contains(string(doc), "(waiver sec-1)") || strings.Contains(string(doc), "not called") {
		t.Errorf("vex = %s, %v", doc, err)
	}
}

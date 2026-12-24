package npm

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

func licenceRule(p config.LicenceParams) config.Rule {
	return config.Rule{Name: "licences", Type: config.RuleLicence, OnError: config.FailClosed, Params: &p}
}

func TestManifestLicences(t *testing.T) {
	for _, tc := range []struct {
		name, manifest string
		want           []string
	}{
		{"string", `{"license": "MIT OR Apache-2.0"}`, []string{"MIT OR Apache-2.0"}},
		{"trimmed", `{"license": " MIT "}`, []string{"MIT"}},
		{"legacy object", `{"license": {"type": "ISC", "url": "x"}}`, []string{"ISC"}},
		{"legacy list of one", `{"licenses": [{"type": "MIT"}]}`, []string{"MIT"}},
		{"legacy list is a choice", `{"licenses": [{"type": "MIT"}, "Apache-2.0"]}`, []string{"(MIT) OR (Apache-2.0)"}},
		{"license wins over licenses", `{"licenses": [{"type": "MIT"}], "license": "ISC"}`, []string{"ISC"}},
		{"unusable license falls back", `{"license": 7, "licenses": [{"type": "MIT"}]}`, []string{"MIT"}},
		{"legacy entry without a type", `{"licenses": [{"type": "MIT"}, {"url": "x"}]}`, nil},
		{"empty legacy list", `{"licenses": []}`, nil},
		{"legacy list not a list", `{"licenses": "MIT"}`, nil},
		{"empty string", `{"license": ""}`, nil},
		{"object type not a string", `{"license": {"type": 1}}`, nil},
		{"field name is exact", `{"License": "MIT"}`, nil},
		{"none", `{"name": "x"}`, nil},
		{"not an object", `[]`, nil},
		{"UNLICENSED kept for the rule", `{"license": "UNLICENSED"}`, []string{"UNLICENSED"}},
		{"oversized", `{"license": "` + strings.Repeat("M", maxLicenceBytes) + `"}`, []string{"(a license member of more than 4096 bytes)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := manifestLicences([]byte(tc.manifest)); !slices.Equal(got, tc.want) {
				t.Errorf("manifestLicences = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStoredLicences(t *testing.T) {
	if got := StoredLicences([]byte(`{"name":"x","license":"MIT"}`)); !slices.Equal(got, []string{"MIT"}) {
		t.Errorf("StoredLicences = %q", got)
	}
	if got := StoredLicences([]byte(`{"name":"x"}`)); got != nil {
		t.Errorf("StoredLicences without a licence = %q", got)
	}
}

func TestScanCollectsLicences(t *testing.T) {
	s, err := scan(bytes.NewReader(readFixture(t, "upstream/is-number.json")))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"0.1.0", "1.0.0", "7.0.0"} {
		if got := s.licences[v]; !slices.Equal(got, []string{"MIT"}) {
			t.Errorf("licences[%s] = %q", v, got)
		}
	}
	s, err = scan(strings.NewReader(`{"versions": {"1.0.0": {"version": "1.0.0"}}}`))
	if err != nil || s.licences["1.0.0"] != nil {
		t.Errorf("no licence: %v, %v", s.licences, err)
	}
	if _, err := scan(strings.NewReader(`{"versions": {"1.0.0": {"license": [}}}`)); err == nil {
		t.Error("malformed license member accepted")
	}
}

// TestPackumentLicenceRule checks a licence rule filters a packument by
// each version's declared licence, and that a version whose licence is
// not an SPDX expression stays listed (unknown, judged at download).
func TestPackumentLicenceRule(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.LicenceParams{Deny: []string{"WTFPL"}, OnUnknown: config.OnUnknownDeny})}})
	resp, body := e.get(t, "/left-pad", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	doc := decodePackument(t, body)
	if _, ok := doc.Versions["1.3.0"]; ok {
		t.Error("WTFPL 1.3.0 listed")
	}
	if _, ok := doc.Versions["0.0.4"]; !ok {
		t.Error(`0.0.4 ("BSD", unknown) not listed`)
	}
	if doc.DistTags["latest"] != "0.0.4" {
		t.Errorf("latest = %q", doc.DistTags["latest"])
	}
	found := false
	for _, l := range e.audit.Lines(t) {
		if l["coords"] == "npm:left-pad@1.3.0" {
			found = l["rule"] == "licences" && strings.Contains(l["reason"].(string), `licence "WTFPL" refused: WTFPL is denied`)
		}
	}
	if !found {
		t.Errorf("no audited refusal of 1.3.0: %v", e.audit.Lines(t))
	}

	// Legacy object and list forms are read.
	e = newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny})}})
	resp, body = e.get(t, "/is-number", nil)
	if resp.StatusCode != http.StatusOK || len(decodePackument(t, body).Versions) != 15 {
		t.Fatalf("is-number: status %d, %d versions", resp.StatusCode, len(decodePackument(t, body).Versions))
	}
}

// TestTarballLicenceRule checks a download is refused by its version's
// licence before anything is fetched, and that an unknown licence is
// refused there by on_unknown: deny.
func TestTarballLicenceRule(t *testing.T) {
	e := newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.LicenceParams{Deny: []string{"WTFPL"}})}})
	resp, body := e.get(t, "/left-pad/-/left-pad-1.3.0.tgz", nil)
	var msg struct{ Error string }
	_ = json.Unmarshal(body, &msg)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(msg.Error, `refused by stowhouse policy rule licences: licence "WTFPL" refused: WTFPL is denied`) {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	for _, r := range e.reg.requested() {
		if strings.HasSuffix(r, ".tgz") {
			t.Errorf("refused tarball fetched: %s", r)
		}
	}

	e = newEnv(t, envOptions{rules: []config.Rule{licenceRule(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny})}})
	var doc map[string]any
	if err := json.Unmarshal(readFixture(t, "upstream/is-number.json"), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc["versions"].(map[string]any)["7.0.0"].(map[string]any), "license")
	b, _ := json.Marshal(doc)
	e.reg.set("/is-number", b)
	resp, body = e.get(t, "/is-number/-/is-number-7.0.0.tgz", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "licence unknown (no licence declared); refused by on_unknown: deny") {
		t.Fatalf("unknown: status %d: %s", resp.StatusCode, body)
	}
	resp, _ = e.get(t, "/is-number/-/is-number-6.0.0.tgz", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("MIT 6.0.0: status %d", resp.StatusCode)
	}
	if got := e.store.RecordedLicences(testRepo); len(got) != 1 || !slices.Equal(got["is-number@6.0.0 is-number-6.0.0.tgz"], []string{"MIT"}) {
		t.Errorf("recorded licences: %q", got)
	}
}

// TestHostedLicenceRule checks a hosted repository judges a publish by
// the manifest's licence, and reads by the stored manifest's.
func TestHostedLicenceRule(t *testing.T) {
	e := newHostedEnv(t, false)
	e.withRules(repoHosted, licenceRule(config.LicenceParams{Allow: []string{"MIT"}, OnUnknown: config.OnUnknownDeny}))

	doc := publishDoc("gpl-pkg", "1.0.0", "contents")
	doc["versions"].(map[string]any)["1.0.0"].(map[string]any)["license"] = "GPL-3.0-only"
	rec := e.putJSON(repoHosted, "/gpl-pkg", tokWriter, doc)
	wantCode(t, "GPL publish", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), `refused by policy rule licences: licence \"GPL-3.0-only\" refused: GPL-3.0-only is not allowed`) {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	rec = e.publish(repoHosted, tokWriter, "no-licence", "1.0.0", "contents")
	wantCode(t, "publish without a licence", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), "refused by on_unknown: deny") {
		t.Errorf("refusal = %s", rec.Body.String())
	}
	doc = publishDoc("mit-pkg", "1.0.0", "contents")
	doc["versions"].(map[string]any)["1.0.0"].(map[string]any)["license"] = "MIT"
	wantCode(t, "MIT publish", e.putJSON(repoHosted, "/mit-pkg", tokWriter, doc), http.StatusCreated)
	wantCode(t, "MIT tarball", e.get(repoHosted, "/mit-pkg/-/mit-pkg-1.0.0.tgz", tokReader), http.StatusOK)

	// The stored manifest's licence is judged on reads once the rule
	// changes.
	e.withRules(repoHosted, licenceRule(config.LicenceParams{Deny: []string{"MIT"}}))
	rec = e.get(repoHosted, "/mit-pkg/-/mit-pkg-1.0.0.tgz", tokReader)
	wantCode(t, "MIT tarball after deny", rec, http.StatusForbidden)
	if !strings.Contains(rec.Body.String(), `licence \"MIT\" refused: MIT is denied`) {
		t.Errorf("tarball refusal = %s", rec.Body.String())
	}
	wantCode(t, "packument after deny", e.get(repoHosted, "/mit-pkg", tokReader), http.StatusForbidden)
}

package vex_test

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/vex"
)

func target(t testing.TB) vex.Target {
	t.Helper()
	d, err := blob.ParseDigest("sha256:" + sha)
	if err != nil {
		t.Fatal(err)
	}
	return vex.Target{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@acme/app", Version: "1.0.0"}, Digest: d}
}

const (
	openVEXHead = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example/vex/1","author":"Acme","timestamp":"2026-01-02T00:00:00Z","version":1,"statements":[`
	cdxHead     = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"library","bom-ref":"app","name":"app","purl":"pkg:npm/%40acme/app@1.0.0"}},
		"components":[{"type":"library","bom-ref":"l","name":"lodash","purl":"pkg:npm/lodash@4.17.20"},{"type":"library","bom-ref":"nameless","name":"x"}],"vulnerabilities":[`
)

func openVEXStatement(products, rest string) string {
	return openVEXHead + `{"vulnerability":{"name":"CVE-1","aliases":["GHSA-1"]},` + products + rest + `}]}`
}

// lines renders statements compactly.
func lines(p vex.Parsed) []string {
	out := []string{}
	for _, s := range p.Statements {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %v %s %s %q %v", s.Vulnerability, s.Aliases, s.Status, s.Justification, s.Detail, s.Components)))
	}
	return out
}

// TestParse reads what documents say about one version, and only about it.
func TestParse(t *testing.T) {
	const whole = `CVE-1 [GHSA-1] fixed  "" []`
	for name, tc := range map[string]struct {
		doc  string
		want []string
	}{
		"by package URL":        {openVEXStatement(`"products":[{"@id":"pkg:npm/@acme/app@1.0.0"}],`, `"status":"fixed"`), []string{whole}},
		"by identifier":         {openVEXStatement(`"products":[{"@id":"https://acme.example/app","identifiers":{"purl":"pkg:npm/%40acme/app"}}],`, `"status":"fixed"`), []string{whole}},
		"by hash":               {openVEXStatement(`"products":[{"@id":"app.tgz","hashes":{"sha-256":"`+sha+`"}}],`, `"status":"fixed"`), []string{whole}},
		"attached, no products": {openVEXStatement("", `"status":"fixed"`), []string{whole}},
		"a component": {openVEXStatement(`"products":[{"@id":"pkg:npm/other@1.0.0"},{"@id":"pkg:npm/%40acme/app@1.0.0","subcomponents":[{"@id":"pkg:npm/lodash@4.17.20"}]}],`,
			`"status":"not_affected","justification":"vulnerable_code_not_present","impact_statement":"Not built in.","status_notes":"Checked."`),
			[]string{`CVE-1 [GHSA-1] not_affected vulnerable_code_not_present "Not built in. Checked." [pkg:npm/lodash@4.17.20]`}},
		"the later timestamp last": {openVEXHead + `{"vulnerability":{"name":"CVE-1"},"timestamp":"2026-03-01T00:00:00Z","status":"affected","action_statement":"Upgrade"},
			{"vulnerability":{"name":"CVE-1"},"status":"under_investigation"}]}`, []string{`CVE-1 [] under_investigation  "" []`, `CVE-1 [] affected  "Upgrade" []`}},
		"CycloneDX": {cdxHead + `{"id":"CVE-1","references":[{"id":"GHSA-1","source":{"name":"x"}}],"analysis":{"state":"not_affected","justification":"code_not_reachable","detail":"No.","response":["will_not_fix"]},"affects":[{"ref":"l"}]},
			{"id":"CVE-2","analysis":{"state":"resolved_with_pedigree"},"affects":[{"ref":"urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#app"}]},
			{"id":"CVE-3","analysis":{"state":"false_positive"}},{"id":"CVE-4","analysis":{"state":"exploitable"}},{"id":"CVE-5","analysis":{"state":"in_triage"}},{"id":"CVE-6"}]}`,
			[]string{`CVE-1 [GHSA-1] not_affected code_not_reachable "No. will_not_fix" [pkg:npm/lodash@4.17.20]`, `CVE-2 [] fixed  "" []`, `CVE-3 [] not_affected  "" []`,
				`CVE-4 [] affected  "" []`, `CVE-5 [] under_investigation  "" []`}},
		// What another product of the document holds is not the version's.
		"CycloneDX of several products": {`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
			{"type":"library","bom-ref":"a","name":"app","purl":"pkg:npm/%40acme/app@1.0.0","components":[{"type":"library","bom-ref":"a-l","name":"lodash","purl":"pkg:npm/lodash@1.0.0"}]},
			{"type":"library","bom-ref":"b","name":"other","purl":"pkg:npm/other@1.0.0","components":[{"type":"library","bom-ref":"b-l","name":"lodash","purl":"pkg:npm/lodash@2.0.0"}]}],
			"vulnerabilities":[{"id":"CVE-1","analysis":{"state":"resolved"},"affects":[{"ref":"a-l"},{"ref":"b-l"}]},{"id":"CVE-2","analysis":{"state":"resolved"},"affects":[{"ref":"b"}]}]}`,
			[]string{`CVE-1 [] fixed  "" [pkg:npm/lodash@1.0.0]`}},
	} {
		p, err := vex.Parse([]byte(tc.doc), target(t))
		if err != nil || !reflect.DeepEqual(lines(p), tc.want) {
			t.Errorf("%s: %q, %v\nwant %q", name, lines(p), err, tc.want)
		}
	}
	p, err := vex.Parse([]byte(openVEXStatement("", `"status":"fixed"`)), target(t))
	if err != nil || p.Format != meta.VEXFormatOpenVEX || p.SpecVersion != "0.2.0" || p.Author != "Acme" {
		t.Errorf("document = %+v, %v", p, err)
	}
}

// TestParseRefuses: a document that is broken, foreign or ambiguous is
// refused, not read for as much as it may mean.
func TestParseRefuses(t *testing.T) {
	big := strings.Repeat("x", 300)
	many := strings.Repeat(`"GHSA-1",`, 33) + `"GHSA-1"`
	for name, tc := range map[string]struct {
		doc  string
		want error
	}{
		"not JSON":              {`<bom/>`, vex.ErrInvalid},
		"duplicate name":        {strings.Replace(openVEXStatement("", `"status":"fixed"`), `"version":1`, `"version":1,"version":1`, 1), vex.ErrInvalid},
		"another format":        {`{"document":{"category":"csaf_vex"}}`, vex.ErrUnsupported},
		"old OpenVEX":           {`{"@context":"https://openvex.dev/ns","statements":[]}`, vex.ErrUnsupported},
		"old CycloneDX":         {`{"bomFormat":"CycloneDX","specVersion":"1.3"}`, vex.ErrUnsupported},
		"no author":             {strings.Replace(openVEXStatement("", `"status":"fixed"`), `"author":"Acme",`, "", 1), vex.ErrInvalid},
		"no statement":          {openVEXHead + `]}`, vex.ErrInvalid},
		"another package":       {openVEXStatement(`"products":[{"@id":"pkg:npm/other@1.0.0"}],`, `"status":"fixed"`), vex.ErrInvalid},
		"another version":       {openVEXStatement(`"products":[{"@id":"pkg:npm/%40acme/app@2.0.0"}],`, `"status":"fixed"`), vex.ErrInvalid},
		"another file":          {openVEXStatement(`"products":[{"@id":"pkg:npm/%40acme/app@1.0.0","hashes":{"sha-256":"`+strings.Repeat("0", 64)+`"}}],`, `"status":"fixed"`), vex.ErrInvalid},
		"unknown status":        {openVEXStatement("", `"status":"fine"`), vex.ErrInvalid},
		"unjustified":           {openVEXStatement("", `"status":"not_affected"`), vex.ErrInvalid},
		"unknown justification": {openVEXStatement("", `"status":"not_affected","justification":"because"`), vex.ErrInvalid},
		"no action":             {openVEXStatement("", `"status":"affected"`), vex.ErrInvalid},
		// Read without its component, it would clear the whole version.
		"component without a package URL": {openVEXStatement(`"products":[{"@id":"pkg:npm/@acme/app@1.0.0","subcomponents":[{"@id":"lodash"}]}],`, `"status":"fixed"`), vex.ErrInvalid},
		"no identifier":                   {openVEXHead + `{"vulnerability":{},"status":"fixed"}]}`, vex.ErrInvalid},
		"long identifier":                 {openVEXHead + `{"vulnerability":{"name":"` + big + `"},"status":"fixed"}]}`, vex.ErrInvalid},
		"many aliases":                    {openVEXHead + `{"vulnerability":{"name":"CVE-1","aliases":[` + many + `]},"status":"fixed"}]}`, vex.ErrTooLarge},
		"too large":                       {strings.Repeat(" ", meta.MaxVEXDocumentBytes+1), vex.ErrTooLarge},
		"about another package":           {strings.Replace(cdxHead, "%40acme/app@1.0.0", "other@1.0.0", 1) + `{"id":"CVE-1","analysis":{"state":"resolved"}}]}`, vex.ErrInvalid},
		"about nothing it holds":          {`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","bom-ref":"l","name":"lodash","purl":"pkg:npm/lodash@1"}],"vulnerabilities":[{"id":"CVE-1","analysis":{"state":"resolved"},"affects":[{"ref":"l"}]}]}`, vex.ErrInvalid},
		"unknown reference":               {cdxHead + `{"id":"CVE-1","analysis":{"state":"resolved"},"affects":[{"ref":"nope"}]}]}`, vex.ErrInvalid},
		"reference without a package URL": {cdxHead + `{"id":"CVE-1","analysis":{"state":"resolved"},"affects":[{"ref":"nameless"}]}]}`, vex.ErrInvalid},
		"versions":                        {cdxHead + `{"id":"CVE-1","analysis":{"state":"resolved"},"affects":[{"ref":"l","versions":[{"version":"1"}]}]}]}`, vex.ErrInvalid},
		"unknown state":                   {cdxHead + `{"id":"CVE-1","analysis":{"state":"meh"}}]}`, vex.ErrInvalid},
	} {
		if p, err := vex.Parse([]byte(tc.doc), target(t)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %+v, %v; want %v", name, p, err, tc.want)
		}
	}
}

// TestParseAmplification: a document cannot make the store hold much more
// than it is itself, by naming one long component many times.
func TestParseAmplification(t *testing.T) {
	long := "pkg:npm/" + strings.Repeat("a", 2000)
	doc := strings.Replace(cdxHead, "pkg:npm/lodash@4.17.20", long, 1)
	st := `{"id":"CVE-1","analysis":{"state":"resolved"},"affects":[` + strings.Repeat(`{"ref":"l"},`, 3000) + `{"ref":"l"}]}`
	if _, err := vex.Parse([]byte(doc+st+`]}`), target(t)); !errors.Is(err, vex.ErrTooLarge) {
		t.Errorf("err = %v", err)
	}
}

// TestParseOwnDocuments: what an export writes can be sent to another
// server, which reads the same from both formats.
func TestParseOwnDocuments(t *testing.T) {
	var got [2]vex.Parsed
	for i, format := range []string{vex.FormatOpenVEX, vex.FormatCycloneDX} {
		b, _, err := golden().Marshal(format)
		if err != nil {
			t.Fatal(err)
		}
		if got[i], err = vex.Parse(b, target(t)); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if len(got[i].Statements) == 0 || got[i].Author != "stowhouse at https://stow.example.com" {
			t.Errorf("%s = %+v", format, got[i])
		}
	}
	by := func(p vex.Parsed) map[string]string {
		out := map[string]string{}
		for _, s := range p.Statements {
			out[s.Vulnerability] = s.Status + strings.Join(s.Components, " ")
		}
		return out
	}
	if a, b := by(got[0]), by(got[1]); !reflect.DeepEqual(a, b) || len(a) != 5 {
		t.Errorf("OpenVEX says %v, CycloneDX %v", a, b)
	}
}

// TestMatch: the newest document about the artifact's finding counts, and in
// it the last statement.
func TestMatch(t *testing.T) {
	a := target(t).Digest
	st := func(id, status string, components ...string) meta.VEXStatement {
		return meta.VEXStatement{Vulnerability: id, Status: status, Components: components}
	}
	doc := func(ss ...meta.VEXStatement) meta.VEXDocument {
		return meta.VEXDocument{ArtifactDigest: a, Statements: ss}
	}
	f := meta.ScanFinding{ID: "GHSA-1", Aliases: []string{"CVE-1"}, Package: "@acme/x", Version: "1.0.0", PURL: "pkg:npm/%40acme/x@1.0.0"}
	bare := f
	bare.PURL = ""
	for name, tc := range map[string]struct {
		docs []meta.VEXDocument
		f    meta.ScanFinding
		want string
	}{
		"newest document":         {[]meta.VEXDocument{doc(st("cve-1", "affected")), doc(st("CVE-1", "fixed"))}, f, "affected"},
		"last statement":          {[]meta.VEXDocument{doc(st("CVE-1", "affected"), st("CVE-1", "fixed"))}, f, "fixed"},
		"an older one about it":   {[]meta.VEXDocument{doc(st("CVE-2", "affected")), doc(st("CVE-1", "fixed"))}, f, "fixed"},
		"component spelt another": {[]meta.VEXDocument{doc(st("CVE-1", "fixed", "pkg:npm/@acme/x@1.0.0?a=b"))}, f, "fixed"},
		"component, any version":  {[]meta.VEXDocument{doc(st("CVE-1", "fixed", "pkg:npm/@acme/x"))}, f, "fixed"},
		"component, version else": {[]meta.VEXDocument{doc(st("CVE-1", "fixed", "pkg:npm/@acme/x@1.0.1"))}, f, ""},
		"finding without a URL":   {[]meta.VEXDocument{doc(st("CVE-1", "fixed", "pkg:npm/@acme/x"))}, bare, ""},
		"the whole, without":      {[]meta.VEXDocument{doc(st("CVE-1", "fixed"))}, bare, "fixed"},
	} {
		got := ""
		if _, s := vex.Match(tc.docs, a, tc.f); s != nil {
			got = s.Status
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, file := range []string{"testdata/openvex.json", "testdata/cyclonedx.json"} {
		b, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(cdxHead + `{"id":"CVE-1","analysis":{"state":"resolved"},"affects":[{"ref":"urn:cdx:x/1#%"}]}]}`))
	tg := target(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := vex.Parse(data, tg)
		if err != nil {
			if !errors.Is(err, vex.ErrInvalid) && !errors.Is(err, vex.ErrUnsupported) && !errors.Is(err, vex.ErrTooLarge) {
				t.Errorf("error of no kind: %v", err)
			}
			return
		}
		if len(p.Statements) == 0 || len(p.Statements) > meta.MaxVEXStatements {
			t.Errorf("%d statements", len(p.Statements))
		}
	})
}
